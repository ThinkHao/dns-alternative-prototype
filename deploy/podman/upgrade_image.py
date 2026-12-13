#!/usr/bin/env python3
"""Safely update a DNS Alternative Quadlet image and verify UDP/TCP readiness."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from typing import Callable, Optional
from urllib.request import ProxyHandler, Request, build_opener

OFFICIAL_IMAGE = re.compile(
    r"ghcr\.io/thinkhao/dns-alternative-prototype(?::v\d+\.\d+\.\d+|@sha256:[0-9a-f]{64})\Z"
)
SERVICE_NAME = re.compile(r"[A-Za-z0-9_.@-]+\.service\Z")


class UpgradeError(RuntimeError):
    pass


def image_line(text: str) -> tuple[str, int]:
    lines = text.splitlines(keepends=True)
    matches = [index for index, line in enumerate(lines) if line.startswith("Image=")]
    if len(matches) != 1:
        raise UpgradeError("Quadlet 必须且只能包含一条 Image= 配置。")
    index = matches[0]
    return lines[index].split("=", 1)[1].strip(), index


def replace_image(text: str, image: str) -> str:
    if not OFFICIAL_IMAGE.fullmatch(image):
        raise UpgradeError("镜像必须是 DNS Alternative 的正式 vX.Y.Z tag 或 sha256 digest。")
    lines = text.splitlines(keepends=True)
    _, index = image_line(text)
    ending = "\r\n" if lines[index].endswith("\r\n") else "\n" if lines[index].endswith("\n") else ""
    lines[index] = f"Image={image}{ending}"
    return "".join(lines)


def version_from_image(image: str) -> Optional[str]:
    if "@sha256:" in image or ":" not in image:
        return None
    tag = image.rsplit(":", 1)[1]
    if re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return tag[1:]
    return None


def atomic_write(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def wait_for_ready(
    check_once: Callable[[], None], *, timeout_seconds: float = 30, retry_interval: float = 0.5
) -> None:
    if timeout_seconds <= 0 or retry_interval <= 0:
        raise ValueError("超时与重试间隔必须大于 0。")
    deadline = time.monotonic() + timeout_seconds
    last_error = "DNS 服务尚未就绪。"
    while True:
        try:
            check_once()
            return
        except Exception as exc:
            last_error = str(exc) or exc.__class__.__name__
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UpgradeError(f"DNS Alternative 就绪检查在 {timeout_seconds:g} 秒内未通过：{last_error}")
        time.sleep(min(retry_interval, remaining))


def apply_image_update(
    unit_path: Path,
    image: str,
    backup_dir: Path,
    *,
    daemon_reload: Callable[[], None],
    restart_service: Callable[[], None],
    check_ready: Callable[[Optional[str]], None],
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> Optional[Path]:
    original = unit_path.read_bytes()
    text = original.decode("utf-8")
    old_image, _ = image_line(text)
    updated = replace_image(text, image).encode("utf-8")
    if old_image == image:
        check_ready(version_from_image(image))
        return None

    mode = unit_path.stat().st_mode & 0o777
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = now().strftime("%Y%m%dT%H%M%S%fZ")
    backup_path = backup_dir / f"{unit_path.name}.pre-{stamp}"
    shutil.copy2(unit_path, backup_path)

    try:
        atomic_write(unit_path, updated, mode)
        daemon_reload()
        restart_service()
        check_ready(version_from_image(image))
    except Exception as upgrade_error:
        try:
            atomic_write(unit_path, original, mode)
            daemon_reload()
            restart_service()
            check_ready(version_from_image(old_image))
        except Exception as rollback_error:
            raise UpgradeError(
                f"升级失败且自动回滚未通过：{upgrade_error}; 回滚错误：{rollback_error}; "
                f"请检查并恢复备份 {backup_path}。"
            ) from rollback_error
        raise UpgradeError(
            f"升级失败，已恢复镜像 {old_image} 并通过就绪检查：{upgrade_error}; 备份：{backup_path}。"
        ) from upgrade_error
    return backup_path


def _run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise UpgradeError(detail or f"命令失败：{' '.join(command)}")
    return result


def _image_exists(podman: str, image: str) -> bool:
    return _run([podman, "image", "exists", image], check=False).returncode == 0


def load_offline_archive(podman: str, image: str, archive: Path) -> None:
    checksum_file = Path(f"{archive}.sha256")
    try:
        checksum_parts = checksum_file.read_text(encoding="ascii").split()
        if len(checksum_parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", checksum_parts[0]):
            raise UpgradeError(f"校验文件格式无效：{checksum_file}")
        if Path(checksum_parts[1].lstrip("*")).name != archive.name:
            raise UpgradeError(f"校验文件对应的镜像包名称不匹配：{checksum_file}")
        digest = hashlib.sha256()
        with archive.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as exc:
        raise UpgradeError(f"无法读取离线镜像包或 SHA256 文件：{exc}") from exc
    if digest.hexdigest().lower() != checksum_parts[0].lower():
        raise UpgradeError(f"离线镜像包 SHA256 校验失败：{archive}")

    _run([podman, "load", "--input", str(archive)])
    if not _image_exists(podman, image):
        raise UpgradeError(f"离线镜像包未包含目标镜像：{image}")
    host_arch = _run([podman, "info", "--format", "{{.Host.Arch}}"])
    host_arch = host_arch.stdout.strip().lower()
    image_arch = _run([podman, "image", "inspect", "--format", "{{.Architecture}}", image]).stdout.strip().lower()
    aliases = {"x86_64": "amd64", "aarch64": "arm64"}
    host_arch = aliases.get(host_arch, host_arch)
    image_arch = aliases.get(image_arch, image_arch)
    if not host_arch or image_arch != host_arch:
        raise UpgradeError(f"离线镜像架构不匹配：主机 {host_arch or 'unknown'}，镜像 {image_arch or 'unknown'}。")


def _wait_for_ready(
    health_url: str,
    address: str,
    port: int,
    probe_name: str,
    dig: str,
    timeout: float,
    interval: float,
    expected_version: Optional[str],
) -> None:
    opener = build_opener(ProxyHandler({}))

    def check_once() -> None:
        request = Request(health_url, headers={"Accept": "application/json", "Cache-Control": "no-store"})
        with opener.open(request, timeout=2) as response:
            health = json.loads(response.read().decode("utf-8"))
        runtime = health.get("dns_runtime") if isinstance(health, dict) else None
        if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
            raise UpgradeError("管理 API 或 DNS 运行时未就绪。")
        if expected_version and health.get("version") != expected_version:
            raise UpgradeError(f"正在运行 {health.get('version')}，期望版本为 {expected_version}。")

        for protocol in ("UDP", "TCP"):
            command = [dig, "+time=1", "+tries=1", "+short"]
            if protocol == "TCP":
                command.append("+tcp")
            command.extend([f"@{address}", "-p", str(port), probe_name, "A"])
            result = _run(command)
            answers = []
            for line in result.stdout.splitlines():
                try:
                    answer = ipaddress.ip_address(line.strip())
                except ValueError:
                    continue
                if isinstance(answer, ipaddress.IPv4Address):
                    answers.append(answer)
            if not answers:
                raise UpgradeError(f"DNS {protocol} 探测 {probe_name} 未返回 A 记录。")

    wait_for_ready(check_once, timeout_seconds=timeout, retry_interval=interval)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="目标官方 GHCR tag 或 sha256 digest")
    parser.add_argument("--offline-archive", type=Path, help="离线镜像包；旁边必须有同名 .sha256 校验文件")
    parser.add_argument("--dns-address", required=True, help="dnsdist 或 DNS 服务绑定的 IP 地址")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--probe-name", default="example.com", help="必须能通过当前 DNS 上游解析的域名")
    parser.add_argument("--health-url", default="http://127.0.0.1:8765/api/health")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--retry-interval", type=float, default=0.5)
    parser.add_argument("--unit", type=Path, default=Path("/etc/containers/systemd/dns-alternative.container"))
    parser.add_argument("--backup-dir", type=Path, default=Path("/var/lib/dns-alternative/deploy-backups/quadlet"))
    parser.add_argument("--service", default="dns-alternative.service")
    parser.add_argument("--podman", default=shutil.which("podman") or "podman")
    parser.add_argument("--dig", default=shutil.which("dig") or "dig")
    args = parser.parse_args()

    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        parser.error("此部署命令仅支持以 root 运行的 Linux/Podman Quadlet。")
    if not OFFICIAL_IMAGE.fullmatch(args.image):
        parser.error("镜像必须是 DNS Alternative 的正式 vX.Y.Z tag 或 sha256 digest。")
    if not SERVICE_NAME.fullmatch(args.service):
        parser.error("systemd service 名称无效。")
    if not 1 <= args.dns_port <= 65535 or args.timeout <= 0 or args.retry_interval <= 0:
        parser.error("DNS 端口、超时或重试间隔无效。")
    try:
        ipaddress.ip_address(args.dns_address)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.?", args.probe_name):
            raise ValueError("探测域名格式无效。")
        text = args.unit.read_text(encoding="utf-8")
        current_image, _ = image_line(text)
        if not OFFICIAL_IMAGE.fullmatch(current_image):
            raise UpgradeError("当前 Quadlet 镜像不是可安全回退的官方 GHCR 镜像。")
        replace_image(text, args.image)
    except (OSError, ValueError, UpgradeError) as exc:
        parser.error(str(exc))

    for executable, label in (("systemctl", "systemctl"), (args.podman, "Podman"), (args.dig, "dig")):
        if shutil.which(executable) is None:
            parser.error(f"未找到 {label} 可执行文件。")
    if subprocess.run(["systemctl", "is-active", "--quiet", args.service], timeout=10, check=False).returncode:
        parser.error(f"{args.service} 未处于 active 状态；未修改 Quadlet。")

    try:
        if args.offline_archive:
            load_offline_archive(args.podman, args.image, args.offline_archive)
        elif not _image_exists(args.podman, args.image):
            _run([args.podman, "pull", args.image])
        if not _image_exists(args.podman, current_image):
            _run([args.podman, "pull", current_image])

        def ready(version: Optional[str]) -> None:
            _wait_for_ready(
                args.health_url,
                args.dns_address,
                args.dns_port,
                args.probe_name,
                args.dig,
                args.timeout,
                args.retry_interval,
                version,
            )

        backup = apply_image_update(
            args.unit,
            args.image,
            args.backup_dir,
            daemon_reload=lambda: _run(["systemctl", "daemon-reload"]),
            restart_service=lambda: _run(["systemctl", "restart", args.service]),
            check_ready=ready,
        )
    except (UpgradeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"DNS Alternative 升级失败：{exc}", file=sys.stderr)
        return 1

    print(f"DNS Alternative 已就绪：{args.image}（UDP/TCP {args.dns_address}:{args.dns_port}）")
    if backup:
        print(f"Quadlet 回滚备份：{backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
