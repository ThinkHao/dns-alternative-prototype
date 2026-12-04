#!/usr/bin/env python3
"""Atomically apply and query-check a generated dnsdist frontend config."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from render_frontend_config import render_config


class ApplyError(RuntimeError):
    pass


def parse_frontend_config(text: str) -> tuple[str, int]:
    """Accept only the renderer's listener, ACL, and loopback backend syntax."""
    if not text.strip() or len(text.encode("utf-8")) > 64 * 1024:
        raise ApplyError("dnsdist 前端配置为空或超过 64 KiB。")
    commands = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("--")
    ]
    if len(commands) != 3 or not commands[0].startswith("setLocal("):
        raise ApplyError("只接受生成器输出的单 listener 前端配置。")
    if not commands[1].startswith("setACL({") or not commands[1].endswith("})"):
        raise ApplyError("前端配置必须包含单一 ACL。")
    if not commands[2].startswith("newServer({") or not commands[2].endswith("})"):
        raise ApplyError("前端配置必须包含单一 PROXY 后端。")

    try:
        listener = json.loads(commands[0][len("setLocal(") : -1])
        if not isinstance(listener, str):
            raise ValueError("invalid listener")
        if listener.startswith("["):
            address, port_text = listener[1:].split("]:", 1)
        else:
            address, port_text = listener.rsplit(":", 1)
        ipaddress.ip_address(address)
        port = int(port_text)
        acl_text = commands[1][len("setACL({") : -2]
        acl = json.loads(f"[{acl_text}]")
        backend_match = re.fullmatch(
            r'newServer\(\{address=("(?:\\.|[^"\\])*")'
            r', useProxyProtocol=true, healthCheckMode="auto", checkInterval=2, checkTimeout=1\}\)',
            commands[2],
        )
        if not backend_match:
            raise ValueError("invalid backend options")
        backend_address = json.loads(backend_match.group(1))
        backend_host, backend_port_text = backend_address.rsplit(":", 1)
        if backend_host.startswith("[") and backend_host.endswith("]"):
            backend_host = backend_host[1:-1]
        ipaddress.ip_address(backend_host)
        backend_port = int(backend_port_text)
        if not isinstance(acl, list) or not all(isinstance(item, str) for item in acl):
            raise ValueError("invalid ACL")
        canonical = render_config(address, acl, port, backend_address)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ApplyError("前端配置不符合安全格式；请用 render_frontend_config.py 重新生成。") from exc
    if not 1 <= port <= 65535 or canonical.strip().splitlines() != commands:
        raise ApplyError("前端配置与安全生成格式不一致。")
    return address, port


def _atomic_write(path: Path, data: bytes, mode: int, group_name: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temp_path, mode)
        if group_name and os.name == "posix":
            import grp

            os.chown(temp_path, -1, grp.getgrnam(group_name).gr_gid)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def apply_frontend(
    text: str,
    config_path: Path,
    backup_dir: Path,
    *,
    validate_file: Callable[[Path], None],
    service_is_active: Callable[[], bool],
    start_service: Callable[[], None],
    restart_service: Callable[[], None],
    stop_service: Callable[[], None],
    health_check: Callable[[str], None],
    group_name: str | None = None,
) -> Path | None:
    parse_frontend_config(text)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{config_path.name}.check.", dir=config_path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as candidate:
            candidate.write(text)
            candidate.flush()
            os.fsync(candidate.fileno())
        os.chmod(temp_path, 0o640)
        if group_name and os.name == "posix":
            import grp

            os.chown(temp_path, -1, grp.getgrnam(group_name).gr_gid)
        validate_file(temp_path)
    finally:
        temp_path.unlink(missing_ok=True)

    previously_active = service_is_active()
    old_exists = config_path.is_file()
    old_data = config_path.read_bytes() if old_exists else b""
    old_mode = config_path.stat().st_mode & 0o777 if old_exists else 0o640
    backup_path: Path | None = None
    if old_exists:
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_dir, 0o700)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup_path = backup_dir / f"dns-alternative-frontend-{stamp}.conf"
        _atomic_write(backup_path, old_data, 0o600)

    try:
        _atomic_write(config_path, text.encode("utf-8"), 0o640, group_name)
        if previously_active:
            restart_service()
        else:
            start_service()
        health_check(text)
    except Exception as exc:
        try:
            if old_exists:
                _atomic_write(config_path, old_data, old_mode, group_name)
                if previously_active:
                    restart_service()
                    health_check(old_data.decode("utf-8"))
                else:
                    stop_service()
            else:
                config_path.unlink(missing_ok=True)
                stop_service()
        except Exception as rollback_error:
            raise ApplyError(f"应用失败且自动回滚未恢复健康：{exc}; 回滚错误：{rollback_error}") from exc
        raise ApplyError(f"前端配置验证失败，已恢复原配置和服务状态：{exc}") from exc
    return backup_path


def _run(command: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ApplyError(detail or f"命令失败：{command[0]}")
    return result


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="由 render_frontend_config.py 生成的配置")
    parser.add_argument("--dnsdist", default=shutil.which("dnsdist") or "dnsdist")
    parser.add_argument("--dig", default=shutil.which("dig") or "dig")
    parser.add_argument("--config", type=Path, default=Path("/etc/dnsdist/dns-alternative-53.conf"))
    parser.add_argument("--backup-dir", type=Path, default=Path("/var/lib/dns-alternative/deploy-backups/dnsdist-config"))
    parser.add_argument("--service", default="dns-alternative-dnsdist.service")
    parser.add_argument("--group", default="dnsdist")
    parser.add_argument("--probe-address", help="override listener address for a controlled health check")
    parser.add_argument("--probe-name", default="example.com")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()

    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        parser.error("此部署命令仅支持 Linux root。")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", args.service):
        parser.error("systemd service 名称无效。")
    if args.timeout <= 0 or not re.fullmatch(r"[A-Za-z0-9_.-]+\.?", args.probe_name):
        parser.error("健康检查超时或域名无效。")
    try:
        if args.probe_address:
            ipaddress.ip_address(args.probe_address)
        text = args.candidate.read_text(encoding="utf-8")
        parse_frontend_config(text)
    except (OSError, ValueError, ApplyError) as exc:
        parser.error(str(exc))

    systemctl = shutil.which("systemctl")
    if not systemctl:
        parser.error("未找到 systemctl。")

    def systemctl_call(action: str, check: bool = True) -> None:
        result = subprocess.run(
            [systemctl, action, args.service], capture_output=True, text=True, timeout=20, check=False
        )
        if check and result.returncode:
            raise ApplyError((result.stderr or result.stdout).strip() or f"systemctl {action} 失败。")

    def is_active() -> bool:
        return subprocess.run(
            [systemctl, "is-active", "--quiet", args.service], timeout=10, check=False
        ).returncode == 0

    def validate_file(path: Path) -> None:
        _run([args.dnsdist, "--check-config", "--config", str(path)])

    def check_once(config_text: str) -> None:
        address, port = parse_frontend_config(config_text)
        target = args.probe_address or address
        for protocol in ("udp", "tcp"):
            command = [args.dig, "+time=1", "+tries=1", "+short"]
            if protocol == "tcp":
                command.append("+tcp")
            command.extend([f"@{target}", "-p", str(port), args.probe_name, "A"])
            result = _run(command, timeout=4)
            answers = []
            for line in result.stdout.splitlines():
                try:
                    parsed = ipaddress.ip_address(line.strip())
                except ValueError:
                    continue
                if isinstance(parsed, ipaddress.IPv4Address):
                    answers.append(parsed)
            if not answers:
                raise ApplyError(f"dnsdist {protocol.upper()} 健康查询没有返回 A 地址。")

    def health_check(config_text: str) -> None:
        deadline = time.monotonic() + args.timeout
        last_error = "DNS listener 尚未就绪。"
        while True:
            try:
                check_once(config_text)
                return
            except (ApplyError, subprocess.TimeoutExpired) as exc:
                last_error = str(exc)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApplyError(f"UDP/TCP DNS 健康检查在 {args.timeout:g} 秒内未通过：{last_error}")
            time.sleep(min(1, remaining))

    backup = apply_frontend(
        text,
        args.config,
        args.backup_dir,
        validate_file=validate_file,
        service_is_active=is_active,
        start_service=lambda: systemctl_call("start"),
        restart_service=lambda: systemctl_call("restart"),
        stop_service=lambda: systemctl_call("stop"),
        health_check=health_check,
        group_name=args.group,
    )
    print(f"dnsdist UDP/TCP 前端配置已通过检查：{args.config}")
    if backup:
        print(f"上一版配置备份：{backup}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(_main())
    except (ApplyError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"dnsdist 前端部署失败：{exc}", file=sys.stderr)
        raise SystemExit(1)
