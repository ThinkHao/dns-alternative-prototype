#!/usr/bin/env python3
"""Install and verify a loopback-only dnsdist candidate with rollback."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Callable


LISTENER = 'setLocal("127.0.0.1:5300")'
ACL = 'setACL({"127.0.0.0/8", "::1/128"})'


class ApplyError(RuntimeError):
    pass


def wait_for_health(
    check_once: Callable[[], None], *, timeout_seconds: float = 60, retry_interval: float = 1
) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error = "DNS 服务尚未就绪。"
    while True:
        try:
            check_once()
            return
        except (ApplyError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApplyError(f"DNS 健康检查在 {timeout_seconds:g} 秒内未通过：{last_error}")
        time.sleep(min(retry_interval, remaining))


def validate_candidate(text: str) -> None:
    """Accept only the app-generated, loopback-only candidate configuration."""
    if not text.strip() or len(text.encode("utf-8")) > 32 * 1024 * 1024:
        raise ApplyError("候选配置为空或超过 32 MiB。")

    commands = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("--")]
    listeners = [line for line in commands if line.startswith(("setLocal(", "addLocal("))]
    acls = [line for line in commands if line.startswith(("setACL(", "addACL("))]
    if listeners != [LISTENER] or acls != [ACL]:
        raise ApplyError("只接受 127.0.0.1:5300 回环 listener 和本机 ACL 的隔离候选配置。")

    allowed_prefixes = (
        LISTENER,
        ACL,
        "newServer({",
        "local dns_alternative_default_backend_",
        "dns_alternative_default_backend_",
        "addAction(AndRule({",
    )
    allowed_calls = {
        "setLocal", "setACL", "newServer", "addPool", "addAction", "AndRule",
        "NetmaskGroupRule", "OrRule", "QNameRule", "QNameSuffixRule", "NotRule",
        "QTypeRule", "SpoofAction", "RCodeAction", "PoolAction",
    }
    for line in commands:
        calls = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", line)
        if (
            not line.startswith(allowed_prefixes)
            or ";" in line
            or "`" in line
            or any(call not in allowed_calls for call in calls)
            or any(token in line for token in ("os.", "io.", "debug.", "package.", "loadfile", "dofile", "require"))
        ):
            raise ApplyError(f"候选配置包含非预期 Lua 指令：{line[:80]}")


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
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def apply_candidate(
    text: str,
    config_path: Path,
    backup_dir: Path,
    *,
    validate_file: Callable[[Path], None],
    service_is_active: Callable[[], bool],
    start_service: Callable[[], None],
    restart_service: Callable[[], None],
    stop_service: Callable[[], None],
    health_check: Callable[[], None],
    group_name: str | None = None,
    now: Callable[[], datetime] = datetime.now,
) -> Path | None:
    validate_candidate(text)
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
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass

    previously_active = service_is_active()
    old_exists = config_path.is_file()
    old_data = config_path.read_bytes() if old_exists else b""
    old_mode = config_path.stat().st_mode & 0o777 if old_exists else 0o640
    backup_path: Path | None = None
    if old_exists:
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = now().strftime("%Y%m%dT%H%M%S%f")
        backup_path = backup_dir / f"dnsdist-candidate-{stamp}.conf"
        _atomic_write(backup_path, old_data, 0o600)

    try:
        _atomic_write(config_path, text.encode("utf-8"), 0o640, group_name)
        if previously_active:
            restart_service()
        else:
            start_service()
        health_check()
    except Exception as exc:
        try:
            if old_exists:
                _atomic_write(config_path, old_data, old_mode, group_name)
                if previously_active:
                    restart_service()
                else:
                    stop_service()
            else:
                config_path.unlink(missing_ok=True)
                stop_service()
        except Exception as rollback_error:
            raise ApplyError(f"应用失败且自动回滚也失败：{exc}; 回滚错误：{rollback_error}") from exc
        raise ApplyError(f"候选配置未通过运行验证，已恢复原状态：{exc}") from exc
    return backup_path


def _run(command: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ApplyError(detail or f"命令失败：{command[0]}")
    return result


def _main() -> int:
    parser = argparse.ArgumentParser(description="安装并验证仅监听回环 5300 的 dnsdist 候选配置。")
    parser.add_argument("candidate", type=Path, help="从控制台下载的 dnsdist 隔离候选 .conf")
    parser.add_argument("--dnsdist", default=shutil.which("dnsdist") or "dnsdist")
    parser.add_argument("--dig", default=shutil.which("dig") or "dig")
    parser.add_argument("--config", type=Path, default=Path("/etc/dnsdist/dns-alternative-candidate.conf"))
    parser.add_argument("--backup-dir", type=Path, default=Path("/var/lib/dns-alternative/dnsdist-candidate-backups"))
    parser.add_argument("--service", default="dns-alternative-dnsdist-candidate.service")
    parser.add_argument("--group", default="dnsdist")
    args = parser.parse_args()

    if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() != 0):
        parser.error("此部署命令仅支持 Linux root；只会部署独立的回环候选实例。")
    text = args.candidate.read_text(encoding="utf-8")
    systemctl = shutil.which("systemctl")
    if not systemctl:
        parser.error("未找到 systemctl。")

    def systemctl_call(action: str, check: bool = True) -> None:
        result = subprocess.run([systemctl, action, args.service], capture_output=True, text=True, timeout=20, check=False)
        if check and result.returncode:
            raise ApplyError((result.stderr or result.stdout).strip() or f"systemctl {action} 失败。")

    def is_active() -> bool:
        return subprocess.run([systemctl, "is-active", "--quiet", args.service], timeout=10, check=False).returncode == 0

    def validate_file(path: Path) -> None:
        _run([args.dnsdist, "--check-config", "--config", str(path)])

    def check_once() -> None:
        result = _run([args.dig, "+time=3", "+tries=1", "+short", "@127.0.0.1", "-p", "5300", "a.root-servers.net", "A"], timeout=8)
        try:
            if not any(isinstance(ipaddress.ip_address(line.strip()), ipaddress.IPv4Address) for line in result.stdout.splitlines() if line.strip()):
                raise ApplyError("dnsdist 已启动，但回环 DNS 健康查询没有返回 IPv4 答案。")
        except ValueError as exc:
            raise ApplyError("dnsdist 健康查询返回了无效地址。") from exc

    def health_check() -> None:
        wait_for_health(check_once)

    backup = apply_candidate(
        text,
        args.config,
        args.backup_dir,
        validate_file=validate_file,
        service_is_active=is_active,
        start_service=lambda: systemctl_call("start"),
        restart_service=lambda: systemctl_call("restart"),
        stop_service=lambda: systemctl_call("stop", check=False),
        health_check=health_check,
        group_name=args.group,
    )
    print(f"dnsdist 隔离候选已通过语法与查询检查：{args.config}")
    if backup:
        print(f"旧候选配置备份：{backup}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(_main())
    except (ApplyError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"dnsdist 候选配置部署失败：{exc}", file=sys.stderr)
        raise SystemExit(1)
