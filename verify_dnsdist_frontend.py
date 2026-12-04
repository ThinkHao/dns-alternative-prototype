#!/usr/bin/env python3
"""Check safe dnsdist frontend rendering and transactional rollback."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


sys.path.insert(0, str(Path(__file__).parent / "deploy" / "dnsdist"))

from apply_frontend import ApplyError, apply_frontend, parse_frontend_config
from render_frontend_config import render_config


SCRIPT = Path(__file__).parent / "deploy" / "dnsdist" / "render_frontend_config.py"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dnsdist", help="optionally parse generated files with this dnsdist binary")
    args = parser.parse_args()
    configs: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "dnsdist.conf"
        result = run(
            "--listen-address", "172.20.19.113",
            "--client-cidr", "172.20.19.1/32",
            "--client-cidr", "172.20.19.0/24",
            "--output", str(output),
        )
        assert result.returncode == 0, result.stderr
        config = output.read_text(encoding="utf-8")
        configs.append(config)
        assert 'setLocal("172.20.19.113:53")' in config
        assert '"172.20.19.1/32"' in config
        assert '"172.20.19.0/24"' in config
        assert 'useProxyProtocol=true' in config and '127.0.0.1:15300' in config

    ipv6 = run("--listen-address", "2001:db8::53", "--client-cidr", "2001:db8:10::/64")
    assert ipv6.returncode == 0, ipv6.stderr
    assert 'setLocal("[2001:db8::53]:53")' in ipv6.stdout
    assert '"2001:db8::53/128"' in ipv6.stdout
    ipv6_backend = render_config("2001:db8::53", ["2001:db8:10::/64"], backend_address="[::1]:15300")
    configs.extend((ipv6.stdout, ipv6_backend))
    assert 'address="[::1]:15300"' in ipv6_backend
    assert parse_frontend_config(ipv6_backend) == ("2001:db8::53", 53)

    for address, cidr in (("0.0.0.0", "192.0.2.1/32"), ("172.20.19.113", "0.0.0.0/0")):
        rejected = run("--listen-address", address, "--client-cidr", cidr)
        assert rejected.returncode != 0, (address, cidr)

    for backend in ("192.0.2.2:15300", "127.0.0.1:53", "host.example:15300"):
        try:
            render_config("127.0.0.1", ["192.0.2.0/24"], backend_address=backend)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe backend was accepted: {backend}")

    _verify_failed_apply_rolls_back()
    _verify_failed_first_start_cleans_up()

    malicious = render_config("127.0.0.1", ["127.0.0.0/8"]).replace(
        '\nnewServer({', '\nos.execute("bad")\nnewServer({'
    )
    try:
        parse_frontend_config(malicious)
    except ApplyError:
        pass
    else:
        raise AssertionError("arbitrary Lua was accepted in frontend config")

    if args.dnsdist:
        with tempfile.TemporaryDirectory() as directory:
            for index, config in enumerate(configs):
                path = Path(directory) / f"frontend-{index}.conf"
                path.write_text(config, encoding="utf-8")
                result = subprocess.run(
                    [args.dnsdist, "--check-config", "--config", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert result.returncode == 0, result.stderr or result.stdout

    print("dnsdist production frontend rendering and rollback: PASS")


def _verify_failed_apply_rolls_back() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config_path = root / "dns-alternative-53.conf"
        backups = root / "backups"
        good = render_config("127.0.0.1", ["127.0.0.0/8"], listen_port=5301)
        bad = render_config(
            "127.0.0.1", ["127.0.0.0/8"], listen_port=5301,
            backend_address="127.0.0.1:15301",
        )
        config_path.write_text(good, encoding="utf-8")
        events: list[str] = []

        def health(config: str) -> None:
            events.append("health:new" if config == bad else "health:old")
            if config == bad:
                raise ApplyError("intentionally unreachable loopback backend")

        try:
            apply_frontend(
                bad,
                config_path,
                backups,
                validate_file=lambda _path: events.append("syntax"),
                service_is_active=lambda: events.append("active") or True,
                start_service=lambda: events.append("start"),
                restart_service=lambda: events.append("restart"),
                stop_service=lambda: events.append("stop"),
                health_check=health,
            )
        except ApplyError as exc:
            assert "已恢复原配置" in str(exc), str(exc)
        else:
            raise AssertionError("unreachable backend unexpectedly passed health checks")

        assert config_path.read_text(encoding="utf-8") == good
        backup_files = list(backups.glob("dns-alternative-frontend-*.conf"))
        assert len(backup_files) == 1
        assert backup_files[0].read_text(encoding="utf-8") == good
        assert events == ["syntax", "active", "restart", "health:new", "restart", "health:old"]


def _verify_failed_first_start_cleans_up() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config_path = root / "dns-alternative-53.conf"
        events: list[str] = []
        candidate = render_config("127.0.0.1", ["127.0.0.0/8"], listen_port=5301)

        def fail_health(_config: str) -> None:
            raise ApplyError("no DNS answer")

        try:
            apply_frontend(
                candidate,
                config_path,
                root / "backups",
                validate_file=lambda _path: events.append("syntax"),
                service_is_active=lambda: events.append("inactive") or False,
                start_service=lambda: events.append("start"),
                restart_service=lambda: events.append("restart"),
                stop_service=lambda: events.append("stop"),
                health_check=fail_health,
            )
        except ApplyError as exc:
            assert "已恢复原配置" in str(exc), str(exc)
        else:
            raise AssertionError("failed initial DNS probe unexpectedly passed")

        assert not config_path.exists()
        assert events == ["syntax", "inactive", "start", "stop"]


if __name__ == "__main__":
    main()
