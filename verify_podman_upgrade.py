#!/usr/bin/env python3
"""Verify safe Quadlet image replacement and automatic rollback behavior."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import json
from subprocess import CompletedProcess
import tempfile
from unittest.mock import patch

from deploy.podman.upgrade_image import (
    UpgradeError,
    _wait_for_ready,
    apply_image_update,
    image_line,
    load_offline_archive,
    replace_image,
    wait_for_ready,
)


APP_VERSION = (Path(__file__).resolve().parent / "VERSION").read_text(encoding="utf-8").strip()
OLD_IMAGE = "ghcr.io/thinkhao/dns-alternative-prototype:v9.9.9"
NEW_IMAGE = f"ghcr.io/thinkhao/dns-alternative-prototype:v{APP_VERSION}"


def main() -> int:
    source = "[Container]\nImage=" + OLD_IMAGE + "\nContainerName=dns-alternative\n"
    updated = replace_image(source, NEW_IMAGE)
    assert image_line(updated)[0] == NEW_IMAGE
    assert "ContainerName=dns-alternative\n" in updated
    for bad_image in (
        "busybox:latest",
        "ghcr.io/thinkhao/dns-alternative-prototype:latest",
        "ghcr.io/thinkhao/dns-alternative-prototype:candidate-a8747bd",
        f"ghcr.io/thinkhao/dns-alternative-prototype:v{APP_VERSION};echo bad",
    ):
        try:
            replace_image(source, bad_image)
        except UpgradeError:
            pass
        else:
            raise AssertionError("non-official or malformed image was accepted")

    with tempfile.TemporaryDirectory(prefix="dns-quadlet-offline-image-") as directory:
        archive = Path(directory) / f"dns-alternative-v{APP_VERSION}-linux-amd64.tar.gz"
        archive.write_bytes(b"verified offline release archive")
        checksum_file = Path(f"{archive}.sha256")
        checksum_file.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n", encoding="ascii")
        commands: list[list[str]] = []

        def fake_podman(command: list[str], *, check: bool = True) -> CompletedProcess[str]:
            commands.append(command)
            if command == ["podman", "image", "exists", NEW_IMAGE]:
                return CompletedProcess(command, 0, "", "")
            if command[:3] == ["podman", "info", "--format"]:
                return CompletedProcess(command, 0, "amd64\n", "")
            if command[:3] == ["podman", "image", "inspect"]:
                return CompletedProcess(command, 0, "amd64\n", "")
            return CompletedProcess(command, 0, "", "")

        with patch("deploy.podman.upgrade_image._run", side_effect=fake_podman):
            load_offline_archive("podman", NEW_IMAGE, archive)
        assert commands[0] == ["podman", "load", "--input", str(archive)]
        assert ["podman", "image", "exists", NEW_IMAGE] in commands

        checksum_file.write_text(f"{'0' * 64}  {archive.name}\n", encoding="ascii")
        commands.clear()
        try:
            with patch("deploy.podman.upgrade_image._run", side_effect=fake_podman):
                load_offline_archive("podman", NEW_IMAGE, archive)
        except UpgradeError as exc:
            assert "SHA256" in str(exc)
        else:
            raise AssertionError("mismatched offline archive checksum was accepted")
        assert not commands

        def wrong_arch_podman(command: list[str], *, check: bool = True) -> CompletedProcess[str]:
            if command[:3] == ["podman", "info", "--format"]:
                return CompletedProcess(command, 0, "amd64\n", "")
            if command[:3] == ["podman", "image", "inspect"]:
                return CompletedProcess(command, 0, "arm64\n", "")
            return fake_podman(command, check=check)

        checksum_file.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n", encoding="ascii")
        try:
            with patch("deploy.podman.upgrade_image._run", side_effect=wrong_arch_podman):
                load_offline_archive("podman", NEW_IMAGE, archive)
        except UpgradeError as exc:
            assert "架构不匹配" in str(exc)
        else:
            raise AssertionError("offline archive with the wrong architecture was accepted")

    with tempfile.TemporaryDirectory(prefix="dns-quadlet-upgrade-") as directory:
        root = Path(directory)
        unit = root / "dns-alternative.container"
        backup_dir = root / "backups"
        unit.write_text(source, encoding="utf-8")
        events: list[str] = []
        backup = apply_image_update(
            unit,
            NEW_IMAGE,
            backup_dir,
            daemon_reload=lambda: events.append("reload"),
            restart_service=lambda: events.append("restart"),
            check_ready=lambda version: events.append(f"ready:{version}"),
            now=lambda: datetime(2026, 12, 12, tzinfo=timezone.utc),
        )
        assert backup is not None and backup.read_text(encoding="utf-8") == source
        assert image_line(unit.read_text(encoding="utf-8"))[0] == NEW_IMAGE
        assert events == ["reload", "restart", f"ready:{APP_VERSION}"]

    with tempfile.TemporaryDirectory(prefix="dns-quadlet-rollback-") as directory:
        root = Path(directory)
        unit = root / "dns-alternative.container"
        backup_dir = root / "backups"
        unit.write_text(source, encoding="utf-8")
        events = []

        def check_ready(version: str | None) -> None:
            events.append(f"ready:{version}")
            if version == APP_VERSION:
                raise TimeoutError("dnsdist backend not ready")

        try:
            apply_image_update(
                unit,
                NEW_IMAGE,
                backup_dir,
                daemon_reload=lambda: events.append("reload"),
                restart_service=lambda: events.append("restart"),
                check_ready=check_ready,
                now=lambda: datetime(2026, 12, 12, tzinfo=timezone.utc),
            )
        except UpgradeError as exc:
            assert "已恢复镜像" in str(exc)
        else:
            raise AssertionError("failed readiness check did not trigger rollback")
        assert image_line(unit.read_text(encoding="utf-8"))[0] == OLD_IMAGE
        assert events == [
            "reload", "restart", f"ready:{APP_VERSION}",
            "reload", "restart", "ready:9.9.9",
        ]

    attempts = 0

    def eventually_ready() -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TimeoutError("backend still starting")

    wait_for_ready(eventually_ready, timeout_seconds=1, retry_interval=0.001)
    assert attempts == 3

    class HealthResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self) -> bytes:
            return json.dumps({"ok": True, "version": APP_VERSION, "dns_runtime": {"running": True}}).encode()

    class HealthOpener:
        def open(self, _request, timeout: float):
            assert timeout == 2
            return HealthResponse()

    commands: list[list[str]] = []

    def fake_run(command: list[str]) -> CompletedProcess[str]:
        commands.append(command)
        return CompletedProcess(command, 0, "192.0.2.123\n", "")

    with patch("deploy.podman.upgrade_image.build_opener", return_value=HealthOpener()), patch(
        "deploy.podman.upgrade_image._run", side_effect=fake_run
    ):
        _wait_for_ready(
            "http://127.0.0.1:8765/api/health",
            "127.0.0.1",
            53,
            "example.com",
            "dig",
            1,
            0.01,
            APP_VERSION,
        )
    assert len(commands) == 2 and "+tcp" not in commands[0] and "+tcp" in commands[1]

    print('{"result":"PASS","quadlet_image_replacement":true,"automatic_rollback":true,"api_udp_tcp_readiness":true,"readiness_retry":true,"offline_archive_checksum_and_platform":true}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
