"""Exercise dnsdist candidate validation, atomic install, and rollback behavior."""

from __future__ import annotations

import sys
import argparse
import subprocess
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "deploy" / "dnsdist"))

from apply_candidate import ApplyError, apply_candidate, validate_candidate, wait_for_health
from dnsdist_compiler import compile_lab_config
import dns.message
import dns.query
import dns.rdatatype


def _candidate() -> str:
    artifact = {"schema_version": "dns-policy/v1", "policies": []}
    return compile_lab_config(artifact)["config"] + "\n"


class CandidateValidationTests(unittest.TestCase):
    def test_compiler_output_is_accepted(self) -> None:
        validate_candidate(_candidate())

    def test_non_loopback_or_extra_lua_is_rejected(self) -> None:
        for text in (
            _candidate().replace('127.0.0.1:5300', '0.0.0.0:53'),
            _candidate() + "\nos.execute('touch /tmp/untrusted')\n",
            _candidate().replace(
                'newServer({address="127.0.0.1:5399"})',
                'newServer({address="127.0.0.1:5399"}); os.execute("touch /tmp/untrusted")',
            ),
        ):
            with self.subTest(text=text[-60:]):
                with self.assertRaises(ApplyError):
                    validate_candidate(text)


class CandidateHealthTests(unittest.TestCase):
    def test_retries_until_dnsdist_is_ready(self) -> None:
        attempts = 0

        def check_once() -> None:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise ApplyError("not ready")

        wait_for_health(check_once, timeout_seconds=1, retry_interval=0)
        self.assertEqual(attempts, 3)

    def test_reports_failure_after_timeout(self) -> None:
        def check_once() -> None:
            raise ApplyError("no answer")

        with self.assertRaisesRegex(ApplyError, "no answer"):
            wait_for_health(check_once, timeout_seconds=0, retry_interval=0)


class CandidateTransactionTests(unittest.TestCase):
    def test_success_syntax_checks_then_atomically_installs_and_backs_up(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "dnsdist.conf"
            backups = root / "backups"
            config.write_text("old config\n", encoding="utf-8")
            events: list[str] = []

            backup = apply_candidate(
                _candidate(), config, backups,
                validate_file=lambda path: events.append(f"check:{path.exists()}"),
                service_is_active=lambda: True,
                start_service=lambda: events.append("start"),
                restart_service=lambda: events.append("restart"),
                stop_service=lambda: events.append("stop"),
                health_check=lambda: events.append("health"),
                now=lambda: datetime(2026, 12, 4, 17, 0, 0),
            )

            self.assertEqual(config.read_text(encoding="utf-8"), _candidate())
            self.assertIsNotNone(backup)
            self.assertEqual(backup.read_text(encoding="utf-8"), "old config\n")
            self.assertEqual(events, ["check:True", "restart", "health"])

    def test_health_failure_restores_previous_file_and_restarts_old_service(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "dnsdist.conf"
            config.write_text("old config\n", encoding="utf-8")
            events: list[str] = []

            def fail_health() -> None:
                events.append("health")
                raise RuntimeError("query failed")

            with self.assertRaisesRegex(ApplyError, "已恢复原状态"):
                apply_candidate(
                    _candidate(), config, root / "backups",
                    validate_file=lambda _path: events.append("check"),
                    service_is_active=lambda: True,
                    start_service=lambda: events.append("start"),
                    restart_service=lambda: events.append("restart"),
                    stop_service=lambda: events.append("stop"),
                    health_check=fail_health,
                )

            self.assertEqual(config.read_text(encoding="utf-8"), "old config\n")
            self.assertEqual(events, ["check", "restart", "health", "restart"])

    def test_syntax_failure_does_not_touch_active_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "dnsdist.conf"
            config.write_text("old config\n", encoding="utf-8")
            events: list[str] = []

            def fail_syntax(_path: Path) -> None:
                events.append("check")
                raise RuntimeError("syntax error")

            with self.assertRaisesRegex(RuntimeError, "syntax error"):
                apply_candidate(
                    _candidate(), config, root / "backups",
                    validate_file=fail_syntax,
                    service_is_active=lambda: events.append("active") or True,
                    start_service=lambda: events.append("start"),
                    restart_service=lambda: events.append("restart"),
                    stop_service=lambda: events.append("stop"),
                    health_check=lambda: events.append("health"),
                )

            self.assertEqual(config.read_text(encoding="utf-8"), "old config\n")
            self.assertEqual(events, ["check"])

    def test_failed_first_start_removes_candidate_and_stops_service(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "dnsdist.conf"
            events: list[str] = []

            def fail_health() -> None:
                raise RuntimeError("no answer")

            with self.assertRaises(ApplyError):
                apply_candidate(
                    _candidate(), config, root / "backups",
                    validate_file=lambda _path: None,
                    service_is_active=lambda: False,
                    start_service=lambda: events.append("start"),
                    restart_service=lambda: events.append("restart"),
                    stop_service=lambda: events.append("stop"),
                    health_check=fail_health,
                )

            self.assertFalse(config.exists())
            self.assertEqual(events, ["start", "stop"])


def _dnsdist_answer(port: int) -> list[str]:
    query = dns.message.make_query("managed-candidate.test", dns.rdatatype.A)
    response = dns.query.udp(query, "127.0.0.1", port=port, timeout=1)
    return [record.address for rrset in response.answer for record in rrset if rrset.rdtype == dns.rdatatype.A]


def _run_dnsdist_transaction(binary: str) -> None:
    policy = {
        "id": 1,
        "name": "candidate-apply-smoke",
        "status": "启用",
        "priority": 100,
        "match": {"client_cidr": "127.0.0.1/32", "domain": "managed-candidate.test", "domain_mode": "exact"},
        "decision": {"type": "return_a", "address": "192.0.2.55"},
        "ttl_seconds": 30,
    }
    artifact = {"schema_version": "dns-policy/v1", "policies": [policy]}
    candidate = compile_lab_config(artifact)["config"] + "\n"
    active: dict[str, subprocess.Popen | None] = {"process": None}

    with tempfile.TemporaryDirectory(prefix="dnsdist-deploy-verify-") as directory:
        root = Path(directory)
        config_path = root / "dnsdist.conf"
        backup_dir = root / "backups"
        log_path = root / "dnsdist.log"

        def validate(path: Path) -> None:
            result = subprocess.run([binary, "--check-config", "--config", str(path)], capture_output=True, text=True, timeout=20, check=False)
            if result.returncode:
                raise RuntimeError(result.stderr or result.stdout or "dnsdist --check-config failed")

        def await_ready() -> None:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                process = active["process"]
                if process is not None and process.poll() is not None:
                    raise RuntimeError(log_path.read_text(encoding="utf-8"))
                try:
                    if _dnsdist_answer(5300):
                        return
                except Exception:
                    pass
                time.sleep(0.1)
            raise TimeoutError(f"dnsdist candidate did not answer:\n{log_path.read_text(encoding='utf-8')}")

        def start() -> None:
            with log_path.open("w", encoding="utf-8") as log_file:
                active["process"] = subprocess.Popen(
                    [binary, "--supervised", "--disable-syslog", "--config", str(config_path)],
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )
            await_ready()

        def stop() -> None:
            process = active["process"]
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            active["process"] = None

        def restart() -> None:
            stop()
            start()

        expected = {"address": "192.0.2.55"}

        def verify_expected() -> None:
            answers = _dnsdist_answer(5300)
            if answers != [expected["address"]]:
                raise RuntimeError(f"expected {expected['address']}, got {answers}")

        try:
            apply_candidate(
                candidate,
                config_path,
                backup_dir,
                validate_file=validate,
                service_is_active=lambda: bool(active["process"] and active["process"].poll() is None),
                start_service=start,
                restart_service=restart,
                stop_service=stop,
                health_check=verify_expected,
            )

            changed_policy = {**policy, "decision": {"type": "return_a", "address": "192.0.2.99"}}
            changed_config = compile_lab_config({"schema_version": "dns-policy/v1", "policies": [changed_policy]})["config"] + "\n"
            expected["address"] = "192.0.2.100"
            try:
                apply_candidate(
                    changed_config,
                    config_path,
                    backup_dir,
                    validate_file=validate,
                    service_is_active=lambda: bool(active["process"] and active["process"].poll() is None),
                    start_service=start,
                    restart_service=restart,
                    stop_service=stop,
                    health_check=verify_expected,
                )
            except ApplyError:
                pass
            else:
                raise AssertionError("deliberately mismatched health check did not trigger rollback")

            expected["address"] = "192.0.2.55"
            verify_expected()
            if config_path.read_text(encoding="utf-8") != candidate:
                raise AssertionError("failed candidate was not rolled back to the previous config")
        finally:
            stop()

    print("dnsdist isolated candidate apply, query, and automatic rollback: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dnsdist", help="Optionally run the transaction against a real dnsdist binary")
    args = parser.parse_args()
    unittest.main(argv=[sys.argv[0]], verbosity=2, exit=False)
    if args.dnsdist:
        _run_dnsdist_transaction(args.dnsdist)
