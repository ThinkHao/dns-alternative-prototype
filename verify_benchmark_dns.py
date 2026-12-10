#!/usr/bin/env python3
"""Exercise the DNS benchmark CLI against an isolated local runtime."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import dns.message
import dns.rdatatype
import dns.rrset

import server
from dns_runtime import DnsRuntime


def available_dns_port() -> int:
    for _ in range(128):
        tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp_socket.bind(("127.0.0.1", 0))
            port = int(tcp_socket.getsockname()[1])
            udp_socket.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            tcp_socket.close()
            udp_socket.close()
    raise OSError("Unable to reserve a shared DNS UDP/TCP test port.")


def main() -> None:
    original_db_path = server.DB_PATH
    with tempfile.TemporaryDirectory() as temp_dir:
        server.DB_PATH = Path(temp_dir) / "benchmark.sqlite3"
        server.init_db()
        runtime = DnsRuntime(server.DB_PATH, host="127.0.0.1", port=available_dns_port())
        observed_names: list[str] = []

        def answer(wire: bytes, _client_ip: str, transport: str = "udp") -> bytes:
            query = dns.message.from_wire(wire)
            observed_names.append(query.question[0].name.to_text())
            response = dns.message.make_response(query)
            if query.question[0].rdtype == dns.rdatatype.A:
                response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.10"))
            return response.to_wire()

        runtime.answer = answer
        runtime.start()
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "both",
                    "--queries", "32",
                    "--concurrency", "4",
                    "--warmup", "2",
                    "--name", "bench.example.test",
                    "--unique-names",
                    "--type", "A",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            reused_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "tcp",
                    "--tcp-connection", "reuse",
                    "--queries", "32",
                    "--concurrency", "4",
                    "--warmup", "2",
                    "--name", "bench.example.test",
                    "--unique-names",
                    "--type", "A",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
        finally:
            runtime.stop()
            server.DB_PATH = original_db_path
        if result.returncode:
            raise AssertionError(result.stderr or result.stdout or "DNS benchmark command failed")
        reports = [json.loads(line) for line in result.stdout.splitlines()]
        assert len(reports) == 2
        assert {report["protocol"] for report in reports} == {"UDP", "TCP"}
        tcp_report = next(report for report in reports if report["protocol"] == "TCP")
        udp_report = next(report for report in reports if report["protocol"] == "UDP")
        assert tcp_report["tcp_connection_mode"] == "new"
        assert tcp_report["tcp_connection_setup_included"]
        assert udp_report["tcp_connection_mode"] == "not-applicable"
        assert not udp_report["tcp_connection_setup_included"]
        assert reused_result.returncode == 0, reused_result.stderr or reused_result.stdout
        reused_reports = [json.loads(line) for line in reused_result.stdout.splitlines()]
        assert len(reused_reports) == 1 and reused_reports[0]["protocol"] == "TCP"
        assert reused_reports[0]["tcp_connection_mode"] == "reuse"
        assert not reused_reports[0]["tcp_connection_setup_included"]
        assert reused_reports[0]["success"] == 32 and not reused_reports[0]["errors"]
        assert reused_reports[0]["rcode_counts"] == {"NOERROR": 32}
        assert all(report["unique_names"] for report in reports)
        assert all(report["success"] == 32 and not report["errors"] for report in reports)
        assert all(report["rcode_counts"] == {"NOERROR": 32} for report in reports)
        assert len(observed_names) == 102
        assert len(set(observed_names)) == len(observed_names)
        print(json.dumps({"result": "PASS", "udp_tcp_benchmark_cli": True}, ensure_ascii=False))


if __name__ == "__main__":
    main()
