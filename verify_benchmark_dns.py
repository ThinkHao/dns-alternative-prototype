#!/usr/bin/env python3
"""Exercise the DNS benchmark CLI against an isolated local runtime."""

from __future__ import annotations

import json
import importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import dns.message
import dns.rdatatype
import dns.rrset

import server
from dns_runtime import DnsRuntime


def available_dns_port() -> int:
    # Use a fixed high-port range below common OS ephemeral ranges. On Windows,
    # ephemeral TCP ports can overlap UDP-excluded ranges and fail every paired bind.
    for port in range(30_000, 30_128):
        tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp_socket.bind(("127.0.0.1", port))
            udp_socket.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            tcp_socket.close()
            udp_socket.close()
    raise OSError("Unable to reserve a shared DNS UDP/TCP test port.")


def verify_isolated_dnsdist_path_config() -> None:
    path = Path(__file__).parent / "deploy" / "podman" / "isolated_benchmark.py"
    spec = importlib.util.spec_from_file_location("isolated_dns_benchmark", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load the isolated DNS benchmark helper.")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    client_cidrs = helper.validate_client_cidrs(["172.20.19.1/32"], "172.20.19.113")
    config = helper.render_dnsdist_config("172.20.19.113", client_cidrs, 15354, "127.0.0.1:15355")
    assert 'setLocal("172.20.19.113:15354")' in config
    assert '"172.20.19.1/32"' in config
    assert 'address="127.0.0.1:15355", useProxyProtocol=true' in config
    try:
        helper.validate_client_cidrs([], "172.20.19.113")
    except helper.BenchmarkError:
        pass
    else:
        raise AssertionError("The full-path benchmark must require an explicit remote-client ACL.")
    try:
        helper.validate_client_cidrs(["8.8.8.8/32"], "172.20.19.113")
    except helper.BenchmarkError:
        pass
    else:
        raise AssertionError("The full-path benchmark must reject public client CIDRs.")


def metrics_payload(
    tcp_query_count: int,
    cache_hits: int,
    upstream_results: dict | None = None,
    coalesced_queries: int = 0,
    query_log_dropped: int = 0,
) -> str:
    lines = []
    histogram_specs = (
        ("dns_alternative_dns_query_duration_seconds", ("udp", "tcp", "dot"), "tcp", tcp_query_count, "0.005"),
        ("dns_alternative_dns_handler_duration_seconds", ("udp", "tcp", "dot"), "tcp", tcp_query_count, "0.01"),
        ("dns_alternative_dns_worker_dispatch_wait_seconds", ("udp", "tcp", "dot"), "tcp", 4 if tcp_query_count else 0, "0.005"),
        ("dns_alternative_upstream_query_duration_seconds", ("udp", "tls", "doh"), "udp", 0, "0.005"),
    )
    bounds = ("0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "+Inf")
    for metric, transports, active_transport, count, p95_bound in histogram_specs:
        for transport in transports:
            active_count = count if transport == active_transport else 0
            lines.extend(
                f'{metric}_bucket{{transport="{transport}",le="{bound}"}} {active_count if bound == "+Inf" or float(bound) >= float(p95_bound) else 0}'
                for bound in bounds
            )
            lines.append(f'{metric}_count{{transport="{transport}"}} {active_count}')
            lines.append(f'{metric}_sum{{transport="{transport}"}} {active_count * 0.001}')
    lines.extend((
        f"dns_alternative_cache_hits_total {cache_hits}",
        "dns_alternative_cache_misses_total 5",
        f"dns_alternative_cache_coalesced_queries_total {coalesced_queries}",
        "dns_alternative_query_log_write_errors_total 0",
        f"dns_alternative_query_log_dropped_total {query_log_dropped}",
        "dns_alternative_query_log_queue_depth 0",
        "dns_alternative_dns_udp_socket_receive_buffer_requested_bytes 4194304",
        "dns_alternative_dns_udp_socket_receive_buffer_effective_bytes 524288",
        'dns_alternative_dns_worker_queue_depth{transport="tcp"} 0',
    ))
    upstream_results = upstream_results or {}
    for transport in ("udp", "tls", "doh"):
        counters = upstream_results.get(transport, {})
        for counter_name in ("attempts", "responses", "transport_errors", "servfails"):
            lines.append(
                f'dns_alternative_upstream_{counter_name}_total{{transport="{transport}"}} {counters.get(counter_name, 0)}'
            )
    return "\n".join(lines) + "\n"


def verify_static_suffix_match_reuse(runtime: DnsRuntime) -> None:
    db = sqlite3.connect(server.DB_PATH)
    try:
        db.execute(
            "INSERT INTO policies(name,domain,network,line,priority,action_type,target,ttl,schedule_json,expires_on,status,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            ("benchmark suffix", "*.bench.example.test", "127.0.0.0/8", "bench", 999, "answer", "192.0.2.44", 30, "", "", "启用", "2026-12-14T00:00:00+08:00"),
        )
        db.commit()
    finally:
        db.close()
    runtime.invalidate_query_config()
    assert not runtime._query_config()["has_dynamic_policies"]
    runtime._active_blocklists()

    calls = [0]
    calls_lock = threading.Lock()
    original_match = runtime._matching_policies

    def counted_match(*args, **kwargs):
        with calls_lock:
            calls[0] += 1
        return original_match(*args, **kwargs)

    runtime._matching_policies = counted_match
    try:
        for protocol in ("udp", "tcp"):
            for index in range(3):
                query = dns.message.make_query(f"{protocol}-{index}.bench.example.test", "A")
                if protocol == "udp":
                    response = dns.query.udp(query, "127.0.0.1", port=runtime.port, timeout=2)
                else:
                    response = dns.query.tcp(query, "127.0.0.1", port=runtime.port, timeout=2)
                assert response.answer[0][0].address == "192.0.2.44"
        assert calls[0] == 6, f"static suffix policy matched {calls[0]} times for 6 unique DNS queries"
    finally:
        runtime._matching_policies = original_match
        db = sqlite3.connect(server.DB_PATH)
        try:
            db.execute("DELETE FROM policies WHERE name=?", ("benchmark suffix",))
            db.commit()
        finally:
            db.close()
        runtime.invalidate_query_config()
        runtime._query_config()
        runtime._active_blocklists()


def main() -> None:
    verify_isolated_dnsdist_path_config()
    original_db_path = server.DB_PATH
    with tempfile.TemporaryDirectory() as temp_dir:
        server.DB_PATH = Path(temp_dir) / "benchmark.sqlite3"
        server.init_db()
        runtime = DnsRuntime(server.DB_PATH, host="127.0.0.1", port=available_dns_port())
        observed_names: list[str] = []
        observed_edns: list[tuple[int, int, int]] = []
        observed_udp_ports: list[int] = []
        observed_udp_ports_lock = threading.Lock()

        def answer(wire: bytes, _client_ip: str, transport: str = "udp") -> bytes:
            query = dns.message.from_wire(wire)
            observed_names.append(query.question[0].name.to_text())
            observed_edns.append((query.edns, query.payload, query.ednsflags))
            response = dns.message.make_response(query)
            if query.question[0].rdtype == dns.rdatatype.A:
                response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.10"))
            return response.to_wire()

        runtime.start()

        class MetricsHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                index = min(self.server.request_count, len(self.server.snapshots) - 1)
                body = self.server.snapshots[index].encode()
                self.server.request_count += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args) -> None:
                pass

        metrics_server = ThreadingHTTPServer(("127.0.0.1", 0), MetricsHandler)
        metrics_server.snapshots = [
            metrics_payload(0, 100, {
                "udp": {"attempts": 10, "responses": 8, "transport_errors": 2, "servfails": 1},
                "tls": {"attempts": 5, "responses": 5, "transport_errors": 0, "servfails": 0},
            }, coalesced_queries=2),
            metrics_payload(34, 133, {
                "udp": {"attempts": 14, "responses": 11, "transport_errors": 2, "servfails": 2},
                "tls": {"attempts": 8, "responses": 8, "transport_errors": 0, "servfails": 0},
                "doh": {"attempts": 2, "responses": 1, "transport_errors": 1, "servfails": 0},
            }, coalesced_queries=6, query_log_dropped=7),
        ]
        metrics_server.request_count = 0
        metrics_thread = threading.Thread(target=metrics_server.serve_forever, daemon=True)
        metrics_thread.start()
        tls_metrics_server = ThreadingHTTPServer(("127.0.0.1", 0), MetricsHandler)
        tls_metrics_server.snapshots = [metrics_payload(0, 0), metrics_payload(0, 4)]
        tls_metrics_server.request_count = 0
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.load_cert_chain(
            Path(__file__).with_name("testdata") / "dot-test-cert.pem",
            Path(__file__).with_name("testdata") / "dot-test-key.pem",
        )
        tls_metrics_server.socket = tls_context.wrap_socket(tls_metrics_server.socket, server_side=True)
        tls_metrics_thread = threading.Thread(target=tls_metrics_server.serve_forever, daemon=True)
        tls_metrics_thread.start()
        try:
            verify_static_suffix_match_reuse(runtime)
            runtime.answer = answer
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
            original_query_config = runtime._query_config_snapshot
            original_blocklist_cache = runtime._blocklist_cache_snapshot
            runtime._active_blocklists()
            cached_group = {
                "name": "benchmark-default",
                "transport": "udp",
                "tls_server_name": "",
                "source_address": "",
                "trust_dnssec_ad": False,
                "_cache_server_key": (),
            }
            cache_config = {
                "exact_policies": {},
                "suffix_policies": {},
                "zones_by_name": {},
                "default_group": cached_group,
            }
            runtime._query_config_snapshot = (time.monotonic(), cache_config)
            runtime._blocklist_cache_snapshot = (True, [])
            cached_query = dns.message.make_query("bench.example.test", "A")
            cached_fields = runtime._simple_query_fields(cached_query.to_wire())
            assert cached_fields is not None
            cached_key = runtime._cache_key_from_fields(
                cached_group,
                0,
                cached_fields[1],
                cached_fields[2],
                cached_fields[4],
                cached_fields[5],
                cached_fields[6],
                cached_fields[7],
                cached_fields[8],
            )
            cached_answer = dns.message.make_response(cached_query)
            cached_answer.answer.append(dns.rrset.from_text("bench.example.test.", 30, "IN", "A", "192.0.2.10"))
            runtime._cache_store(cached_key, cached_answer)
            tcp_dispatches_before_cache_run = runtime.worker_dispatch_wait_stats()["tcp"]["count"]
            with runtime._lock:
                cache_hits_before_cache_run = runtime._cache_hits
            try:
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
                        "--type", "A",
                        "--metrics-url", f"http://127.0.0.1:{metrics_server.server_port}/metrics",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                tcp_dispatches_after_cache_run = runtime.worker_dispatch_wait_stats()["tcp"]["count"]
                with runtime._lock:
                    cache_hits_after_cache_run = runtime._cache_hits
            finally:
                runtime._query_config_snapshot = original_query_config
                runtime._blocklist_cache_snapshot = original_blocklist_cache
            untrusted_tls_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "udp",
                    "--queries", "1",
                    "--concurrency", "1",
                    "--warmup", "0",
                    "--name", "tls-metrics-bench.example.test",
                    "--metrics-url", f"https://localhost:{tls_metrics_server.server_port}/metrics",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            insecure_tls_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "udp",
                    "--queries", "1",
                    "--concurrency", "1",
                    "--warmup", "0",
                    "--name", "tls-metrics-bench.example.test",
                    "--metrics-url", f"https://localhost:{tls_metrics_server.server_port}/metrics",
                    "--metrics-insecure",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            tls_metrics_server.request_count = 0
            trusted_tls_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "udp",
                    "--queries", "4",
                    "--concurrency", "2",
                    "--warmup", "0",
                    "--name", "tls-metrics-bench.example.test",
                    "--unique-names",
                    "--type", "A",
                    "--metrics-url", f"https://localhost:{tls_metrics_server.server_port}/metrics",
                    "--metrics-ca", str(Path(__file__).with_name("testdata") / "dot-test-cert.pem"),
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            parallel_reused_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "tcp",
                    "--tcp-connection", "reuse",
                    "--queries", "128",
                    "--concurrency", "128",
                    "--warmup", "12",
                    "--name", "parallel-bench.example.test",
                    "--unique-names",
                    "--type", "A",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            edns_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "both",
                    "--tcp-connection", "reuse",
                    "--queries", "16",
                    "--concurrency", "4",
                    "--warmup", "2",
                    "--name", "edns-bench.example.test",
                    "--unique-names",
                    "--type", "A",
                    "--edns",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            edns_observed = observed_edns[-36:]
            original_udp_finish_request = runtime.udp_server.finish_request

            def observe_udp_port(request, client_address) -> None:
                with observed_udp_ports_lock:
                    observed_udp_ports.append(client_address[1])
                original_udp_finish_request(request, client_address)

            runtime.udp_server.finish_request = observe_udp_port
            reused_udp_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "udp",
                    "--udp-engine", "threaded",
                    "--udp-socket", "reuse",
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
            async_udp_port_start = len(observed_udp_ports)
            async_udp_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "udp",
                    "--queries", "128",
                    "--concurrency", "128",
                    "--warmup", "2",
                    "--name", "async-bench.example.test",
                    "--unique-names",
                    "--type", "A",
                    "--edns",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            async_udp_port_end = len(observed_udp_ports)
            mixed_ratio_name_start = len(observed_names)
            mixed_ratio_udp_port_start = len(observed_udp_ports)
            mixed_ratio_result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).with_name("benchmark_dns.py")),
                    "--server", "127.0.0.1",
                    "--port", str(runtime.port),
                    "--protocol", "both",
                    "--queries", "100",
                    "--concurrency", "4",
                    "--warmup", "2",
                    "--name", "mixed-bench.example.test",
                    "--unique-ratio-percent", "15",
                    "--type", "A",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            mixed_ratio_observed_names = observed_names[mixed_ratio_name_start:]
        finally:
            metrics_server.shutdown()
            metrics_server.server_close()
            metrics_thread.join(timeout=2)
            tls_metrics_server.shutdown()
            tls_metrics_server.server_close()
            tls_metrics_thread.join(timeout=2)
            runtime.stop()
            server.DB_PATH = original_db_path
        if result.returncode:
            raise AssertionError(result.stderr or result.stdout or "DNS benchmark command failed")
        reports = [json.loads(line) for line in result.stdout.splitlines()]
        assert len(reports) == 2
        assert {report["protocol"] for report in reports} == {"UDP", "TCP"}
        for report in reports:
            client_cpu = report["client_cpu"]
            assert client_cpu["cpu_seconds"] >= 0
            assert client_cpu["wall_seconds"] > 0
            assert client_cpu["average_cores"] >= 0
            assert client_cpu["scope"] == "includes_warmup_and_connection_setup; excludes_metrics_scrapes"
        tcp_report = next(report for report in reports if report["protocol"] == "TCP")
        udp_report = next(report for report in reports if report["protocol"] == "UDP")
        assert tcp_report["tcp_connection_mode"] == "new"
        assert tcp_report["tcp_connection_setup_included"]
        assert udp_report["tcp_connection_mode"] == "not-applicable"
        assert not udp_report["tcp_connection_setup_included"]
        assert udp_report["udp_engine"] == "asyncio"
        assert udp_report["udp_socket_mode"] == "async-shared"
        assert not udp_report["udp_socket_setup_included"]
        assert reused_result.returncode == 0, reused_result.stderr or reused_result.stdout
        assert tcp_dispatches_before_cache_run > 0
        assert tcp_dispatches_after_cache_run == tcp_dispatches_before_cache_run
        assert cache_hits_after_cache_run - cache_hits_before_cache_run == 34
        reused_reports = [json.loads(line) for line in reused_result.stdout.splitlines()]
        assert len(reused_reports) == 1 and reused_reports[0]["protocol"] == "TCP"
        assert reused_reports[0]["tcp_connection_mode"] == "reuse"
        assert not reused_reports[0]["tcp_connection_setup_included"]
        assert reused_reports[0]["success"] == 32 and not reused_reports[0]["errors"]
        assert reused_reports[0]["rcode_counts"] == {"NOERROR": 32}
        assert parallel_reused_result.returncode == 0, parallel_reused_result.stderr or parallel_reused_result.stdout
        parallel_reused_reports = [json.loads(line) for line in parallel_reused_result.stdout.splitlines()]
        assert len(parallel_reused_reports) == 1
        assert parallel_reused_reports[0]["success"] == 128 and not parallel_reused_reports[0]["errors"]
        assert parallel_reused_reports[0]["warmup_failures"] == 0
        assert parallel_reused_reports[0]["rcode_counts"] == {"NOERROR": 128}
        server_metrics = reused_reports[0]["server_metrics"]
        assert server_metrics["histograms"]["dns_query"] == {
            "count": 34,
            "p95_bucket_seconds": 0.005,
            "mean_seconds": 0.001,
        }
        assert server_metrics["histograms"]["worker_dispatch"]["count"] == 4
        assert server_metrics["counter_deltas"]["cache_hits"] == 33
        assert server_metrics["counter_deltas"]["cache_coalesced_queries"] == 4
        assert server_metrics["counter_deltas"]["cache_hit_ratio_percent"] == 89.19
        assert server_metrics["counter_deltas"]["query_log_dropped"] == 7
        assert server_metrics["counter_deltas"]["upstream_results"] == {
            "udp": {"attempts": 4, "responses": 3, "transport_errors": 0, "servfails": 1},
            "tls": {"attempts": 3, "responses": 3, "transport_errors": 0, "servfails": 0},
            "doh": {"attempts": 2, "responses": 1, "transport_errors": 1, "servfails": 0},
        }
        assert server_metrics["gauges_after"]["query_log_queue_depth"] == 0
        assert server_metrics["gauges_after"]["udp_socket_receive_buffer_requested_bytes"] == 4194304
        assert server_metrics["gauges_after"]["udp_socket_receive_buffer_effective_bytes"] == 524288
        assert untrusted_tls_result.returncode != 0
        assert "CERTIFICATE_VERIFY_FAILED" in untrusted_tls_result.stderr
        assert insecure_tls_result.returncode == 0, insecure_tls_result.stderr or insecure_tls_result.stdout
        insecure_tls_reports = [json.loads(line) for line in insecure_tls_result.stdout.splitlines()]
        assert len(insecure_tls_reports) == 1
        assert insecure_tls_reports[0]["success"] == 1 and not insecure_tls_reports[0]["errors"]
        assert insecure_tls_reports[0]["server_metrics"]["counter_deltas"]["cache_hits"] == 4
        assert trusted_tls_result.returncode == 0, trusted_tls_result.stderr or trusted_tls_result.stdout
        trusted_tls_reports = [json.loads(line) for line in trusted_tls_result.stdout.splitlines()]
        assert len(trusted_tls_reports) == 1
        assert trusted_tls_reports[0]["success"] == 4 and not trusted_tls_reports[0]["errors"]
        assert trusted_tls_reports[0]["server_metrics"]["counter_deltas"]["cache_hits"] == 4
        assert edns_result.returncode == 0, edns_result.stderr or edns_result.stdout
        edns_reports = [json.loads(line) for line in edns_result.stdout.splitlines()]
        assert len(edns_reports) == 2 and {report["protocol"] for report in edns_reports} == {"UDP", "TCP"}
        assert all(report["edns"] and report["success"] == 16 and not report["errors"] for report in edns_reports)
        assert len(edns_observed) == 36 and set(edns_observed) == {(0, 1232, 0)}
        assert reused_udp_result.returncode == 0, reused_udp_result.stderr or reused_udp_result.stdout
        reused_udp_reports = [json.loads(line) for line in reused_udp_result.stdout.splitlines()]
        assert len(reused_udp_reports) == 1 and reused_udp_reports[0]["protocol"] == "UDP"
        assert reused_udp_reports[0]["udp_socket_mode"] == "reuse"
        assert not reused_udp_reports[0]["udp_socket_setup_included"]
        assert reused_udp_reports[0]["success"] == 32 and not reused_udp_reports[0]["errors"]
        assert reused_udp_reports[0]["rcode_counts"] == {"NOERROR": 32}
        assert async_udp_result.returncode == 0, async_udp_result.stderr or async_udp_result.stdout
        async_udp_reports = [json.loads(line) for line in async_udp_result.stdout.splitlines()]
        assert len(async_udp_reports) == 1
        async_udp_report = async_udp_reports[0]
        assert async_udp_report["udp_engine"] == "asyncio"
        assert async_udp_report["udp_socket_mode"] == "async-shared"
        assert not async_udp_report["udp_socket_setup_included"]
        assert async_udp_report["edns"] and async_udp_report["success"] == 128 and not async_udp_report["errors"]
        assert async_udp_report["warmup_failures"] == 0
        assert async_udp_report["rcode_counts"] == {"NOERROR": 128}
        assert mixed_ratio_udp_port_start == 34 + 130
        assert len(set(observed_udp_ports[:34])) == 4
        assert len(set(observed_udp_ports[async_udp_port_start:async_udp_port_end])) == 1
        assert all(report["unique_names"] for report in reports)
        assert all(report["success"] == 32 and not report["errors"] for report in reports)
        assert all(report["rcode_counts"] == {"NOERROR": 32} for report in reports)
        assert mixed_ratio_name_start == 413
        assert len(set(observed_names[:mixed_ratio_name_start])) == mixed_ratio_name_start
        assert mixed_ratio_result.returncode == 0, mixed_ratio_result.stderr or mixed_ratio_result.stdout
        mixed_ratio_reports = [json.loads(line) for line in mixed_ratio_result.stdout.splitlines()]
        assert len(mixed_ratio_reports) == 2
        assert all(report["unique_ratio_percent"] == 15 for report in mixed_ratio_reports)
        assert all(report["unique_query_count"] == 15 and report["success"] == 100 for report in mixed_ratio_reports)
        mixed_unique_names = [
            name for name in mixed_ratio_observed_names
            if name.startswith("bench-") and name.endswith(".mixed-bench.example.test.")
        ]
        assert len(mixed_unique_names) == 30 and len(set(mixed_unique_names)) == 30
        assert all(name == "mixed-bench.example.test." or name.endswith(".mixed-bench.example.test.") for name in mixed_ratio_observed_names)
        print(json.dumps({"result": "PASS", "udp_tcp_benchmark_cli": True, "mixed_cache_ratio_exact": True, "auto_udp_engine_low_concurrency": "asyncio", "auto_udp_engine_high_concurrency": "asyncio", "async_udp_concurrency": 128, "parallel_tcp_connection_reuse": True, "cached_tcp_queries_bypass_worker_dispatch": True, "full_path_dnsdist_acl_proxy_v2": True, "insecure_metrics_tls": True}, ensure_ascii=False))


if __name__ == "__main__":
    main()
