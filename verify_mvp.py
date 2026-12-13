"""Run a loopback-only end-to-end check of policy, DNS UDP/TCP, and logs."""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import csv
import ipaddress
import io
import json
import os
import queue
import socket
import socketserver
import ssl
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import urllib.error
import urllib.request
import http.cookiejar
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))
TEMP = tempfile.TemporaryDirectory(prefix="dns-mvp-verify-")
os.environ["DNS_ALT_DB_PATH"] = str(Path(TEMP.name) / "verify.sqlite3")

import dns.message
import dns.query
import dns.edns
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.tsigkeyring

import dns_runtime
import server
from dns_runtime import DnsRuntime, parse_proxy_v2_header


class _MockUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        request_count_lock = getattr(self.server, "request_count_lock", None)
        if request_count_lock is not None:
            with request_count_lock:
                self.server.request_count += 1
        response_delay_seconds = getattr(self.server, "response_delay_seconds", 0.0)
        if response_delay_seconds:
            time.sleep(response_delay_seconds)
        client_sources = getattr(self.server, "client_sources", None)
        if client_sources is not None:
            client_sources.put(self.client_address[0])
        sock.sendto(_mock_response(wire), self.client_address)


class _BlockingUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        self.server.release_requests.wait(5)
        sock.sendto(payload, self.client_address)


class _BlockingTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.release_requests.wait(5)
        self.request.sendall(b"ok")


class _IdleTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(1)


class _UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = False


class _IPv6UDPServer(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6
    daemon_threads = True
    allow_reuse_address = False


class _HealthTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        return


class _HealthTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False


class _DotUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            try:
                length_bytes = _socket_read_exactly(self.request, 2)
            except (OSError, AssertionError):
                return
            query_length = struct.unpack("!H", length_bytes)[0]
            try:
                query = dns.message.from_wire(_socket_read_exactly(self.request, query_length))
            except (OSError, AssertionError, dns.exception.DNSException):
                return
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.80"))
            wire = response.to_wire()
            try:
                self.request.sendall(struct.pack("!H", len(wire)) + wire)
            except OSError:
                return
            if query.question[0].name.to_text() == "close-after-answer.example.test.":
                return


class _DotUpstreamServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, server_address, cert_file: Path, key_file: Path):
        self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls_context.load_cert_chain(str(cert_file), str(key_file))
        self.connection_count = 0
        self.connection_count_lock = threading.Lock()
        super().__init__(server_address, _DotUpstreamHandler)

    def get_request(self):
        raw_socket, client_address = super().get_request()
        try:
            tls_socket = self.tls_context.wrap_socket(raw_socket, server_side=True)
        except (OSError, ssl.SSLError):
            raw_socket.close()
            raise
        with self.connection_count_lock:
            self.connection_count += 1
        return tls_socket, client_address


class _DoHUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        try:
            query = dns.message.from_wire(self.rfile.read(int(self.headers["Content-Length"])))
        except (ValueError, dns.exception.DNSException):
            self.send_error(400)
            return
        with self.server.query_count_lock:
            self.server.query_count += 1
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.81"))
        wire = response.to_wire()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(wire)))
        if query.question[0].name.to_text() == "close-after-answer.example.test.":
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(wire)

    def log_message(self, _format, *_args):
        return


class _DoHUpstreamServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, server_address, cert_file: Path, key_file: Path):
        self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls_context.set_alpn_protocols(["http/1.1"])
        self.tls_context.load_cert_chain(str(cert_file), str(key_file))
        self.connection_count = 0
        self.query_count = 0
        self.connection_count_lock = threading.Lock()
        self.query_count_lock = threading.Lock()
        self.peer_addresses: list[str] = []
        super().__init__(server_address, _DoHUpstreamHandler)

    def get_request(self):
        raw_socket, client_address = super().get_request()
        try:
            tls_socket = self.tls_context.wrap_socket(raw_socket, server_side=True)
        except (OSError, ssl.SSLError):
            raw_socket.close()
            raise
        with self.connection_count_lock:
            self.connection_count += 1
            self.peer_addresses.append(client_address[0])
        return tls_socket, client_address


class _HealthTCP6Server(_HealthTCPServer):
    address_family = socket.AF_INET6


class _HealthHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(503 if self.path == "/fail" else 200)
        self.end_headers()

    def log_message(self, fmt, *args):
        return


def _mock_response(wire: bytes) -> bytes:
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query, recursion_available=True)
    if query.question:
        question = query.question[0]
        qname = question.name.to_text().lower().rstrip(".")
        if qname == "missing.example.test":
            response.set_rcode(dns.rcode.NXDOMAIN)
            response.authority.append(dns.rrset.from_text("example.test.", 30, "IN", "SOA", "ns.example.test. hostmaster.example.test. 1 3600 600 86400 8"))
        elif qname == "untrusted-ad.example.test":
            response.flags |= dns.flags.AD
            if question.rdtype == dns.rdatatype.A:
                response.answer.append(dns.rrset.from_text(question.name, 30, "IN", "A", "203.0.113.8"))
        elif qname == "nodata.example.test":
            response.authority.append(dns.rrset.from_text("example.test.", 25, "IN", "SOA", "ns.example.test. hostmaster.example.test. 1 3600 600 86400 5"))
        elif qname == "missing-without-soa.example.test":
            response.set_rcode(dns.rcode.NXDOMAIN)
        elif question.rdtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(question.name, 30, "IN", "A", "203.0.113.8"))
        elif question.rdtype == dns.rdatatype.AAAA:
            response.answer.append(dns.rrset.from_text(question.name, 30, "IN", "AAAA", "2001:db8::8"))
    return response.to_wire()


def _verify_upstream_server_cooldown(runtime: DnsRuntime) -> None:
    first = {"address": "198.51.100.10", "port": 53}
    second = {"address": "198.51.100.11", "port": 53}
    group = {"name": "cooldown-verify", "transport": "udp", "servers": [first, second]}
    first_key = runtime._upstream_server_key(group, first)
    second_key = runtime._upstream_server_key(group, second)

    runtime._record_upstream_result(group, first, success=False)
    with runtime._lock:
        runtime._server_offsets[group["name"]] = 0
    assert runtime._ordered_servers(group) == [second, first]

    runtime._record_upstream_result(group, second, success=False)
    with runtime._lock:
        runtime._server_offsets[group["name"]] = 0
    assert runtime._ordered_servers(group) == [first, second]

    runtime._record_upstream_result(group, first, success=True)
    with runtime._lock:
        runtime._server_offsets[group["name"]] = 0
    assert runtime._ordered_servers(group) == [first, second]

    with runtime._lock:
        failures, _retry_at = runtime._upstream_server_failures[second_key]
        runtime._upstream_server_failures[second_key] = (failures, time.monotonic() - 1)
        runtime._server_offsets[group["name"]] = 0
    assert runtime._ordered_servers(group) == [first, second]
    with runtime._lock:
        assert first_key not in runtime._upstream_server_failures
        assert runtime._upstream_server_failures[second_key] == (1, 0.0)

    runtime._record_upstream_result(group, second, success=False, latency_ms=1500, error="Timeout")
    with runtime._lock:
        failures, retry_at = runtime._upstream_server_failures[second_key]
        assert failures == 2 and retry_at >= time.monotonic() + 29

    probe_group = {"name": group["name"], "transport": "udp", "servers": [second]}
    query = dns.message.make_query("cooldown-probe.example.test", "A")
    original_query_upstream = runtime._query_upstream
    probe_timeouts: list[float | None] = []

    def mock_probe(query: dns.message.Message, _group: dict, _server: dict, **kwargs) -> dns.message.Message:
        probe_timeouts.append(kwargs.get("timeout"))
        return dns.message.make_response(query)

    runtime._query_upstream = mock_probe
    try:
        response = runtime._query_upstream_group(query, probe_group)
        assert response is not None and response.rcode() == dns.rcode.NOERROR
    finally:
        runtime._query_upstream = original_query_upstream
    assert probe_timeouts == [min(runtime.timeout, dns_runtime.UPSTREAM_FAILURE_PROBE_TIMEOUT_SECONDS)]
    with runtime._lock:
        assert second_key not in runtime._upstream_server_failures
        runtime._upstream_server_stats.pop(first_key, None)
        runtime._upstream_server_stats.pop(second_key, None)
        runtime._server_offsets.pop(group["name"], None)


def _verify_adaptive_timeout_for_known_fast_upstream(runtime: DnsRuntime) -> None:
    first = {"address": "198.51.100.20", "port": 53}
    second = {"address": "198.51.100.21", "port": 53}
    group = {"name": "adaptive-timeout-verify", "transport": "udp", "servers": [first, second]}
    first_key = runtime._upstream_server_key(group, first)
    second_key = runtime._upstream_server_key(group, second)
    slow = {"address": "198.51.100.22", "port": 53}
    slow_group = {"name": "adaptive-timeout-slow-verify", "transport": "udp", "servers": [slow, second]}
    slow_key = runtime._upstream_server_key(slow_group, slow)
    slow_second_key = runtime._upstream_server_key(slow_group, second)
    known_latency_group = {
        "name": "adaptive-timeout-known-latency-verify",
        "transport": "udp",
        "servers": [first, second],
    }
    known_first_key = runtime._upstream_server_key(known_latency_group, first)
    known_second_key = runtime._upstream_server_key(known_latency_group, second)
    with runtime._lock:
        runtime._upstream_server_stats.pop(first_key, None)
        runtime._upstream_server_stats.pop(second_key, None)
        runtime._upstream_server_failures.pop(first_key, None)
        runtime._upstream_server_failures.pop(second_key, None)
        runtime._upstream_server_stats.pop(slow_key, None)
        runtime._upstream_server_failures.pop(slow_key, None)
        runtime._server_offsets[group["name"]] = 0
    runtime._record_upstream_result(group, first, success=True, latency_ms=25, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, second, success=True, latency_ms=75, rcode=dns.rcode.NOERROR)

    calls: list[tuple[str, float | None]] = []
    calls_lock = threading.Lock()
    first_selected = threading.Barrier(8)
    adaptive_timeout = min(runtime.timeout, dns_runtime.UPSTREAM_ADAPTIVE_TIMEOUT_MIN_SECONDS)
    original_query_upstream = runtime._query_upstream

    def mock_query(query: dns.message.Message, _group: dict, server: dict, **kwargs) -> dns.message.Message:
        timeout = kwargs.get("timeout")
        with calls_lock:
            calls.append((server["address"], timeout))
        if server == first:
            first_selected.wait(timeout=5)
            time.sleep(timeout or runtime.timeout)
            raise dns.exception.Timeout
        return dns.message.make_response(query)

    runtime._query_upstream = mock_query
    try:
        def run_query(index: int) -> dns.message.Message | None:
            query = dns.message.make_query(f"adaptive-timeout-{index}.example.test", "A")
            return runtime._query_upstream_group(query, group)

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(run_query, range(8)))
        assert all(response is not None and response.rcode() == dns.rcode.NOERROR for response in responses)
        first_attempts = [call for call in calls if call[0] == first["address"]]
        fallback_attempts = [call for call in calls if call[0] == second["address"]]
        assert first_attempts == [(first["address"], adaptive_timeout)] * 8
        assert fallback_attempts == [(second["address"], adaptive_timeout)] * 8

        first_attempt_count = len(first_attempts)
        recovered = runtime._query_upstream_group(
            dns.message.make_query("after-cooldown.example.test", "A"), group
        )
        assert recovered is not None and recovered.rcode() == dns.rcode.NOERROR
        assert len([call for call in calls if call[0] == first["address"]]) == first_attempt_count

        runtime._record_upstream_result(slow_group, slow, success=True, latency_ms=600, rcode=dns.rcode.NOERROR)
        runtime._record_upstream_result(slow_group, second, success=True, latency_ms=700, rcode=dns.rcode.NOERROR)
        calls.clear()
        response = runtime._query_upstream_group(dns.message.make_query("slow-upstream.example.test", "A"), slow_group)
        assert response is not None and response.rcode() == dns.rcode.NOERROR
        assert calls == [(slow["address"], None)]

        runtime._record_upstream_result(
            known_latency_group, first, success=True, latency_ms=300, rcode=dns.rcode.NOERROR,
        )
        runtime._record_upstream_result(
            known_latency_group, second, success=True, latency_ms=400, rcode=dns.rcode.NOERROR,
        )
        calls.clear()
        ordered_servers = runtime._ordered_servers
        query_upstream = runtime._query_upstream

        def mock_known_latency_query(query: dns.message.Message, _group: dict, server: dict, **kwargs) -> dns.message.Message:
            calls.append((server["address"], kwargs.get("timeout")))
            return dns.message.make_response(query)

        runtime._ordered_servers = lambda _group: [first, second]
        runtime._query_upstream = mock_known_latency_query
        try:
            response = runtime._query_upstream_group(
                dns.message.make_query("adaptive-timeout-known-latency.example.test", "A"),
                known_latency_group,
            )
        finally:
            runtime._ordered_servers = ordered_servers
            runtime._query_upstream = query_upstream
        expected_timeout = min(
            runtime.timeout,
            max(
                dns_runtime.UPSTREAM_ADAPTIVE_TIMEOUT_MIN_SECONDS,
                0.3 * dns_runtime.UPSTREAM_ADAPTIVE_TIMEOUT_MULTIPLIER,
            ),
        )
        assert response is not None and response.rcode() == dns.rcode.NOERROR
        assert calls == [(first["address"], expected_timeout)]
    finally:
        runtime._query_upstream = original_query_upstream
        with runtime._lock:
            for key in (first_key, second_key, slow_key, slow_second_key, known_first_key, known_second_key):
                runtime._upstream_server_stats.pop(key, None)
                runtime._upstream_server_failures.pop(key, None)
            runtime._server_offsets.pop(group["name"], None)
            runtime._server_offsets.pop(slow_group["name"], None)


def _verify_duration_summaries(runtime: DnsRuntime) -> None:
    lock = threading.Lock()
    bins = {"udp": [0] * (len(dns_runtime.DNS_QUERY_DURATION_BUCKETS) + 1)}
    sums = {"udp": 0.0}
    for duration in (0.0005, 0.004, 0.02, 0.04, 0.2):
        runtime._record_duration(lock, bins, sums, "udp", duration)
    stats = runtime._duration_stats(lock, bins, sums)["udp"]
    assert stats["count"] == 5 and abs(stats["mean_seconds"] - 0.0529) < 1e-9
    assert stats["p50_upper_bound_seconds"] == 0.025
    assert stats["p95_upper_bound_seconds"] == 0.25
    runtime._record_duration(lock, bins, sums, "udp", 6.0)
    overflow = runtime._duration_stats(lock, bins, sums)["udp"]
    assert overflow["count"] == 6 and overflow["p95_upper_bound_seconds"] is None


def _verify_upstream_latency_order(runtime: DnsRuntime) -> None:
    fast = {"address": "198.51.100.12", "port": 53}
    slow = {"address": "198.51.100.13", "port": 53}
    unobserved = {"address": "198.51.100.14", "port": 53}
    group = {"name": "latency-order-verify", "transport": "udp", "servers": [fast, slow, unobserved]}
    keys = [runtime._upstream_server_key(group, server) for server in group["servers"]]
    cold_first = {"address": "198.51.100.17", "port": 53}
    cold_second = {"address": "198.51.100.18", "port": 53}
    cold_group = {"name": "latency-cold-start-verify", "transport": "udp", "servers": [cold_first, cold_second]}
    cold_keys = [runtime._upstream_server_key(cold_group, server) for server in cold_group["servers"]]
    with runtime._lock:
        for key in (*keys, *cold_keys):
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)
        runtime._server_offsets[cold_group["name"]] = 0

    assert runtime._ordered_servers(cold_group) == [cold_first, cold_second]
    with runtime._lock:
        runtime._server_offsets[cold_group["name"]] = 1
    assert runtime._ordered_servers(cold_group) == [cold_second, cold_first]
    runtime._record_upstream_result(cold_group, cold_first, success=True, latency_ms=40, rcode=dns.rcode.NOERROR)
    assert runtime._ordered_servers(cold_group) == [cold_first, cold_second]
    runtime._record_upstream_result(cold_group, cold_second, success=True, latency_ms=10, rcode=dns.rcode.NOERROR)
    assert runtime._ordered_servers(cold_group) == [cold_second, cold_first]

    runtime._record_upstream_result(group, fast, success=True, latency_ms=20, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, slow, success=True, latency_ms=100, rcode=dns.rcode.NOERROR)
    for offset in range(3):
        with runtime._lock:
            runtime._server_offsets[group["name"]] = offset
        assert runtime._ordered_servers(group) == [fast, slow, unobserved]

    runtime._record_upstream_result(group, unobserved, success=True, latency_ms=30, rcode=dns.rcode.NOERROR)
    for offset in range(3):
        with runtime._lock:
            runtime._server_offsets[group["name"]] = offset
        assert runtime._ordered_servers(group) == [fast, unobserved, slow]

    runtime._record_upstream_result(group, fast, success=True, latency_ms=5, rcode=dns.rcode.SERVFAIL)
    for offset in range(3):
        with runtime._lock:
            runtime._server_offsets[group["name"]] = offset
        assert runtime._ordered_servers(group) == [unobserved, slow, fast]

    with runtime._lock:
        for key in keys:
            runtime._upstream_server_stats[key]["last_latency_at"] = time.monotonic() - dns_runtime.UPSTREAM_LATENCY_STALE_SECONDS - 1
    assert runtime._ordered_servers(group) == [unobserved, slow, fast]
    with runtime._lock:
        runtime._upstream_server_stats[keys[0]]["recent_latency_ms"] = 200
        runtime._upstream_server_stats[keys[0]]["last_latency_at"] = time.monotonic()
        runtime._upstream_server_stats[keys[0]]["last_rcode"] = dns.rcode.to_text(dns.rcode.NOERROR)
    assert runtime._ordered_servers(group) == [fast, unobserved, slow]
    with runtime._lock:
        runtime._upstream_server_stats[keys[0]]["recent_latency_ms"] = 20

    runtime._record_upstream_result(group, fast, success=True, latency_ms=20, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, slow, success=True, latency_ms=100, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, unobserved, success=True, latency_ms=30, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, slow, success=False, latency_ms=1200, error="Timeout")
    with runtime._lock:
        failures, _retry_at = runtime._upstream_server_failures[keys[1]]
        runtime._upstream_server_failures[keys[1]] = (failures, time.monotonic() - 1)
        runtime._server_offsets[group["name"]] = 1
    assert runtime._ordered_servers(group) == [fast, unobserved, slow]

    query = dns.message.make_query("recovered-upstream-fallback.example.test", "A")
    fallback_response = dns.message.make_response(query)
    servfail_response = dns.message.make_response(query)
    servfail_response.set_rcode(dns.rcode.SERVFAIL)
    calls: list[str] = []
    original_query_upstream = runtime._query_upstream

    def mock_recovery_fallback(_query: dns.message.Message, _group: dict, server: dict, **_kwargs) -> dns.message.Message:
        calls.append(server["address"])
        if server is fast:
            return servfail_response
        if server is unobserved:
            raise dns.exception.Timeout()
        return fallback_response

    runtime._query_upstream = mock_recovery_fallback
    try:
        assert runtime._query_upstream_group(query, group) is fallback_response
        assert calls == [fast["address"], unobserved["address"], slow["address"]]
    finally:
        runtime._query_upstream = original_query_upstream

    with runtime._lock:
        runtime._server_offsets.pop(group["name"], None)
        runtime._server_offsets.pop(cold_group["name"], None)
        for key in (*keys, *cold_keys):
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)


def _verify_upstream_priority_order(runtime: DnsRuntime) -> None:
    primary = {"address": "198.51.100.30", "port": 53}
    backup = {"address": "198.51.100.31", "port": 53}
    tertiary = {"address": "198.51.100.32", "port": 53}
    servers = [primary, backup, tertiary]
    group = {"name": "priority-order-verify", "transport": "udp", "selection_mode": "priority", "servers": servers}
    keys = [runtime._upstream_server_key(group, server) for server in servers]
    with runtime._lock:
        for key in keys:
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)
        runtime._server_offsets[group["name"]] = 2

    runtime._record_upstream_result(group, primary, success=True, latency_ms=120, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, backup, success=True, latency_ms=3, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, tertiary, success=True, latency_ms=20, rcode=dns.rcode.NOERROR)
    assert runtime._ordered_servers(group) == servers
    assert runtime._ordered_servers(group) == servers

    query = dns.message.make_query("priority-servfail-fallback.example.test", "A")
    servfail_response = dns.message.make_response(query)
    servfail_response.set_rcode(dns.rcode.SERVFAIL)
    fallback_response = dns.message.make_response(query)
    calls: list[str] = []
    original_query_upstream = runtime._query_upstream

    def mock_priority_servfail(_query: dns.message.Message, _group: dict, server: dict, **_kwargs) -> dns.message.Message:
        calls.append(server["address"])
        return servfail_response if server is primary else fallback_response

    runtime._query_upstream = mock_priority_servfail
    try:
        assert runtime._query_upstream_group(query, group) is fallback_response
        assert calls == [primary["address"], backup["address"]]
    finally:
        runtime._query_upstream = original_query_upstream
    assert runtime._ordered_servers(group) == [backup, tertiary, primary]
    runtime._record_upstream_result(group, primary, success=True, latency_ms=15, rcode=dns.rcode.NOERROR)
    assert runtime._ordered_servers(group) == servers

    runtime._record_upstream_result(group, primary, success=False, latency_ms=1200, error="Timeout")
    assert runtime._ordered_servers(group) == [backup, tertiary, primary]
    with runtime._lock:
        failures, _retry_at = runtime._upstream_server_failures[keys[0]]
        runtime._upstream_server_failures[keys[0]] = (failures, time.monotonic() - 1)
    assert runtime._ordered_servers(group) == [backup, tertiary, primary]

    runtime._record_upstream_result(group, primary, success=True, latency_ms=15, rcode=dns.rcode.NOERROR)
    assert runtime._ordered_servers(group) == servers
    with runtime._lock:
        for key in keys:
            runtime._upstream_server_failures[key] = (1, time.monotonic() + 30)
        runtime._server_offsets[group["name"]] = 1
    assert runtime._ordered_servers(group) == [backup, tertiary, primary]

    with runtime._lock:
        runtime._server_offsets.pop(group["name"], None)
        for key in keys:
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)


def _verify_upstream_servfail_fallback(runtime: DnsRuntime) -> None:
    first = {"address": "198.51.100.20", "port": 53}
    second = {"address": "198.51.100.21", "port": 53}
    group = {"name": "servfail-fallback-verify", "transport": "udp", "servers": [first, second]}
    query = dns.message.make_query("servfail-fallback.example.test", "A")
    first_servfail = dns.message.make_response(query)
    first_servfail.set_rcode(dns.rcode.SERVFAIL)
    second_success = dns.message.make_response(query)
    second_success.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.21"))
    second_servfail = dns.message.make_response(query)
    second_servfail.set_rcode(dns.rcode.SERVFAIL)
    nxdomain = dns.message.make_response(query)
    nxdomain.set_rcode(dns.rcode.NXDOMAIN)

    original_ordered_servers = runtime._ordered_servers
    original_query_upstream = runtime._query_upstream
    calls: list[str] = []
    responses = {first["address"]: first_servfail, second["address"]: second_success}
    runtime._ordered_servers = lambda current_group: list(current_group["servers"])

    def mock_query_upstream(_query: dns.message.Message, _group: dict, server: dict, **_kwargs) -> dns.message.Message:
        calls.append(server["address"])
        return responses[server["address"]]

    runtime._query_upstream = mock_query_upstream
    try:
        assert runtime._query_upstream_group(query, group) is second_success
        assert calls == [first["address"], second["address"]]
        with runtime._lock:
            assert runtime._upstream_server_key(group, first) not in runtime._upstream_server_failures

        calls.clear()
        responses[second["address"]] = second_servfail
        assert runtime._query_upstream_group(query, group) is second_servfail
        assert calls == [first["address"], second["address"]]

        calls.clear()
        responses[first["address"]] = nxdomain
        assert runtime._query_upstream_group(query, group) is nxdomain
        assert calls == [first["address"]]
    finally:
        runtime._ordered_servers = original_ordered_servers
        runtime._query_upstream = original_query_upstream


def _verify_upstream_fastest_first_and_fallback(runtime: DnsRuntime) -> None:
    fast = {"address": "198.51.100.15", "port": 53}
    steady = {"address": "198.51.100.16", "port": 53}
    group = {"name": "latency-burst-verify", "transport": "udp", "servers": [fast, steady]}
    keys = [runtime._upstream_server_key(group, endpoint) for endpoint in group["servers"]]
    with runtime._lock:
        for key in keys:
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)
        runtime._server_offsets[group["name"]] = 0
    runtime._record_upstream_result(group, fast, success=True, latency_ms=10, rcode=dns.rcode.NOERROR)
    runtime._record_upstream_result(group, steady, success=True, latency_ms=60, rcode=dns.rcode.NOERROR)

    counters_lock = threading.Lock()
    active_fast = 0
    overloaded_fast = 0
    calls_by_query: dict[str, list[str]] = {}
    original_query_upstream = runtime._query_upstream

    def mock_query_upstream(query: dns.message.Message, _group: dict, endpoint: dict, **_kwargs) -> dns.message.Message:
        nonlocal active_fast, overloaded_fast
        qname = query.question[0].name.to_text()
        with counters_lock:
            calls_by_query.setdefault(qname, []).append(endpoint["address"])
        if endpoint is fast:
            with counters_lock:
                if active_fast >= 8:
                    overloaded_fast += 1
                    overloaded = True
                else:
                    active_fast += 1
                    overloaded = False
            if overloaded:
                time.sleep(0.15)
                raise dns.exception.Timeout()
            try:
                time.sleep(0.01)
            finally:
                with counters_lock:
                    active_fast -= 1
        else:
            time.sleep(0.06)
        return dns.message.make_response(query)

    runtime._query_upstream = mock_query_upstream
    barrier = threading.Barrier(16)

    for offset in range(4):
        with runtime._lock:
            runtime._server_offsets[group["name"]] = offset
        assert runtime._ordered_servers(group) == [fast, steady]

    def issue_query(index: int) -> dns.message.Message | None:
        query = dns.message.make_query(f"burst-{index}.example.test", "A")
        barrier.wait(timeout=3)
        return runtime._query_upstream_group(query, group)

    try:
        with ThreadPoolExecutor(max_workers=16) as executor:
            responses = list(executor.map(issue_query, range(16)))
        assert all(response is not None and response.rcode() == dns.rcode.NOERROR for response in responses)
        assert overloaded_fast > 0
        assert any(steady["address"] in attempts for attempts in calls_by_query.values()), "capacity failures should fall back to the healthy endpoint"
        assert runtime._ordered_servers(group) == [steady, fast], "a cooling endpoint should stop receiving first attempts"
    finally:
        runtime._query_upstream = original_query_upstream
        with runtime._lock:
            runtime._server_offsets.pop(group["name"], None)
            for key in keys:
                runtime._upstream_server_stats.pop(key, None)
                runtime._upstream_server_failures.pop(key, None)


def _verify_upstream_runtime_stats(runtime: DnsRuntime) -> None:
    server = {"address": "198.51.100.30", "port": 53}
    group = {"name": "upstream-stats-verify", "transport": "udp", "servers": [server]}
    key = runtime._upstream_server_key(group, server)
    original_bucket_seconds = dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS
    original_bucket_count = dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS
    with runtime._lock:
        runtime._upstream_server_stats.pop(key, None)
        runtime._upstream_server_failures.pop(key, None)
    counters_before = runtime.upstream_result_counters()["udp"]
    try:
        dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS = 360000
        empty_stats = runtime.upstream_stats([group])[0]
        assert empty_stats["p95_upper_bound_ms"] is None and empty_stats["latency_samples"] == 0
        runtime._record_upstream_result(group, server, success=True, latency_ms=10, rcode=dns.rcode.NOERROR)
        runtime._record_upstream_result(group, server, success=True, latency_ms=30, rcode=dns.rcode.SERVFAIL)
        runtime._record_upstream_result(group, server, success=False, latency_ms=50, error="Timeout")
        stats = runtime.upstream_stats([group])[0]
        assert stats["attempts"] == 3 and stats["responses"] == 2
        assert stats["transport_errors"] == 1 and stats["servfails"] == 1
        counters_after = runtime.upstream_result_counters()["udp"]
        assert counters_after["attempts"] - counters_before["attempts"] == 3
        assert counters_after["responses"] - counters_before["responses"] == 2
        assert counters_after["transport_errors"] - counters_before["transport_errors"] == 1
        assert counters_after["servfails"] - counters_before["servfails"] == 1
        assert stats["last_rcode"] == "" and stats["last_error"] == "Timeout"
        assert stats["last_latency_ms"] == 50 and stats["average_latency_ms"] == 30
        assert stats["p95_upper_bound_ms"] == 50 and stats["latency_samples"] == 3
        assert stats["consecutive_failures"] == 1 and stats["cooldown_remaining_seconds"] > 0
        history = stats["latency_history"]
        assert len(history) == 1 and history[0]["samples"] == 3
        assert history[0]["average_latency_ms"] == 30
        assert history[0]["min_latency_ms"] == 10 and history[0]["max_latency_ms"] == 50
        with runtime._lock:
            runtime._upstream_server_failures[key] = (1, time.monotonic() - 1)
        expired_stats = runtime.upstream_stats([group])[0]
        assert expired_stats["consecutive_failures"] == 1 and expired_stats["cooldown_remaining_seconds"] == 0
        runtime._record_upstream_result(group, server, success=True, latency_ms=6000, rcode=dns.rcode.NOERROR)
        overflow_stats = runtime.upstream_stats([group])[0]
        assert overflow_stats["p95_upper_bound_ms"] is None and overflow_stats["latency_samples"] == 4

        dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS = 0.001
        dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS = 8
        with runtime._lock:
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)
        runtime._record_upstream_result(group, server, success=True, latency_ms=1, rcode=dns.rcode.NOERROR)
        with runtime._lock:
            runtime._upstream_server_stats[key]["latency_history"] = [
                [float(index - dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS), 1, index + 1, index + 1, index + 1]
                for index in range(dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS)
            ]
        runtime._record_upstream_result(group, server, success=True, latency_ms=24, rcode=dns.rcode.NOERROR)
        with runtime._lock:
            bounded_history = [list(bucket) for bucket in runtime._upstream_server_stats[key]["latency_history"]]
        assert len(bounded_history) == dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS
        assert bounded_history[0][0] == -float(dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS) + 1
    finally:
        dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS = original_bucket_seconds
        dns_runtime.UPSTREAM_LATENCY_HISTORY_BUCKETS = original_bucket_count
        with runtime._lock:
            runtime._upstream_server_stats.pop(key, None)
            runtime._upstream_server_failures.pop(key, None)


def _verify_upstream_latency_restart_hints(runtime: DnsRuntime) -> None:
    fast = {"address": "198.51.100.31", "port": 53}
    slow = {"address": "198.51.100.32", "port": 53}
    unobserved = {"address": "198.51.100.33", "port": 53}
    group = {"name": "latency-restart-verify", "transport": "udp", "servers": [slow, fast, unobserved]}
    keys = [runtime._upstream_server_key(group, server) for server in group["servers"]]
    original_path = runtime._upstream_stats_path
    original_dirty = runtime._upstream_stats_dirty
    original_generation = runtime._upstream_stats_generation
    try:
        with tempfile.TemporaryDirectory() as directory:
            runtime._upstream_stats_path = Path(directory) / "upstream-latency.json"
            with runtime._lock:
                for key in keys:
                    runtime._upstream_server_stats.pop(key, None)
                runtime._server_offsets.pop(group["name"], None)
                runtime._upstream_stats_dirty = False
            runtime._record_upstream_result(group, fast, success=True, latency_ms=20, rcode=dns.rcode.NOERROR)
            runtime._record_upstream_result(group, slow, success=True, latency_ms=100, rcode=dns.rcode.NOERROR)
            assert runtime._upstream_stats_dirty and not runtime._upstream_stats_path.exists(), "DNS query recording must not write the sidecar synchronously"
            runtime._persist_upstream_server_stats()
            assert runtime._upstream_stats_path.exists()
            assert not list(Path(directory).glob(".upstream-latency.json.*.tmp")), "atomic state file must leave no temporary files"
            with runtime._lock:
                for key in keys:
                    runtime._upstream_server_stats.pop(key, None)
                runtime._upstream_stats_dirty = False
            runtime._load_upstream_server_stats()
            assert runtime._ordered_servers(group) == [fast, slow, unobserved], "persisted healthy latency hints should outrank unobserved endpoints after restart"
            saved = json.loads(runtime._upstream_stats_path.read_text(encoding="utf-8"))
            for entry in saved["entries"]:
                entry["observed_at"] = time.time() - dns_runtime.UPSTREAM_LATENCY_STALE_SECONDS - 1
            runtime._upstream_stats_path.write_text(json.dumps(saved), encoding="utf-8")
            with runtime._lock:
                for key in keys:
                    runtime._upstream_server_stats.pop(key, None)
            runtime._load_upstream_server_stats()
            assert not any(key in runtime._upstream_server_stats for key in keys), "stale latency hints must not affect restart selection"
            runtime._upstream_stats_path.write_text(json.dumps({
                "version": 1,
                "entries": [{"key": list(keys[0]), "recent_latency_ms": 10**400, "observed_at": time.time()}],
            }), encoding="utf-8")
            runtime._load_upstream_server_stats()
            assert keys[0] not in runtime._upstream_server_stats, "out-of-range numeric hints must be ignored safely"
            runtime._upstream_stats_path.write_text("{invalid", encoding="utf-8")
            runtime._load_upstream_server_stats()
    finally:
        with runtime._lock:
            for key in keys:
                runtime._upstream_server_stats.pop(key, None)
                runtime._upstream_server_failures.pop(key, None)
            runtime._server_offsets.pop(group["name"], None)
            runtime._upstream_stats_dirty = original_dirty
            runtime._upstream_stats_generation = original_generation
        runtime._upstream_stats_path = original_path


def _verify_udp_worker_pool() -> None:
    udp = dns_runtime._UDPServer(("127.0.0.1", 0), _BlockingUDPHandler, worker_count=2, queue_size=2)
    udp.release_requests = threading.Event()
    serve_thread = threading.Thread(target=udp.serve_forever, daemon=True)
    serve_thread.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            for index in range(12):
                client.sendto(str(index).encode("ascii"), udp.server_address)
            deadline = time.monotonic() + 3
            stats = udp.stats()
            while (stats["in_flight"] < stats["capacity"] or stats["backpressure_events_total"] < 1) and time.monotonic() < deadline:
                time.sleep(0.01)
                stats = udp.stats()
            assert (stats["workers"], stats["active"], stats["queued"], stats["in_flight"], stats["queue_capacity"], stats["capacity"]) == (2, 2, 2, 4, 2, 4)
            assert stats["backpressure_events_total"] >= 1
            udp.release_requests.set()
            client.settimeout(5)
            responses = set()
            while len(responses) < 12:
                response, _ = client.recvfrom(64)
                responses.add(response)
            assert responses == {str(index).encode("ascii") for index in range(12)}
            assert udp.stats()["backpressure_wait_seconds_total"] > 0
    finally:
        udp.release_requests.set()
        udp.shutdown()
        udp.server_close()
        serve_thread.join(timeout=3)
    assert not serve_thread.is_alive()


def _verify_tcp_worker_pool() -> None:
    tcp = dns_runtime._TCPServer(("127.0.0.1", 0), _BlockingTCPHandler, worker_count=2, queue_size=2)
    tcp.release_requests = threading.Event()
    serve_thread = threading.Thread(target=tcp.serve_forever, daemon=True)
    serve_thread.start()
    clients = []
    try:
        for _ in range(12):
            client = socket.create_connection(tcp.server_address, timeout=5)
            client.settimeout(5)
            clients.append(client)
        deadline = time.monotonic() + 3
        stats = tcp.stats()
        while (stats["in_flight"] < stats["capacity"] or stats["backpressure_events_total"] < 1) and time.monotonic() < deadline:
            time.sleep(0.01)
            stats = tcp.stats()
        assert (stats["workers"], stats["active"], stats["queued"], stats["in_flight"], stats["queue_capacity"], stats["capacity"]) == (2, 2, 2, 4, 2, 4)
        assert stats["backpressure_events_total"] >= 1
        tcp.release_requests.set()
        assert [client.recv(2) for client in clients] == [b"ok"] * 12
        assert tcp.stats()["backpressure_wait_seconds_total"] > 0
    finally:
        tcp.release_requests.set()
        for client in clients:
            client.close()
        tcp.shutdown()
        tcp.server_close()
        serve_thread.join(timeout=3)
    assert not serve_thread.is_alive()


def _verify_tcp_shutdown_closes_idle_connections() -> None:
    tcp = dns_runtime._TCPServer(("127.0.0.1", 0), _IdleTCPHandler, worker_count=1, queue_size=0)
    serve_thread = threading.Thread(target=tcp.serve_forever, daemon=True)
    serve_thread.start()
    client = socket.create_connection(tcp.server_address, timeout=5)
    try:
        deadline = time.monotonic() + 3
        while tcp.stats()["active"] != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert tcp.stats()["active"] == 1
        started = time.monotonic()
        tcp.shutdown()
        tcp.server_close()
        serve_thread.join(timeout=3)
        assert not serve_thread.is_alive() and time.monotonic() - started < 3
    finally:
        client.close()
        if serve_thread.is_alive():
            tcp.shutdown()
            tcp.server_close()
            serve_thread.join(timeout=3)


def _verify_dns_stream_worker_count_configuration() -> None:
    assert dns_runtime.UDP_WORKER_COUNT == 64
    assert server._configured_dns_stream_workers(None) == dns_runtime.TCP_WORKER_COUNT
    assert server._configured_dns_stream_workers("") == dns_runtime.TCP_WORKER_COUNT
    assert server._configured_dns_stream_workers("16") == 16
    for invalid in ("0", "513", "many"):
        try:
            server._configured_dns_stream_workers(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid DNS_ALT_STREAM_WORKERS value accepted: {invalid}")

    assert server._configured_dns_udp_workers(None) == dns_runtime.UDP_WORKER_COUNT
    assert server._configured_dns_udp_workers("") == dns_runtime.UDP_WORKER_COUNT
    assert server._configured_dns_udp_workers("16") == 16
    for invalid in ("0", "513", "many"):
        try:
            server._configured_dns_udp_workers(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid DNS_ALT_UDP_WORKERS value accepted: {invalid}")

    assert server._configured_dns_udp_receive_buffer(None) == dns_runtime.UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES
    assert server._configured_dns_udp_receive_buffer("") == dns_runtime.UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES
    assert server._configured_dns_udp_receive_buffer("0") == 0
    assert server._configured_dns_udp_receive_buffer("1048576") == 1048576
    for invalid in ("-1", str(64 * 1024 * 1024 + 1), "large"):
        try:
            server._configured_dns_udp_receive_buffer(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid DNS_ALT_UDP_RCVBUF value accepted: {invalid}")

    original_db_path = server.DB_PATH
    server.DB_PATH = Path(TEMP.name) / "stream-worker-override.sqlite3"
    runtime = None
    try:
        server.init_db()
        runtime = DnsRuntime(
            server.DB_PATH,
            host="127.0.0.1",
            port=0,
            dot_host="127.0.0.1",
            dot_port=0,
            dot_cert_file=str(APP_DIR / "testdata" / "dot-test-cert.pem"),
            dot_key_file=str(APP_DIR / "testdata" / "dot-test-key.pem"),
            stream_worker_count=3,
            udp_socket_receive_buffer_bytes=1024 * 1024,
            udp_worker_count=5,
        )
        runtime.start()
        assert runtime.tcp_server.stats()["workers"] == 3
        assert runtime.dot_server.stats()["workers"] == 3
        assert runtime.udp_server.stats()["workers"] == 5
        info = runtime.info()
        assert info["udp_receive_buffer_requested_bytes"] == 1024 * 1024
        assert info["udp_receive_buffer_effective_bytes"] == runtime.udp_server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        if info["udp_receive_buffer_effective_bytes"] < 1024 * 1024:
            assert info["udp_receive_buffer_warning"]
    finally:
        if runtime:
            runtime.stop()
        server.DB_PATH = original_db_path


def _verify_idle_tcp_and_dot_connections_do_not_block_queries() -> None:
    original_db_path = server.DB_PATH
    server.DB_PATH = Path(TEMP.name) / "idle-stream-connections.sqlite3"
    runtime = None
    idle_tcp_connections = []
    idle_dot_connections = []
    cert_file = APP_DIR / "testdata" / "dot-test-cert.pem"
    key_file = APP_DIR / "testdata" / "dot-test-key.pem"
    tls_client = ssl._create_unverified_context()
    idle_count = dns_runtime.TCP_WORKER_COUNT + 1

    try:
        server.init_db()
        runtime = DnsRuntime(
            server.DB_PATH,
            host="127.0.0.1",
            port=0,
            dot_host="127.0.0.1",
            dot_port=0,
            dot_cert_file=str(cert_file),
            dot_key_file=str(key_file),
        )

        def answer(wire: bytes, _client_ip: str, transport: str = "udp") -> bytes:
            request = dns.message.from_wire(wire)
            response = dns.message.make_response(request)
            if request.question[0].rdtype == dns.rdatatype.A:
                response.answer.append(dns.rrset.from_text(request.question[0].name, 30, "IN", "A", "192.0.2.44"))
            return response.to_wire()

        runtime.answer = answer
        runtime.start()
        for _ in range(idle_count):
            idle_tcp_connections.append(socket.create_connection(("127.0.0.1", runtime.port), timeout=5))

        deadline = time.monotonic() + 5
        while runtime.tcp_server.stats()["connections"] < idle_count and time.monotonic() < deadline:
            time.sleep(0.01)
        assert runtime.tcp_server.stats()["connections"] == idle_count

        query = dns.message.make_query("tcp-idle-concurrency.example.test", "A")
        started = time.monotonic()
        response = dns.query.tcp(query, "127.0.0.1", port=runtime.port, timeout=3)
        assert response.answer[0][0].address == "192.0.2.44"
        assert time.monotonic() - started < 2
        deadline = time.monotonic() + 2
        tcp_stats = runtime.tcp_server.stats()
        while tcp_stats["in_flight"] and time.monotonic() < deadline:
            time.sleep(0.01)
            tcp_stats = runtime.tcp_server.stats()
        assert tcp_stats["in_flight"] == 0
        assert tcp_stats["active"] == 0
        assert tcp_stats["queued"] == 0

        with socket.create_connection(("127.0.0.1", runtime.port), timeout=3) as connection:
            connection.settimeout(3)
            for name in ("tcp-persistent-one.example.test", "tcp-persistent-two.example.test"):
                wire = dns.message.make_query(name, "A").to_wire()
                connection.sendall(struct.pack("!H", len(wire)) + wire)
                persistent_response = _socket_read_dns_message(connection)
                assert persistent_response.answer[0][0].address == "192.0.2.44"

        for _ in range(idle_count):
            raw = socket.create_connection(("127.0.0.1", runtime.dot_port), timeout=5)
            raw.settimeout(5)
            idle_dot_connections.append(tls_client.wrap_socket(raw, server_hostname="localhost"))
        deadline = time.monotonic() + 5
        while runtime.dot_server.stats()["connections"] < idle_count and time.monotonic() < deadline:
            time.sleep(0.01)
        assert runtime.dot_server.stats()["connections"] == idle_count

        dot_wire = dns.message.make_query("dot-idle-concurrency.example.test", "A").to_wire()
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", runtime.dot_port), timeout=3) as raw:
            raw.settimeout(3)
            with tls_client.wrap_socket(raw, server_hostname="localhost") as connection:
                connection.sendall(struct.pack("!H", len(dot_wire)) + dot_wire)
                dot_response = _socket_read_dns_message(connection)
        assert dot_response.answer[0][0].address == "192.0.2.44"
        assert time.monotonic() - started < 2
        deadline = time.monotonic() + 2
        dot_stats = runtime.dot_server.stats()
        while dot_stats["in_flight"] and time.monotonic() < deadline:
            time.sleep(0.01)
            dot_stats = runtime.dot_server.stats()
        assert dot_stats["in_flight"] == 0
        assert dot_stats["active"] == 0
        assert dot_stats["queued"] == 0

        with socket.create_connection(("127.0.0.1", runtime.dot_port), timeout=3) as raw:
            raw.settimeout(3)
            with tls_client.wrap_socket(raw, server_hostname="localhost") as connection:
                for name in ("dot-persistent-one.example.test", "dot-persistent-two.example.test"):
                    wire = dns.message.make_query(name, "A").to_wire()
                    connection.sendall(struct.pack("!H", len(wire)) + wire)
                    persistent_response = _socket_read_dns_message(connection)
                    assert persistent_response.answer[0][0].address == "192.0.2.44"
    finally:
        for connection in idle_tcp_connections + idle_dot_connections:
            connection.close()
        if runtime:
            runtime.stop()
        server.DB_PATH = original_db_path


def _verify_dns_stream_query_slot_fast_path() -> None:
    stream_server = dns_runtime._AsyncDNSStreamServer(("127.0.0.1", 0), worker_count=1, queue_size=0)

    async def acquire_free_slot() -> bool:
        stream_server._query_slots = asyncio.Semaphore(1)
        with patch.object(dns_runtime.asyncio, "wait_for", side_effect=AssertionError("空闲槽位不应创建超时任务。")):
            return await stream_server._acquire_query_slot(time.monotonic())

    try:
        assert asyncio.run(acquire_free_slot())
        assert stream_server._query_slots.locked()
        stream_server._query_slots.release()
    finally:
        stream_server.server_close()


def _verify_dns_stream_frame_timeout() -> None:
    stream_server = object.__new__(dns_runtime._AsyncDNSStreamServer)
    stream_server.connection_idle_timeout = 0.01

    async def read_exact_data() -> bytes | None:
        reader = asyncio.StreamReader()
        query = dns.message.make_query("stream-frame.example.test", "A").to_wire()
        reader.feed_data(query)
        return await stream_server._read_exactly(reader, len(query))

    async def read_incomplete_data() -> bytes | None:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00")
        return await stream_server._read_exactly(reader, 2)

    query = asyncio.run(read_exact_data())
    assert query is not None and dns.message.from_wire(query).question[0].name.to_text() == "stream-frame.example.test."
    assert asyncio.run(read_incomplete_data()) is None


def _proxy_v2_header(source_ip: str, destination_ip: str, protocol: int) -> bytes:
    source = ipaddress.ip_address(source_ip)
    destination = ipaddress.ip_address(destination_ip)
    assert source.version == destination.version
    family = 0x1 if source.version == 4 else 0x2
    port_address = struct.pack("!HH", 53000, 5300)
    address_block = source.packed + destination.packed + port_address
    return dns_runtime.PROXY_V2_SIGNATURE + b"\x21" + bytes([(family << 4) | protocol]) + struct.pack("!H", len(address_block)) + address_block


def _socket_read_exactly(sock: socket.socket, length: int) -> bytes:
    result = bytearray()
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise AssertionError("TCP query ended before the DNS response was complete")
        result.extend(chunk)
    return bytes(result)


def _verify_tcp_listener_backlog() -> None:
    assert dns_runtime._TCPServer.request_queue_size >= 128


def _verify_query_log_retention() -> None:
    with tempfile.TemporaryDirectory(prefix="dns-log-retention-") as temp_dir:
        db_path = Path(temp_dir) / "query-logs.sqlite3"
        db = sqlite3.connect(db_path)
        try:
            db.execute("CREATE TABLE query_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, client_ip TEXT, qname TEXT, qtype TEXT, action TEXT, target TEXT, rcode TEXT, latency_ms REAL, created_at TEXT)")
            legacy_stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            db.execute(
                "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("192.0.2.9", "legacy.example.test", "A", "测试", "192.0.2.2", "NOERROR", 1.0, legacy_stamp),
            )
            db.commit()
        finally:
            db.close()
        original_db_path = server.DB_PATH
        try:
            server.DB_PATH = db_path
            server.init_db()
            with server.connect() as db:
                legacy_epoch = db.execute("SELECT created_at_epoch FROM query_logs WHERE qname='legacy.example.test'").fetchone()[0]
                assert abs(legacy_epoch - datetime.fromisoformat(legacy_stamp).timestamp()) < 1
                assert db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='query_logs_created_at_epoch'").fetchone()
        finally:
            server.DB_PATH = original_db_path
        runtime = object.__new__(DnsRuntime)
        runtime.db_path = db_path
        runtime.query_log_retention_limit = 3
        runtime._lock = threading.Lock()
        runtime._query_log_write_errors = 0
        stamp = server.now_text()
        epoch = int(datetime.fromisoformat(stamp).timestamp())
        batch = [("192.0.2.1", f"retention-{index}.example.test", "A", "测试", "192.0.2.2", "NOERROR", 1.0, stamp, epoch) for index in range(205)]
        runtime._write_log_batch(batch)
        with runtime._connect() as db:
            names = [row[0] for row in db.execute("SELECT qname FROM query_logs ORDER BY id")]
        assert names == ["retention-202.example.test", "retention-203.example.test", "retention-204.example.test"]
        runtime.query_log_retention_limit = 0
        runtime._write_log_batch(batch[:2])
        with runtime._connect() as db:
            count = db.execute("SELECT COUNT(*) FROM query_logs").fetchone()[0]
        assert count == 5 and runtime._query_log_write_errors == 0


def _verify_query_log_queue_overflow_is_nonblocking() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime._log_queue = queue.Queue(maxsize=1)
    runtime._log_queue.put_nowait(("log", None))
    runtime._log_lock = threading.Lock()
    runtime._log_accepting = True
    runtime._lock = threading.Lock()
    runtime._query_log_dropped = 0
    runtime._query_count = 0

    def unexpected_write(_batch):
        raise AssertionError("a full query log queue must not fall back to synchronous SQLite writes")

    runtime._write_log_batch = unexpected_write
    worker = threading.Thread(
        target=runtime._log,
        args=("192.0.2.1", "backpressure.example.test", "A", "测试", "192.0.2.2", "NOERROR", 1.0),
        daemon=True,
    )
    worker.start()
    worker.join(timeout=1)
    assert not worker.is_alive(), "DNS request thread blocked while the query log queue was full"
    assert runtime._query_log_dropped == 1 and runtime._query_count == 1


def _verify_runtime_log_timestamp_second_cache() -> None:
    original_time = dns_runtime.time.time
    fixed_second = 1_700_000_000
    try:
        dns_runtime.time.time = lambda: fixed_second
        first = dns_runtime.now_text()
        dns_runtime.time.time = lambda: fixed_second + 0.8
        same_second = dns_runtime.now_text()
        dns_runtime.time.time = lambda: fixed_second + 1.1
        next_second = dns_runtime.now_text()
    finally:
        dns_runtime.time.time = original_time
    expected = datetime.fromtimestamp(fixed_second, timezone.utc).astimezone().isoformat(timespec="seconds")
    parsed = datetime.fromisoformat(first)
    assert first == expected and same_second == first and next_second != first
    assert parsed.tzinfo is not None and parsed.microsecond == 0


def _verify_recursion_decision_cache() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime.recursion_allow_networks = (ipaddress.ip_network("192.0.2.0/24"),)
    dns_runtime._recursion_allowed_for_client.cache_clear()

    assert runtime._recursion_allowed("192.0.2.25")
    hits_before = dns_runtime._recursion_allowed_for_client.cache_info().hits
    assert runtime._recursion_allowed("192.0.2.25")
    assert dns_runtime._recursion_allowed_for_client.cache_info().hits == hits_before + 1
    assert runtime._recursion_allowed("::ffff:192.0.2.25")
    assert not runtime._recursion_allowed("203.0.113.25")
    assert not runtime._recursion_allowed("invalid-client-ip")


def _verify_empty_authoritative_zone_fast_path() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime._query_config = lambda: {"zones_by_name": {}}

    class _UnexpectedName(str):
        def rstrip(self, *_args):
            raise AssertionError("无权威区域时不应规范化或拆分查询名称")

    assert DnsRuntime._matching_zone(runtime, _UnexpectedName("www.example.test")) is None
    zone = {"name": "example.test"}
    runtime._query_config = lambda: {"zones_by_name": {"example.test": zone}}
    assert DnsRuntime._matching_zone(runtime, "www.example.test.") is zone


def _verify_proxy_protocol_v2() -> None:
    for protocol in (0x1, 0x2):
        header = _proxy_v2_header("198.51.100.42", "127.0.0.1", protocol)
        assert parse_proxy_v2_header(header + b"dns-payload", protocol) == ("198.51.100.42", b"dns-payload")
        v6_header = _proxy_v2_header("2001:db8::42", "::1", protocol)
        assert parse_proxy_v2_header(v6_header + b"dns-payload", protocol) == ("2001:db8::42", b"dns-payload")
        local_header = dns_runtime.PROXY_V2_SIGNATURE + b"\x20\x00\x00\x00dns-payload"
        assert parse_proxy_v2_header(local_header, protocol, "127.0.0.1") == ("127.0.0.1", b"dns-payload")
    for invalid, protocol in ((b"not-a-proxy-header", 0x2), (_proxy_v2_header("198.51.100.42", "127.0.0.1", 0x1), 0x2)):
        try:
            parse_proxy_v2_header(invalid, protocol)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed or mismatched PROXY v2 header was accepted")
    local_header = dns_runtime.PROXY_V2_SIGNATURE + b"\x20\x00\x00\x00dns-payload"
    for peer in (None, "198.51.100.1"):
        try:
            parse_proxy_v2_header(local_header, 0x2, peer)
        except ValueError:
            pass
        else:
            raise AssertionError("PROXY v2 LOCAL health checks must be restricted to loopback peers")

    runtime = DnsRuntime(server.DB_PATH, host="127.0.0.1", port=0, proxy_protocol=True)
    seen_clients: list[str] = []

    def capture_client(wire: bytes, client_ip: str, transport: str = "udp") -> bytes:
        seen_clients.append(client_ip)
        return dns.message.make_response(dns.message.from_wire(wire)).to_wire()

    runtime.answer = capture_client
    runtime.start()
    try:
        query_wire = dns.message.make_query("proxy-v2.example.test", "A").to_wire()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(_proxy_v2_header("198.51.100.42", "127.0.0.1", 0x2) + query_wire, ("127.0.0.1", runtime.port))
            response, _address = client.recvfrom(65_535)
        assert dns.message.from_wire(response).question
        with socket.create_connection(("127.0.0.1", runtime.port), timeout=2) as client:
            client.settimeout(2)
            client.sendall(_proxy_v2_header("198.51.100.42", "127.0.0.1", 0x1) + struct.pack("!H", len(query_wire)) + query_wire)
            response_length = struct.unpack("!H", _socket_read_exactly(client, 2))[0]
            assert dns.message.from_wire(_socket_read_exactly(client, response_length)).question

        local_header = dns_runtime.PROXY_V2_SIGNATURE + b"\x20\x00\x00\x00"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(local_header + query_wire, ("127.0.0.1", runtime.port))
            response, _address = client.recvfrom(65_535)
        assert dns.message.from_wire(response).question
        with socket.create_connection(("127.0.0.1", runtime.port), timeout=2) as client:
            client.settimeout(2)
            client.sendall(local_header + struct.pack("!H", len(query_wire)) + query_wire)
            response_length = struct.unpack("!H", _socket_read_exactly(client, 2))[0]
            assert dns.message.from_wire(_socket_read_exactly(client, response_length)).question

        fast_path_clients: list[str] = []

        def answer_proxy_cache_hit(wire: bytes, client_ip: str, _transport: str, *, fields=None, prepared_matches=None):
            if client_ip != "198.51.100.43":
                return None
            fast_path_clients.append(client_ip)
            return dns.message.make_response(dns.message.from_wire(wire)).to_wire(), time.monotonic()

        runtime.answer_cache_hit = answer_proxy_cache_hit
        dispatch_before_proxy_cache_hit = runtime.worker_dispatch_wait_stats()["udp"]["count"]
        cache_query_wire = dns.message.make_query("proxy-cache-v2.example.test", "A").to_wire()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(_proxy_v2_header("198.51.100.43", "127.0.0.1", 0x2) + cache_query_wire, ("127.0.0.1", runtime.port))
            response, _address = client.recvfrom(65_535)
        assert dns.message.from_wire(response).question
        assert fast_path_clients == ["198.51.100.43"]
        assert runtime.worker_dispatch_wait_stats()["udp"]["count"] == dispatch_before_proxy_cache_hit
    finally:
        runtime.stop()
    assert seen_clients == ["198.51.100.42", "198.51.100.42", "127.0.0.1", "127.0.0.1"]


def _api(base: str, path: str, payload: dict | None = None, method: str | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"} if data else {}, method=method or ("GET" if data is None else "POST"))
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def _socket_read_exactly(connection: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = connection.recv(length - len(chunks))
        if not chunk:
            raise AssertionError("DNS TCP connection closed before the full response arrived")
        chunks.extend(chunk)
    return bytes(chunks)


def _socket_read_dns_message(connection: socket.socket) -> dns.message.Message:
    length = struct.unpack("!H", _socket_read_exactly(connection, 2))[0]
    return dns.message.from_wire(_socket_read_exactly(connection, length))


def _verify_client_dot() -> None:
    cert_file = APP_DIR / "testdata" / "dot-test-cert.pem"
    key_file = APP_DIR / "testdata" / "dot-test-key.pem"
    original_db_path = server.DB_PATH
    original_runtime = server.RUNTIME
    runtime = None
    server.DB_PATH = Path(TEMP.name) / "dot-ingress.sqlite3"
    try:
        server.init_db()
        try:
            DnsRuntime(server.DB_PATH, port=0, dot_cert_file=str(cert_file))
        except ValueError as error:
            assert "同时配置" in str(error)
        else:
            raise AssertionError("DoT must reject an incomplete certificate pair")
        runtime = DnsRuntime(
            server.DB_PATH,
            host="127.0.0.1",
            port=0,
            dot_host="127.0.0.1",
            dot_port=0,
            dot_cert_file=str(cert_file),
            dot_key_file=str(key_file),
        )
        runtime.start()
        info = runtime.info()
        assert info["running"] and info["transports"] == ["udp", "tcp", "dot"]
        assert info["dot_endpoint"].endswith(f":{runtime.dot_port}")
        server.RUNTIME = runtime
        assert 'dns_alternative_dns_transport_enabled{transport="dot"} 1' in server.prometheus_metrics()
        query = dns.message.make_query("dot-ingress.example.test", "A").to_wire()
        tls_client = ssl._create_unverified_context()
        with socket.create_connection(("127.0.0.1", runtime.dot_port), timeout=3) as raw:
            with tls_client.wrap_socket(raw, server_hostname="localhost") as connection:
                connection.sendall(struct.pack("!H", len(query)) + query)
                response = _socket_read_dns_message(connection)
        assert response.flags & dns.flags.QR
        assert response.rcode() == dns.rcode.SERVFAIL
    finally:
        if runtime:
            runtime.stop()
        server.RUNTIME = original_runtime
        server.DB_PATH = original_db_path


def _auth_api(opener, base: str, path: str, payload: dict | None = None, method: str | None = None, headers: dict | None = None) -> tuple[int, dict, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request_headers = {"Content-Type": "application/json"} if data else {}
    request_headers.update(headers or {})
    request = urllib.request.Request(base + path, data=data, headers=request_headers, method=method or ("GET" if data is None else "POST"))
    try:
        with opener.open(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8")), dict(error.headers)


def _http_status(opener, base: str, path: str, *, method: str = "GET", headers: dict | None = None) -> tuple[int, bytes]:
    request = urllib.request.Request(base + path, headers=headers or {}, method=method)
    try:
        with opener.open(request, timeout=3) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def _verify_management_auth(base: str) -> None:
    original_password = server.ADMIN_PASSWORD
    original_hosts = server.ALLOWED_HOSTS
    original_cookie_secure = server.COOKIE_SECURE
    try:
        server.ADMIN_PASSWORD = "mvp-auth-test-password"
        server.ALLOWED_HOSTS = set(original_hosts)
        server.COOKIE_SECURE = False
        with server.SESSION_LOCK:
            server.SESSIONS.clear()
        cookie_jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookie_jar))
        status, session, _ = _auth_api(opener, base, "/api/session")
        assert status == 200 and session == {"auth_required": True, "authenticated": False}
        assert _auth_api(opener, base, "/api/state")[0] == 401
        assert _auth_api(opener, base, "/api/live-state")[0] == 401
        assert _auth_api(opener, base, "/api/config/export")[0] == 401
        assert _auth_api(opener, base, "/api/logs")[0] == 401
        assert _auth_api(opener, base, "/api/upstreams/test", {"name": "auth-probe", "servers": ["127.0.0.1"]})[0] == 401
        assert _auth_api(opener, base, "/api/cache/clear", {})[0] == 401
        assert _auth_api(opener, base, "/api/login", {"password": "wrong-password"})[0] == 401
        status, _, _ = _auth_api(opener, base, "/api/login", {"password": server.ADMIN_PASSWORD}, headers={"Origin": base})
        assert status == 200 and len(cookie_jar) == 1
        status, session, _ = _auth_api(opener, base, "/api/session")
        assert status == 200 and session["authenticated"]
        assert _auth_api(opener, base, "/api/preview", {}, headers={"Origin": "https://attacker.invalid"})[0] == 403
        assert _auth_api(opener, base, "/api/preview", {})[0] == 200
        session_cookie = next(cookie for cookie in cookie_jar if cookie.name == server.SESSION_COOKIE)
        with server.SESSION_LOCK:
            server.SESSIONS[session_cookie.value] = time.monotonic() - 1
        status, session, _ = _auth_api(opener, base, "/api/session")
        assert status == 200 and not session["authenticated"]
        assert _auth_api(opener, base, "/api/state")[0] == 401
        assert _auth_api(opener, base, "/api/logout", method="POST", headers={"Origin": base})[0] == 200
        assert _auth_api(opener, base, "/api/state")[0] == 401

        server.ALLOWED_HOSTS.add("dns.example.test")
        server.COOKIE_SECURE = True
        remote_cookie_jar = http.cookiejar.CookieJar()
        remote_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(remote_cookie_jar))
        host = f"dns.example.test:{server.PORT}"
        remote_headers = {"Host": host}
        for path in ("/server.py", "/testdata/dot-test-key.pem", "/deploy/cluster/config-export.json"):
            status, body = _http_status(remote_opener, base, path, headers=remote_headers)
            assert status == 404, f"unauthenticated static read allowed: {path}"
            assert b"PRIVATE KEY" not in body
        status, body = _http_status(remote_opener, base, "/server.py", method="HEAD", headers=remote_headers)
        assert status == 404 and not body
        assert _http_status(remote_opener, base, "/", headers=remote_headers)[0] == 200
        assert _http_status(remote_opener, base, "/index.html", headers=remote_headers)[0] == 200
        assert _auth_api(remote_opener, base, "/api/config/export", headers=remote_headers)[0] == 401
        status, _, _ = _auth_api(remote_opener, base, "/api/login", {"password": server.ADMIN_PASSWORD}, headers={"Host": host, "Origin": f"https://{host}"})
        assert status == 200
        assert any(cookie.secure and cookie.expires for cookie in remote_cookie_jar)
        assert _auth_api(remote_opener, base, "/api/session", headers={"Host": host})[0] == 200
    finally:
        with server.SESSION_LOCK:
            server.SESSIONS.clear()
        server.ADMIN_PASSWORD = original_password
        server.ALLOWED_HOSTS = original_hosts
        server.COOKIE_SECURE = original_cookie_secure


def _verify_legacy_migration() -> None:
    legacy_config_zone = server.normalize_zone({"name": "legacy-config.example.test"})
    assert (legacy_config_zone["soa_refresh"], legacy_config_zone["soa_retry"], legacy_config_zone["soa_expire"]) == (3600, 600, 1209600)
    original_path = server.DB_PATH
    server.DB_PATH = Path(TEMP.name) / "legacy.sqlite3"
    with sqlite3.connect(server.DB_PATH) as db:
        db.execute("CREATE TABLE policies (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, domain TEXT NOT NULL, network TEXT NOT NULL, line TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 100, action_type TEXT NOT NULL DEFAULT 'answer', target TEXT NOT NULL, ttl INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL)")
        db.execute("CREATE TABLE upstream_groups (name TEXT PRIMARY KEY, servers_json TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
        db.execute("CREATE TABLE zones (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, serial INTEGER NOT NULL, default_ttl INTEGER NOT NULL DEFAULT 300, status TEXT NOT NULL DEFAULT '启用', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
        stamp = server.now_text()
        db.execute("INSERT INTO upstream_groups(name,servers_json,is_default,created_at,updated_at) VALUES(?,?,?,?,?)", ("legacy-upstream", '[{"address":"192.0.2.53","port":53}]', 0, stamp, stamp))
        db.execute("INSERT INTO zones(name,serial,default_ttl,status,created_at,updated_at) VALUES(?,?,?,?,?,?)", ("legacy.example.test", 42, 300, "启用", stamp, stamp))
    server.init_db()
    _verify_client_dot()
    _verify_dot_upstream_connection_reuse()
    _verify_doh_upstream_client_reuse()
    with server.connect() as db:
        stamp = server.now_text()
        legacy_group = db.execute("SELECT transport,tls_server_name,source_address,trust_dnssec_ad,selection_mode FROM upstream_groups WHERE name='legacy-upstream'").fetchone()
        assert tuple(legacy_group) == ("udp", "", "", 0, "latency")
        legacy_zone = db.execute("SELECT mname,rname,soa_refresh,soa_retry,soa_expire,transfer_allow_cidrs,transfer_tsig_key_name,transfer_tsig_secret FROM zones WHERE name='legacy.example.test'").fetchone()
        assert tuple(legacy_zone) == ("ns1.legacy.example.test.", "hostmaster.legacy.example.test.", 3600, 600, 1209600, "", "", "")
        db.executemany(
            "INSERT INTO policies(name,domain,network,line,priority,action_type,target,ttl,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            [
                ("教学平台优选线路", "learn.example.edu.cn", "10.20.0.0/16", "中国联通", 200, "answer", "10.20.8.15", 60, "启用", stamp),
                ("旧模拟策略", "old.example.test", "10.0.0.0/8", "内网", 100, "answer", "192.0.2.7", 60, "模拟发布", stamp),
            ],
        )
    server.init_db()
    with server.connect() as db:
        states = {row["name"]: dict(row) for row in db.execute("SELECT * FROM policies")}
    assert states["教学平台优选线路"]["status"] == "待复核"
    assert states["旧模拟策略"]["status"] == "待发布"
    assert states["旧模拟策略"]["probe_port"] == 0 and states["旧模拟策略"]["probe_interval"] == 15
    assert states["旧模拟策略"]["probe_type"] == "tcp" and states["旧模拟策略"]["probe_path"] == "/"
    assert states["旧模拟策略"]["schedule_json"] == ""
    assert states["旧模拟策略"]["expires_on"] == ""
    server.DB_PATH = original_path


def _verify_dot_upstream_connection_reuse() -> None:
    cert_file = APP_DIR / "testdata" / "dot-test-cert.pem"
    key_file = APP_DIR / "testdata" / "dot-test-key.pem"
    original_make_ssl_context = dns.query.make_ssl_context
    upstream = _DotUpstreamServer(("127.0.0.1", 0), cert_file, key_file)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    runtime = object.__new__(DnsRuntime)
    runtime.timeout = 2
    runtime._dot_tls_local = threading.local()
    runtime._dot_tls_context_lock = threading.Lock()
    runtime._dot_tls_context_value = None
    runtime._dot_tls_connections_lock = threading.Lock()
    runtime._dot_tls_connections = set()
    server_info = {"address": "127.0.0.1", "port": upstream.server_address[1]}
    group = {"transport": "tls", "tls_server_name": "localhost"}
    wrong_name_group = {"transport": "tls", "tls_server_name": "wrong.example.test"}

    def trusted_test_context(verify=True, check_hostname=True, alpns=None):
        assert verify is True and check_hostname is True and alpns == ["dot"]
        context = ssl.create_default_context(cafile=str(cert_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(alpns)
        return context

    def run_worker_queries() -> None:
        for name in ("one.example.test", "two.example.test"):
            query = dns.message.make_query(name, "A")
            response = runtime._query_upstream(query, group, server_info)
            assert response.answer[0][0].address == "192.0.2.80"
        with upstream.connection_count_lock:
            assert upstream.connection_count == 1, "DoT worker did not reuse its authenticated TLS connection"

        closed_query = dns.message.make_query("close-after-answer.example.test", "A")
        assert runtime._query_upstream(closed_query, group, server_info).answer
        retry_query = dns.message.make_query("after-reconnect.example.test", "A")
        assert runtime._query_upstream(retry_query, group, server_info).answer
        with upstream.connection_count_lock:
            assert upstream.connection_count == 2, "DoT stale-connection retry should establish one replacement connection"

        try:
            runtime._query_upstream(dns.message.make_query("bad-name.example.test", "A"), wrong_name_group, server_info)
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("DoT upstream accepted a certificate with a mismatched TLS server name")

    worker_errors: list[BaseException] = []

    def guarded_worker_queries() -> None:
        try:
            run_worker_queries()
        except BaseException as error:
            worker_errors.append(error)

    dns.query.make_ssl_context = trusted_test_context
    worker = threading.Thread(target=guarded_worker_queries, name="dns-runtime-udp_test")
    try:
        worker.start()
        worker.join(timeout=10)
        assert not worker.is_alive(), "DoT connection reuse verification timed out"
        if worker_errors:
            raise worker_errors[0]
    finally:
        dns.query.make_ssl_context = original_make_ssl_context
        runtime._close_all_dot_tls_connections()
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def _verify_doh_upstream_client_reuse() -> None:
    cert_file = APP_DIR / "testdata" / "dot-test-cert.pem"
    key_file = APP_DIR / "testdata" / "dot-test-key.pem"
    original_transport = dns.query._HTTPTransport
    upstream = _DoHUpstreamServer(("127.0.0.1", 0), cert_file, key_file)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    runtime = object.__new__(DnsRuntime)
    runtime.timeout = 2
    runtime._doh_http_local = threading.local()
    runtime._doh_clients_lock = threading.Lock()
    runtime._doh_clients = {}
    server_info = {
        "address": f"https://localhost:{upstream.server_address[1]}/dns-query",
        "port": upstream.server_address[1],
        "bootstrap_address": "127.0.0.1",
    }
    group = {"transport": "doh", "source_address": "127.0.0.1"}
    wrong_name_server = {**server_info, "address": server_info["address"].replace("localhost", "wrong.example.test")}
    transport_parameters: list[dict] = []

    class _TrustedLocalHTTPTransport(original_transport):
        def __init__(self, *args, **kwargs):
            transport_parameters.append(dict(kwargs))
            assert kwargs["verify"] is True
            assert kwargs["local_address"] == "127.0.0.1"
            assert kwargs["bootstrap_address"] == "127.0.0.1"
            assert kwargs["family"] == socket.AF_INET
            kwargs["verify"] = ssl.create_default_context(cafile=str(cert_file))
            super().__init__(*args, **kwargs)

    worker_errors: list[BaseException] = []

    def run_worker_queries() -> None:
        for name in ("one.example.test", "two.example.test"):
            response = runtime._query_upstream(dns.message.make_query(name, "A"), group, server_info)
            assert response.answer[0][0].address == "192.0.2.81"
        with upstream.connection_count_lock:
            assert upstream.connection_count == 1, "DoH worker did not reuse its TLS HTTP connection"
            assert upstream.peer_addresses == ["127.0.0.1"]

        closed_query = dns.message.make_query("close-after-answer.example.test", "A")
        assert runtime._query_upstream(closed_query, group, server_info).answer
        retry_query = dns.message.make_query("after-reconnect.example.test", "A")
        assert runtime._query_upstream(retry_query, group, server_info).answer
        with upstream.connection_count_lock:
            assert upstream.connection_count == 2, "DoH closed keepalive connection should be replaced"

        try:
            runtime._query_upstream(dns.message.make_query("bad-name.example.test", "A"), group, wrong_name_server)
        except dns_runtime._HTTPX2.RequestError as error:
            causes = []
            current = error
            while current is not None:
                causes.append(str(current).lower())
                current = current.__cause__ or current.__context__
            assert any(any(term in cause for term in ("certificate", "cert", "hostname", "verify")) for cause in causes), causes
        else:
            raise AssertionError("DoH upstream accepted a certificate with a mismatched endpoint hostname")

    def guarded_worker_queries() -> None:
        try:
            run_worker_queries()
        except BaseException as error:
            worker_errors.append(error)

    dns.query._HTTPTransport = _TrustedLocalHTTPTransport
    worker = threading.Thread(target=guarded_worker_queries, name="dns-runtime-udp_test")
    try:
        worker.start()
        worker.join(timeout=15)
        assert not worker.is_alive(), "DoH session reuse verification timed out"
        if worker_errors:
            raise worker_errors[0]
        assert len(transport_parameters) in (2, 3), f"unexpected DoH client creation count: {len(transport_parameters)}"
    finally:
        dns.query._HTTPTransport = original_transport
        runtime._close_all_doh_clients()
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def _verify_upstream_source_parameters(runtime: DnsRuntime) -> None:
    query = dns.message.make_query("source-binding.example.test", "A")
    calls: dict[str, dict] = {}
    original_udp = dns.query.udp_with_fallback
    original_tls = dns.query.tls
    original_https = dns.query.https

    def fake_udp(query: dns.message.Message, **kwargs):
        calls["udp"] = kwargs
        return dns.message.make_response(query), False

    def fake_tls(query: dns.message.Message, **kwargs):
        calls["tls"] = kwargs
        return dns.message.make_response(query)

    def fake_https(query: dns.message.Message, **kwargs):
        calls["https"] = kwargs
        return dns.message.make_response(query)

    try:
        dns.query.udp_with_fallback = fake_udp
        dns.query.tls = fake_tls
        dns.query.https = fake_https
        runtime._query_upstream(query, {"transport": "udp", "source_address": "127.0.0.2"}, {"address": "127.0.0.1", "port": 53})
        runtime._query_upstream(query, {"transport": "tls", "source_address": "127.0.0.2", "tls_server_name": "dns.example.test"}, {"address": "127.0.0.1", "port": 853})
        runtime._query_upstream(query, {"transport": "doh", "source_address": "127.0.0.2"}, {"address": "https://dns.example.test/dns-query", "port": 443})
        runtime._query_upstream(query, {"transport": "doh", "source_address": "2001:db8::2"}, {"address": "https://[2001:db8::53]/dns-query", "port": 443})
    finally:
        dns.query.udp_with_fallback = original_udp
        dns.query.tls = original_tls
        dns.query.https = original_https
    assert calls["udp"]["source"] == "127.0.0.2"
    assert calls["tls"]["source"] == "127.0.0.2"
    assert calls["https"]["source"] == "2001:db8::2" and calls["https"]["family"] == socket.AF_INET6
    doh_ipv4_calls: list[dict] = []

    def capture_https(query: dns.message.Message, **kwargs):
        doh_ipv4_calls.append(kwargs)
        return dns.message.make_response(query)

    dns.query.https = capture_https
    try:
        runtime._query_upstream(query, {"transport": "doh", "source_address": "127.0.0.2"}, {"address": "https://dns.example.test/dns-query", "port": 443})
    finally:
        dns.query.https = original_https
    assert doh_ipv4_calls[0]["source"] == "127.0.0.2" and doh_ipv4_calls[0]["family"] == socket.AF_INET
    cache_group = {"name": "cache-source", "servers": [{"address": "127.0.0.1", "port": 53}]}
    assert DnsRuntime._cache_key({**cache_group, "source_address": "127.0.0.1"}, query) != DnsRuntime._cache_key({**cache_group, "source_address": "127.0.0.2"}, query)

    cache_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    cache_key = DnsRuntime._cache_key(cache_group, cache_query)
    simple_fields = DnsRuntime._simple_query_fields(cache_query.to_wire())
    assert simple_fields is not None
    assert simple_fields[2] == cache_query.question[0].name.labels
    assert simple_fields[3] == "MiXeD.cache.example.test"
    assert DnsRuntime._simple_query_message(simple_fields).to_wire() == cache_query.to_wire()
    assert DnsRuntime._cache_key_from_fields(
        cache_group, 0, simple_fields[1], simple_fields[2], simple_fields[4], simple_fields[5],
        simple_fields[6], simple_fields[7], simple_fields[8],
    ) == cache_key
    cached_server_group = {**cache_group, "_cache_server_key": (("127.0.0.1", 53, ""),)}
    assert DnsRuntime._cache_key(cached_server_group, cache_query) == cache_key
    same_query_new_id = dns.message.make_query("MiXeD.cache.example.test", "A")
    same_query_new_id.id = (cache_query.id + 1) % 65536
    reparsed_fields = DnsRuntime._simple_query_fields(same_query_new_id.to_wire())
    assert reparsed_fields is not None and reparsed_fields[0] == same_query_new_id.id
    assert reparsed_fields[1:] == simple_fields[1:]
    assert DnsRuntime._cache_key(cache_group, same_query_new_id) == cache_key
    assert DnsRuntime._cache_key(cache_group, dns.message.make_query("mixed.cache.example.test", "A")) != cache_key
    binary_name = dns.name.Name((b"\xff", b"cache", b"example", b"test", b""))
    assert DnsRuntime._cache_key(cache_group, dns.message.make_query(binary_name, "A")) is not None
    assert DnsRuntime._simple_query_fields(dns.message.make_query(binary_name, "A").to_wire()) is None
    no_recursion_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    no_recursion_query.flags &= ~dns.flags.RD
    assert DnsRuntime._cache_key(cache_group, no_recursion_query) != cache_key
    checking_disabled_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    checking_disabled_query.flags |= dns.flags.CD
    assert DnsRuntime._cache_key(cache_group, checking_disabled_query) != cache_key
    authenticated_data_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    authenticated_data_query.flags |= dns.flags.AD
    assert DnsRuntime._cache_key(cache_group, authenticated_data_query) != cache_key
    plain_edns_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    plain_edns_query.use_edns(edns=0)
    plain_edns_fields = DnsRuntime._simple_query_fields(plain_edns_query.to_wire())
    assert plain_edns_fields is not None
    assert DnsRuntime._cache_key_from_fields(
        cache_group, 0, plain_edns_fields[1], plain_edns_fields[2], plain_edns_fields[4], plain_edns_fields[5],
        plain_edns_fields[6], plain_edns_fields[7], plain_edns_fields[8],
    ) == DnsRuntime._cache_key(cache_group, plain_edns_query)
    assert DnsRuntime._simple_query_message(plain_edns_fields).to_wire() == plain_edns_query.to_wire()
    dnssec_edns_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    dnssec_edns_query.use_edns(edns=0, ednsflags=dns.flags.DO)
    assert DnsRuntime._simple_query_fields(dnssec_edns_query.to_wire()) is None
    assert DnsRuntime._cache_key(cache_group, plain_edns_query) != DnsRuntime._cache_key(cache_group, dnssec_edns_query)
    additional_query = dns.message.make_query("MiXeD.cache.example.test", "A")
    additional_query.additional.append(dns.rrset.from_text("glue.cache.example.test.", 30, "IN", "A", "192.0.2.1"))
    assert DnsRuntime._cache_key(cache_group, additional_query) is None
    assert DnsRuntime._simple_query_fields(additional_query.to_wire()) is None
    for qtype in ("TXT", "MX", "HTTPS", "SVCB"):
        generic_query = dns.message.make_query("cache.example.test", qtype)
        generic_fields = DnsRuntime._simple_query_fields(generic_query.to_wire())
        assert generic_fields is not None and generic_fields[4] == generic_query.question[0].rdtype
        assert DnsRuntime._simple_query_message(generic_fields).to_wire() == generic_query.to_wire()
    for qtype in ("AXFR", "IXFR"):
        assert DnsRuntime._simple_query_fields(dns.message.make_query("cache.example.test", qtype).to_wire()) is None


def _verify_log_batch_deadline_race() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime._log_queue = queue.Queue()
    runtime._log_queue.put(("log", ()))
    stopped = threading.Event()
    runtime._log_queue.put(("stop", stopped))
    runtime._write_log_batch = lambda batch: None

    clock_values = iter((0.0, 0.004, 0.006))
    original_time = dns_runtime.time
    dns_runtime.time = SimpleNamespace(monotonic=lambda: next(clock_values))
    try:
        runtime._log_loop()
    finally:
        dns_runtime.time = original_time

    assert stopped.is_set()
    assert runtime._log_queue.unfinished_tasks == 0


def _verify_query_log_batch_size() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime._log_queue = queue.Queue()
    for index in range(300):
        runtime._log_queue.put(("log", (index,)))
    stopped = threading.Event()
    runtime._log_queue.put(("stop", stopped))
    batches: list[int] = []
    runtime._write_log_batch = lambda batch: batches.append(len(batch))
    original_time = dns_runtime.time
    dns_runtime.time = SimpleNamespace(monotonic=lambda: 0.0)
    try:
        runtime._log_loop()
    finally:
        dns_runtime.time = original_time
    assert batches == [dns_runtime.DNS_QUERY_LOG_BATCH_SIZE, 300 - dns_runtime.DNS_QUERY_LOG_BATCH_SIZE]
    assert stopped.is_set() and runtime._log_queue.unfinished_tasks == 0


def _verify_policy_matching_skips_clock_without_temporal_rules() -> None:
    runtime = object.__new__(DnsRuntime)
    policy = {
        "id": 1, "name": "warm-cache-policy", "schedule_json": "", "expires_on": "",
        "action_type": "answer", "target": "192.0.2.1", "priority": 100,
    }
    runtime._query_config = lambda: {
        "exact_policies": {"cache.example.test": [(policy, ipaddress.ip_network("127.0.0.0/8"), False, "cache.example.test")]},
        "suffix_policies": {},
    }
    runtime._active_blocklists = lambda: []

    class _UnexpectedClock:
        @staticmethod
        def now(*_args, **_kwargs):
            raise AssertionError("政策没有排期或到期日时不应读取系统时间")

    original_datetime = dns_runtime.datetime
    dns_runtime.datetime = _UnexpectedClock
    try:
        matches = DnsRuntime._matching_policies(runtime, "127.0.0.1", "cache.example.test", "A")
    finally:
        dns_runtime.datetime = original_datetime
    assert [match["id"] for match in matches] == [policy["id"]]


def _verify_policy_matching_result_cache() -> None:
    runtime = object.__new__(DnsRuntime)
    runtime._policy_match_cache_local = threading.local()
    calls = [0]
    returned_matches = [{"id": 1, "action_type": "answer"}]

    def matching(*_args, **_kwargs):
        calls[0] += 1
        return returned_matches

    runtime._matching_policies = matching
    config = {"has_dynamic_policies": False}
    blocklists = []
    first = runtime._cached_matching_policies(
        "127.0.0.1", "Api.Example.test.", "A", config=config, active_blocklists=blocklists,
    )
    second = runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=config, active_blocklists=blocklists,
    )
    assert first is second and calls[0] == 1

    changed_config = {"has_dynamic_policies": False}
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=changed_config, active_blocklists=blocklists,
    )
    changed_blocklists = []
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=changed_config, active_blocklists=changed_blocklists,
    )
    assert calls[0] == 3

    current_blocklists = [[]]
    runtime._active_blocklists = lambda: current_blocklists[0]
    implicit_blocklist_config = {"has_dynamic_policies": False}
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=implicit_blocklist_config, active_blocklists=None,
    )
    current_blocklists[0] = [{"id": 1, "domains": {"example.test"}}]
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=implicit_blocklist_config, active_blocklists=None,
    )
    assert calls[0] == 5

    dynamic_config = {"has_dynamic_policies": True}
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=dynamic_config, active_blocklists=changed_blocklists,
    )
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=dynamic_config, active_blocklists=changed_blocklists,
    )
    assert calls[0] == 7

    returned_matches = [{"id": 2, "action_type": "answer_pool"}]
    pool_config = {"has_dynamic_policies": False}
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=pool_config, active_blocklists=changed_blocklists,
    )
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=pool_config, active_blocklists=changed_blocklists,
    )
    assert calls[0] == 9

    returned_matches = [{"id": index, "action_type": "answer"} for index in range(
        dns_runtime.DNS_POLICY_MATCH_CACHE_MAX_MATCHES + 1
    )]
    large_config = {"has_dynamic_policies": False}
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=large_config, active_blocklists=changed_blocklists,
    )
    runtime._cached_matching_policies(
        "127.0.0.1", "api.example.test", "A", config=large_config, active_blocklists=changed_blocklists,
    )
    assert calls[0] == 11

    returned_matches = [{"id": 3, "action_type": "answer"}]
    bounded_config = {"has_dynamic_policies": False}
    for index in range(dns_runtime.DNS_POLICY_MATCH_CACHE_MAX_ENTRIES + 1):
        runtime._cached_matching_policies(
            "127.0.0.1", f"node-{index}.example.test", "A",
            config=bounded_config, active_blocklists=changed_blocklists,
        )
    cache = runtime._policy_match_cache_local.matches
    assert len(cache) == dns_runtime.DNS_POLICY_MATCH_CACHE_MAX_ENTRIES
    assert ("127.0.0.1", "node-0.example.test", "A") not in cache


def _verify_policy_network_prefix_index() -> None:
    suffix_entries = []
    exact_entries = []

    def add_entry(
        entries,
        policy_id: int,
        network: str,
        *,
        suffix: bool,
        priority: int = 100,
        action_type: str = "block_nxdomain",
        target: str = "test",
    ) -> None:
        root = "example.test" if suffix else "api.example.test"
        row = {
            "id": policy_id, "name": f"policy-{policy_id}", "domain": root, "line": f"policy-{policy_id}",
            "schedule_json": "", "expires_on": "", "action_type": action_type, "target": target,
            "priority": priority, "ttl": 60,
        }
        entries.append((row, ipaddress.ip_network(network), suffix, root))

    for index in range(18):
        network = f"198.18.{index // 256}.{index % 256}/32"
        add_entry(suffix_entries, index + 1, network, suffix=True)
        add_entry(exact_entries, index + 101, network, suffix=False)
    add_entry(suffix_entries, 50, "192.0.2.0/24", suffix=True, priority=150, action_type="answer", target="192.0.2.50")
    add_entry(suffix_entries, 51, "2001:db8::/32", suffix=True, priority=120)
    add_entry(exact_entries, 150, "192.0.2.0/24", suffix=False, priority=250, action_type="answer", target="192.0.2.150")
    add_entry(exact_entries, 151, "2001:db8::/32", suffix=False, priority=220)

    config = {
        "exact_policies": {"api.example.test": exact_entries},
        "suffix_policies": {"example.test": suffix_entries},
        "exact_policy_network_indexes": DnsRuntime._build_policy_network_indexes({"api.example.test": exact_entries}),
        "suffix_policy_network_indexes": DnsRuntime._build_policy_network_indexes({"example.test": suffix_entries}),
    }
    assert config["exact_policy_network_indexes"]
    assert config["suffix_policy_network_indexes"]
    runtime = object.__new__(DnsRuntime)
    runtime._query_config = lambda: config
    runtime._active_blocklists = lambda: []
    runtime._simple_query_fields = lambda _wire: None
    runtime._log = lambda *_args: None

    legacy_config = {"exact_policies": config["exact_policies"], "suffix_policies": config["suffix_policies"]}
    for client_ip in ("192.0.2.20", "::ffff:192.0.2.20", "203.0.113.8"):
        for qname in ("www.example.test", "api.example.test"):
            indexed = DnsRuntime._matching_policies(runtime, client_ip, qname, "A", config=config)
            legacy = DnsRuntime._matching_policies(runtime, client_ip, qname, "A", config=legacy_config)
            assert [row["id"] for row in indexed] == [row["id"] for row in legacy]
    assert [row["id"] for row in DnsRuntime._matching_policies(runtime, "::ffff:192.0.2.20", "api.example.test", "A", config=config)] == [150, 50]
    for qname, expected_address in (("www.example.test", "192.0.2.50"), ("api.example.test", "192.0.2.150")):
        query = dns.message.make_query(qname, "A")
        response_wire = DnsRuntime._answer(runtime, query.to_wire(), "192.0.2.20")
        response = dns.message.from_wire(response_wire)
        assert response.answer[0][0].address == expected_address


def _verify_static_policy_response_cache() -> None:
    domain = "api.example.test"
    row = {
        "id": 1, "name": "fixed-answer", "domain": domain, "line": "fixed-answer", "schedule_json": "",
        "expires_on": "", "action_type": "answer", "target": "192.0.2.44", "priority": 100, "ttl": 60,
    }
    row["_answer_rdata"] = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, row["target"])
    row["_answer_rrset"] = dns.rrset.from_rdata(
        dns.name.from_text(domain + "."), row["ttl"], row["_answer_rdata"],
    )
    entries = [(row, ipaddress.ip_network("127.0.0.0/8"), False, domain)]
    config = {"exact_policies": {domain: entries}, "suffix_policies": {}}
    runtime = object.__new__(DnsRuntime)
    runtime._query_config = lambda: config
    active_blocklists = []
    runtime._active_blocklists = lambda: active_blocklists
    matching_calls = [0]
    original_matching_policies = runtime._matching_policies

    def counted_matching_policies(*args, **kwargs):
        matching_calls[0] += 1
        return original_matching_policies(*args, **kwargs)

    runtime._matching_policies = counted_matching_policies
    runtime._policy_response_cache_shared = OrderedDict()
    runtime._policy_response_cache_shared_lock = threading.Lock()
    logged_queries = []
    runtime._log = lambda *args: logged_queries.append(args)

    cases = (
        ("Api.Example.test", dns.flags.RD, False, 0x1001),
        ("Api.Example.test", dns.flags.RD, False, 0x1002),
        ("api.example.test", dns.flags.RD, False, 0x1003),
        ("Api.Example.test", dns.flags.RD | dns.flags.CD, False, 0x1004),
        ("Api.Example.test", dns.flags.RD, True, 0x1005),
    )
    for qname, flags, edns, query_id in cases:
        query = dns.message.make_query(qname, "A")
        query.id = query_id
        query.flags = flags
        if edns:
            query.use_edns(payload=1400)
        response_wire = DnsRuntime._answer(runtime, query.to_wire(), "127.0.0.1")
        response = dns.message.from_wire(response_wire)
        assert response.id == query_id
        assert response.question[0].name.to_text().rstrip(".") == qname
        assert response.answer[0][0].address == "192.0.2.44"
        assert response.edns == (0 if edns else -1)
        assert response.payload == (8192 if edns else 0)
    assert len(logged_queries) == len(cases)
    assert matching_calls[0] == 1

    cache = runtime._policy_response_cache()
    assert len(cache) == 4
    assert all(template[:2] == b"\x00\x00" for template in cache.values())
    runtime._policy_response_cache_shared.clear()
    cache.clear()
    query = dns.message.make_query("Api.Example.test", "A")
    query.id = 0x2001
    worker = threading.Thread(target=DnsRuntime._answer, args=(runtime, query.to_wire(), "127.0.0.1"))
    worker.start()
    worker.join()
    fields = DnsRuntime._simple_query_fields(query.to_wire())
    cached, _matching = runtime._answer_simple_cache_hit(
        query.to_wire(), "127.0.0.1", time.monotonic(), fields, config=config, active_blocklists=[],
    )
    assert cached is None
    cached, _matching = runtime._answer_simple_cache_hit(
        query.to_wire(), "127.0.0.1", time.monotonic(), fields, config=config, active_blocklists=[],
        allow_shared_policy_response=True,
    )
    response = dns.message.from_wire(cached)
    assert response.id == query.id
    assert response.answer[0][0].address == "192.0.2.44"
    fields = DnsRuntime._simple_query_fields(dns.message.make_query(domain, "A").to_wire())
    assert DnsRuntime._static_policy_response_cache_key({**row, "schedule_json": "scheduled"}, fields) is None
    assert DnsRuntime._static_policy_response_cache_key({**row, "expires_on": "2099-01-01"}, fields) is None

    for index in range(dns_runtime.DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES + 4):
        runtime._store_policy_response(("eviction", index), b"\x00" * 12)
    assert len(cache) == dns_runtime.DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES
    assert ("eviction", 0) not in cache


def main() -> None:
    # The verifier only calls loopback services; inherited workstation proxies
    # must not intercept requests to its temporary local HTTP servers.
    urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
    _verify_runtime_log_timestamp_second_cache()
    _verify_recursion_decision_cache()
    _verify_empty_authoritative_zone_fast_path()
    _verify_log_batch_deadline_race()
    _verify_query_log_batch_size()
    _verify_policy_matching_skips_clock_without_temporal_rules()
    _verify_policy_matching_result_cache()
    _verify_policy_network_prefix_index()
    _verify_static_policy_response_cache()
    _verify_legacy_migration()
    _verify_query_log_retention()
    _verify_query_log_queue_overflow_is_nonblocking()
    server.init_db()
    _verify_udp_worker_pool()
    _verify_tcp_worker_pool()
    _verify_tcp_shutdown_closes_idle_connections()
    _verify_dns_stream_worker_count_configuration()
    _verify_dns_stream_query_slot_fast_path()
    _verify_dns_stream_frame_timeout()
    _verify_idle_tcp_and_dot_connections_do_not_block_queries()
    _verify_tcp_listener_backlog()
    _verify_proxy_protocol_v2()
    try:
        DnsRuntime(server.DB_PATH, host="0.0.0.0", port=0, proxy_protocol=True)
    except ValueError as error:
        assert "回环 IP" in str(error)
    else:
        raise AssertionError("PROXY protocol backends must not bind a public address")
    with server.connect() as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    console_html = (APP_DIR / "index.html").read_text(encoding="utf-8")
    release_version = (APP_DIR / "VERSION").read_text(encoding="utf-8").strip()
    readme_text = (APP_DIR / "README.md").read_text(encoding="utf-8")
    assert f"当前正式版为 [v{release_version}](https://github.com/ThinkHao/dns-alternative-prototype/releases/tag/v{release_version})" in readme_text
    assert f"ghcr.io/thinkhao/dns-alternative-prototype:v{release_version}" in readme_text
    assert f"DNS_ALT_VERSION=v{release_version}" in readme_text
    assert f"VERSION=v{release_version}" in readme_text
    for template_name in (
        "dns-alternative.container",
        "dns-alternative-host-network.container",
        "dns-alternative-dnsdist-backend.container",
    ):
        template = (APP_DIR / "deploy" / "podman" / template_name).read_text(encoding="utf-8")
        assert f"Image=ghcr.io/thinkhao/dns-alternative-prototype:v{release_version}" in template
    assert "deploy/podman/upgrade_image.py" in readme_text
    assert "未实现节点注册、心跳监控、配置分发或集群状态同步" in console_html
    assert "events: []," in console_html and "policies: []," in console_html and "logs: []" in console_html
    assert "window.apiConnectionError = describeApiFailure(endpoint, error);\n        clearAuthenticatedState();" in console_html
    assert "let authTransition = 0;" in console_html
    assert "button.textContent.trim() !== '退出登录'" in console_html
    assert "fetchWithTimeout('/api/logout', {method:'POST', cache:'no-store'})" in console_html
    assert "const authRevision = authTransition;" in console_html and "if (authRevision !== authTransition) return;" in console_html
    assert 'id="serviceStatusBadge"' in console_html and "renderServiceStatusBadge" in console_html
    assert "DNS 服务运行中" in console_html and "需要管理员登录" in console_html
    assert 'id="runtimeStateLabel" data-state="connecting"' in console_html
    assert "function managementApiStatus()" in console_html and "function renderConnectionIndicators()" in console_html
    assert "管理 API 响应超时" in console_html and "管理 API 返回错误" in console_html and "管理 API 连接失败" in console_html
    assert "点击右上角“管理员登录”后查看 DNS 状态、策略和查询日志。" in console_html
    assert '<button id="authButton" class="btn" onclick="handleAuthButton()">连接中…</button>' in console_html
    assert '.state-label[data-state="online"]' in console_html and '.state-label[data-state="error"]' in console_html
    assert '<strong id="overviewDataLabel">正在连接管理 API</strong>' in console_html
    assert "本机 MVP" not in console_html and "DNS 只监听回环地址" not in console_html and "演示操作员" not in console_html
    assert "document.getElementById('clock').textContent = new Date().toLocaleString" in console_html
    assert 'id="uSourceAddress"' in console_html and "source_address:String(form.get('source_address')" in console_html
    assert "出口线路标签" in console_html and "转发策略会继承此标签" in console_html
    assert "state.upstream_stats" in console_html and "真实转发状态" in console_html
    assert "p95_upper_bound_ms" in console_html and "latency_samples" in console_html and "本次启动暂无 P95 样本" in console_html
    assert "renderUpstreamTrend" in console_html and "latency_history" in console_html and "最近 5 分钟趋势" in console_html
    assert 'id="overviewQueryP95"' in console_html and 'id="overviewUpstreamMean"' in console_html
    assert 'id="overviewUpstreamP95"' in console_html and "formatP95(upstreamDurationStats[transport])" in console_html
    assert "upstreamP95Element.textContent" in console_html and "暂无转发样本" in console_html
    assert 'id="overviewCacheHitRate"' in console_html and 'runtime.cache_hits' in console_html and 'runtime.cache_misses' in console_html
    assert "cacheHits / cacheLookups * 100" in console_html and "尚无上游响应缓存样本" in console_html
    assert 'id="overviewCacheCoalescedQueries"' in console_html and 'runtime.cache_coalesced_queries' in console_html
    assert "p95_upper_bound_seconds" in console_html and "updateOverviewPerformance" in console_html
    assert "正在测试每台上游的随机子域 probe-*.example.com. A（7 次）" in console_html and "median_latency_ms" in console_html and "successful_samples" in console_html
    assert 'id="uTestDomain"' in console_html and 'id="uTestType"' in console_html and "会将此域名发送给组内每台上游" in console_html
    assert "domain_consistency" in console_html and "业务域名校验条件已变化" in console_html and "拆分上游组" in console_html
    assert "答案一致性" in console_html and "mismatched_samples" in console_html and "difference_fields" in console_html and "Additional" in console_html and "已禁用“按测速结果调整输入顺序”" in console_html
    assert 'id="uSelectionMode"' in console_html and "selection_mode:String(form.get('selection_mode')" in console_html
    assert "按配置顺序（第一台为主，后续为备用）" in console_html and "SERVFAIL 上游暂后置" in console_html
    assert "function upstreamTestRecommendation" in console_html and "建议优先使用" in console_html and "建议复测后再调整" in console_html
    assert "当前按配置顺序主备" in console_html and "function upstreamSelectionNote" in console_html
    assert "function upstreamConsistencyExplanation" in console_html and "Answer 为空，NODATA" in console_html and "请填写实际域名进行对照测试" in console_html
    assert "运行时优先尝试近期延迟较低的健康上游" in console_html and "运行时按配置顺序尝试健康上游" in console_html
    assert "测速排序只调整输入配置顺序" in console_html and "按域名分流" in console_html
    assert "function upstreamDomainScopedRecommendation" in console_html and "仅包含此服务器的上游组" in console_html
    assert 'id="applyUpstreamTestOrderButton"' in console_html and "function applyUpstreamTestOrder" in console_html
    assert "未成功的地址保留在末尾作为回退" in console_html and "invalidateUpstreamTestOrder" in console_html
    assert "冷却中" in console_html and "健康上游不可用时回退" in console_html and "下次查询将探测" not in console_html
    assert "if (!document.hidden) loadServerState();" in console_html and "visibilitychange" in console_html
    assert "loadLiveState" in console_html and "/api/live-state" in console_html
    assert "recursor-01" not in console_html and "nodeTable" not in console_html
    try:
        DnsRuntime(server.DB_PATH, port=0, recursion_allow_cidrs=("not-a-cidr",))
    except ValueError as error:
        assert "网段无效" in str(error)
    else:
        raise AssertionError("invalid recursion allowlist should fail before binding sockets")
    tls_defaults = server.normalize_upstream({"name": "dot-default", "transport": "tls", "tls_server_name": "DNS.Google.", "servers": ["8.8.8.8"]})
    assert tls_defaults["servers"] == [{"address": "8.8.8.8", "port": 853}]
    assert tls_defaults["transport"] == "tls" and tls_defaults["tls_server_name"] == "dns.google"
    source_defaults = server.normalize_upstream({"name": "source-default", "source_address": "127.0.0.2", "servers": ["127.0.0.1"]})
    assert source_defaults["source_address"] == "127.0.0.2" and source_defaults["egress_line"] == ""
    tagged_upstream = server.normalize_upstream({"name": "tagged-upstream", "egress_line": "中国联通", "servers": ["192.0.2.53"]})
    assert tagged_upstream["egress_line"] == "中国联通"
    try:
        server.normalize_upstream({"name": "bad-line", "egress_line": "未知线路", "servers": ["192.0.2.53"]})
    except ValueError:
        pass
    else:
        raise AssertionError("unsupported egress line labels should be rejected")
    for source_payload in (
        {"name": "bad-source", "source_address": "not-an-ip", "servers": ["127.0.0.1"]},
        {"name": "bad-source", "source_address": "0.0.0.0", "servers": ["127.0.0.1"]},
        {"name": "bad-source-family", "source_address": "127.0.0.2", "servers": ["2001:db8::53"]},
        {"name": "bad-source-doh", "transport": "doh", "source_address": "127.0.0.2", "servers": [{"address": "https://dns.example.test/dns-query", "bootstrap_address": "2001:db8::53"}]},
        {"name": "bad-source-doh-endpoint", "transport": "doh", "source_address": "127.0.0.2", "servers": ["https://[2001:db8::53]/dns-query"]},
    ):
        try:
            server.normalize_upstream(source_payload)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid source address or address-family mismatch should be rejected")
    relative_target = server.normalize_zone_record({"owner": "alias", "type": "CNAME", "value": "www", "ttl": 60}, "hosted.example.test")
    external_target = server.normalize_zone_record({"owner": "alias", "type": "NS", "value": "ns1.external.example.", "ttl": 60}, "hosted.example.test")
    assert relative_target["value"] == "www.hosted.example.test."
    assert external_target["value"] == "ns1.external.example."
    doh_defaults = server.normalize_upstream({"name": "doh-default", "transport": "doh", "servers": ["https://Cloudflare-DNS.com/dns-query", {"address": "https://dns.google:8443/custom", "bootstrap_address": "8.8.8.8"}]})
    assert doh_defaults["servers"] == [{"address": "https://cloudflare-dns.com/dns-query", "port": 443}, {"address": "https://dns.google:8443/custom", "port": 8443, "bootstrap_address": "8.8.8.8"}]
    for endpoint in ("http://dns.example.test/dns-query", "https://user@dns.example.test/dns-query", "https://dns.example.test/dns-query?token=x", "https://dns.example.test:0/dns-query"):
        try:
            server.normalize_upstream({"name": "bad-doh", "transport": "doh", "servers": [endpoint]})
        except ValueError:
            pass
        else:
            raise AssertionError("invalid DoH endpoints should be rejected")
    try:
        server.normalize_upstream({"name": "bad-doh-bootstrap", "transport": "doh", "servers": [{"address": "https://dns.example.test/dns-query", "bootstrap_address": "not-an-ip"}]})
    except ValueError:
        pass
    else:
        raise AssertionError("invalid DoH bootstrap addresses should be rejected")
    legacy_config = server.normalize_config({"schema_version": "dns-local-config/v1", "policies": [], "upstream_groups": [{"name": "legacy-upstream", "servers": ["192.0.2.53"], "is_default": True}]})
    assert legacy_config["upstream_groups"][0]["transport"] == "udp"
    assert legacy_config["upstream_groups"][0]["servers"] == [{"address": "192.0.2.53", "port": 53}]
    assert legacy_config["upstream_groups"][0]["egress_line"] == ""
    assert legacy_config["upstream_groups"][0]["trust_dnssec_ad"] is False
    assert legacy_config["upstream_groups"][0]["selection_mode"] == "latency"
    assert server.normalize_upstream({"name": "priority-upstream", "servers": ["192.0.2.53"], "selection_mode": "priority"})["selection_mode"] == "priority"
    try:
        server.normalize_upstream({"name": "bad-selection-mode", "servers": ["192.0.2.53"], "selection_mode": "round-robin"})
    except ValueError:
        pass
    else:
        raise AssertionError("unsupported upstream selection modes should be rejected")
    tagged_config = server.normalize_config({
        "schema_version": "dns-local-config/v1",
        "policies": [{"name": "线路映射", "domain": "line.example.test", "network": "127.0.0.0/8", "line": "教育网", "action_type": "forward", "target": "telecom-upstream", "ttl": 60}],
        "upstream_groups": [{"name": "telecom-upstream", "servers": ["192.0.2.53"], "egress_line": "中国联通"}],
    })
    assert tagged_config["policies"][0]["line"] == "中国联通"
    try:
        server.normalize_upstream({"name": "plaintext-ad", "servers": ["192.0.2.53"], "trust_dnssec_ad": True})
    except ValueError as error:
        assert "证书校验" in str(error)
    else:
        raise AssertionError("DNSSEC AD trust must require an authenticated encrypted upstream")
    trusted_dot = server.normalize_upstream({"name": "trusted-dot", "servers": ["192.0.2.53"], "transport": "tls", "trust_dnssec_ad": True})
    trusted_doh = server.normalize_upstream({"name": "trusted-doh", "servers": ["https://dns.example.test/dns-query"], "transport": "doh", "trust_dnssec_ad": True})
    assert trusted_dot["trust_dnssec_ad"] and trusted_doh["trust_dnssec_ad"]
    try:
        server.normalize_upstream({"name": "bad-transport", "transport": "https", "servers": ["8.8.8.8"]})
    except ValueError as error:
        assert "传输方式" in str(error)
    else:
        raise AssertionError("unsupported upstream transport should be rejected")
    mock_udp = _UDPServer(("127.0.0.1", 0), _MockUDPHandler)
    mock_udp.client_sources = queue.Queue()
    mock_udp.request_count_lock = threading.Lock()
    mock_udp.request_count = 0
    mock_udp.response_delay_seconds = 0.0
    mock_port = mock_udp.server_address[1]
    threading.Thread(target=mock_udp.serve_forever, daemon=True).start()
    mock_ipv6 = _IPv6UDPServer(("::1", 0), _MockUDPHandler)
    mock_ipv6_port = mock_ipv6.server_address[1]
    threading.Thread(target=mock_ipv6.serve_forever, daemon=True).start()

    runtime = DnsRuntime(server.DB_PATH, port=0, timeout=1)
    _verify_upstream_source_parameters(runtime)
    _verify_upstream_server_cooldown(runtime)
    _verify_adaptive_timeout_for_known_fast_upstream(runtime)
    _verify_upstream_latency_order(runtime)
    _verify_upstream_priority_order(runtime)
    _verify_duration_summaries(runtime)
    _verify_upstream_latency_restart_hints(runtime)
    _verify_upstream_fastest_first_and_fallback(runtime)
    _verify_upstream_servfail_fallback(runtime)
    _verify_upstream_runtime_stats(runtime)
    assert runtime.info()["transports"] == ["udp", "tcp"]
    runtime_duration_stats = runtime.info()["query_duration_stats"]["udp"]
    assert "p50_upper_bound_seconds" in runtime_duration_stats and "p95_upper_bound_seconds" in runtime_duration_stats
    transfer_keyring_lookups: list[bool] = []
    original_transfer_keyring = runtime._transfer_tsig_keyring

    def track_transfer_keyring() -> dict:
        transfer_keyring_lookups.append(True)
        return original_transfer_keyring()

    runtime._transfer_tsig_keyring = track_transfer_keyring
    assert runtime.authoritative_transfer(dns.message.make_query("ordinary.example.test", "A").to_wire(), "127.0.0.1") is None
    assert not transfer_keyring_lookups
    runtime._transfer_tsig_keyring = original_transfer_keyring
    runtime.start()
    startup_config = runtime._query_config_snapshot
    assert startup_config[1] is not None
    runtime._query_config_snapshot = (0.0, startup_config[1])
    with patch.object(runtime, "_connect", side_effect=AssertionError("cached DNS configuration was unexpectedly reloaded")):
        assert runtime._query_config() is startup_config[1]
    runtime._query_config_snapshot = startup_config
    with runtime._connect() as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
    ipv6_runtime = None
    dualstack_runtime = None
    health_tcp = None
    health_tcp6 = None
    health_http = None
    server.RUNTIME = runtime
    http = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    server.PORT = int(http.server_address[1])
    http_thread = threading.Thread(target=http.serve_forever, daemon=True)
    http_thread.start()
    base = f"http://127.0.0.1:{server.PORT}"

    try:
        for document_path in ("/", "/index.html"):
            with urllib.request.urlopen(base + document_path, timeout=5) as console_response:
                assert console_response.status == 200
                assert console_response.headers.get("Cache-Control") == "no-cache"
        with urllib.request.urlopen(base + "/api/session", timeout=5) as session_response:
            assert session_response.headers.get("Cache-Control") == "no-store"
        server.RUNTIME = None
        status, unhealthy = _api(base, "/api/health")
        assert status == 503 and not unhealthy["ok"]
        status, unavailable_test = _api(base, "/api/upstreams/test", {"name": "runtime-down", "servers": ["127.0.0.1"]})
        assert status == 503 and "尚未启动" in unavailable_test["error"]
        status, unavailable_cache = _api(base, "/api/cache/clear", {})
        assert status == 503 and "尚未启动" in unavailable_cache["error"]
        server.RUNTIME = runtime
        status, health = _api(base, "/api/health")
        assert status == 200 and health["dns_runtime"]["running"]
        assert health["dnsdist_connected"] is None and health["production_nodes_connected"] is None
        _verify_management_auth(base)
        status, initial = _api(base, "/api/state")
        assert status == 200 and initial["policies"] == [] and initial["upstreams"] == []
        assert initial["upstream_stats"] == []
        status, initial_live = _api(base, "/api/live-state")
        assert status == 200 and initial_live["dns_runtime"]["running"] and initial_live["logs"] == []
        assert set(initial_live) == {"logs", "upstream_stats", "version", "dns_runtime"}
        assert len(initial_live["logs"]) <= 5
        original_flush_logs = runtime.flush_logs

        def unexpected_live_read_flush(*_args, **_kwargs):
            raise AssertionError("Live and paginated log reads must not wait for the asynchronous log writer.")

        runtime.flush_logs = unexpected_live_read_flush
        try:
            status, _ = _api(base, "/api/live-state")
            assert status == 200
            status, _ = _api(base, "/api/logs?page=1")
            assert status == 200
        finally:
            runtime.flush_logs = original_flush_logs
        config_before_upstream = runtime._query_config()

        status, _ = _api(base, "/api/upstreams", {"name": "lab-upstream", "servers": [{"address": "127.0.0.1", "port": mock_port}], "source_address": "127.0.0.1", "is_default": True})
        assert status == 201
        config_after_upstream = runtime._query_config()
        assert config_after_upstream is not config_before_upstream
        assert runtime._get_group()["name"] == "lab-upstream"
        cache_coalesced_before = runtime.info()["cache_coalesced_queries"]
        with mock_udp.request_count_lock:
            coalescing_requests_before = mock_udp.request_count
        mock_udp.response_delay_seconds = 0.1
        coalescing_barrier = threading.Barrier(16)

        def query_coalesced_miss(item: tuple[str, int]) -> tuple[int, str]:
            transport, index = item
            coalescing_barrier.wait(timeout=3)
            query = dns.message.make_query("coalesced-miss.example.test", "A")
            query.id = 1000 + index
            answer = (
                dns.query.udp(query, "127.0.0.1", port=runtime.port, timeout=3)
                if transport == "udp"
                else dns.query.tcp(query, "127.0.0.1", port=runtime.port, timeout=3)
            )
            return answer.id, answer.answer[0][0].address

        try:
            with ThreadPoolExecutor(max_workers=16) as pool:
                coalesced_answers = list(pool.map(query_coalesced_miss, [
                    *(("udp", index) for index in range(8)),
                    *(("tcp", index + 8) for index in range(8)),
                ]))
        finally:
            mock_udp.response_delay_seconds = 0.0
        with mock_udp.request_count_lock:
            coalescing_upstream_requests = mock_udp.request_count - coalescing_requests_before
        assert coalesced_answers == [(1000 + index, "203.0.113.8") for index in range(16)]
        assert coalescing_upstream_requests == 1, coalescing_upstream_requests
        cacheable_coalescing_upstream_requests = coalescing_upstream_requests
        cache_coalesced_queries = runtime.info()["cache_coalesced_queries"] - cache_coalesced_before
        assert cache_coalesced_queries > 0, cache_coalesced_queries

        with mock_udp.request_count_lock:
            uncached_coalescing_requests_before = mock_udp.request_count
        mock_udp.response_delay_seconds = 0.1
        negative_coalescing_barrier = threading.Barrier(16)

        def query_coalesced_negative(index: int) -> tuple[int, int]:
            negative_coalescing_barrier.wait(timeout=3)
            query = dns.message.make_query("missing-without-soa.example.test", "A")
            query.id = 2000 + index
            answer = (
                dns.query.udp(query, "127.0.0.1", port=runtime.port, timeout=3)
                if index < 8
                else dns.query.tcp(query, "127.0.0.1", port=runtime.port, timeout=3)
            )
            assert not any(rrset.rdtype == dns.rdatatype.SOA for rrset in answer.authority)
            return answer.id, answer.rcode()

        try:
            with ThreadPoolExecutor(max_workers=16) as pool:
                coalesced_negative_answers = list(pool.map(query_coalesced_negative, range(16)))
        finally:
            mock_udp.response_delay_seconds = 0.0
        with mock_udp.request_count_lock:
            uncached_coalescing_upstream_requests = mock_udp.request_count - uncached_coalescing_requests_before
        assert coalesced_negative_answers == [(2000 + index, dns.rcode.NXDOMAIN) for index in range(16)]
        assert uncached_coalescing_upstream_requests == 1, uncached_coalescing_upstream_requests
        coalescing_upstream_requests += uncached_coalescing_upstream_requests
        followup_uncached = dns.query.udp(
            dns.message.make_query("missing-without-soa.example.test", "A"),
            "127.0.0.1", port=runtime.port, timeout=3,
        )
        assert followup_uncached.rcode() == dns.rcode.NXDOMAIN
        with mock_udp.request_count_lock:
            uncached_followup_requests = mock_udp.request_count - uncached_coalescing_requests_before
        assert uncached_followup_requests == 2, uncached_followup_requests
        coalescing_upstream_requests += 1
        status, upstream_test = _api(base, "/api/upstreams/test", {"name": "probe-only", "servers": [{"address": "127.0.0.1", "port": mock_port}]})
        assert status == 200 and upstream_test["ok"] and upstream_test["query"] == "probe-*.example.com. A"
        assert upstream_test["sample_count"] == 7
        assert not upstream_test["consistency"]["applicable"] and upstream_test["consistency"]["status"] == "single_upstream"
        probe_result = upstream_test["results"][0]
        assert probe_result["server"] == f"127.0.0.1:{mock_port}"
        assert probe_result["ok"] and probe_result["reachable"] and probe_result["rcode"] == "NOERROR"
        assert probe_result["answer_count"] == 1 and probe_result["sample_count"] == 7 and probe_result["successful_samples"] == 7
        assert probe_result["latency_ms"] >= 0 and probe_result["median_latency_ms"] == probe_result["latency_ms"]
        assert probe_result["slowest_latency_ms"] >= probe_result["median_latency_ms"] and not probe_result["error"]

        domain_test_queries = []

        def domain_consistency_probe(query, _group, endpoint):
            qname = query.question[0].name.to_text()
            qtype = dns.rdatatype.to_text(query.question[0].rdtype)
            response = dns.message.make_response(query)
            if qname == "www.example.com.":
                domain_test_queries.append((qname, qtype, endpoint["address"]))
                answer = "2001:db8::1" if endpoint["address"] == "198.51.100.61" else "2001:db8::2"
                response.answer.append(dns.rrset.from_text(qname, 60, "IN", "AAAA", answer))
            return response

        domain_test_payload = {
            "name": "business-domain-probe",
            "servers": ["198.51.100.61", "198.51.100.62"],
            "test_domain": "www.example.com",
            "test_type": "AAAA",
        }
        with patch.object(runtime, "_query_upstream", side_effect=domain_consistency_probe):
            status, domain_test = _api(base, "/api/upstreams/test", domain_test_payload)
        assert status == 200 and domain_test["domain_consistency"]["query"] == "www.example.com. AAAA"
        assert domain_test["domain_consistency"]["status"] == "inconsistent"
        assert domain_test["domain_consistency"]["mismatches"][0]["difference_fields"] == ["Answer"]
        assert sorted(domain_test_queries) == [
            ("www.example.com.", "AAAA", "198.51.100.61"),
            ("www.example.com.", "AAAA", "198.51.100.62"),
        ]
        assert _api(base, "/api/upstreams/test", {**domain_test_payload, "test_domain": "bad..example"})[0] == 400
        assert _api(base, "/api/upstreams/test", {**domain_test_payload, "test_type": "MX"})[0] == 400

        compared_names = {"198.51.100.61": [], "198.51.100.62": []}

        def inconsistent_upstream_probe(query, _group, endpoint):
            address = endpoint["address"]
            compared_names[address].append(query.question[0].name.to_text())
            response = dns.message.make_response(query)
            response.authority.append(dns.rrset.from_text("example.com.", 30, "IN", "SOA", "ns.example.com. hostmaster.example.com. 1 3600 600 86400 30"))
            if address == "198.51.100.61":
                response.set_rcode(dns.rcode.NXDOMAIN)
            return response

        comparison_group = {
            "name": "comparison-probe",
            "transport": "udp",
            "servers": [
                {"address": "198.51.100.61", "port": 53},
                {"address": "198.51.100.62", "port": 53},
            ],
        }
        with patch.object(runtime, "_query_upstream", side_effect=inconsistent_upstream_probe):
            inconsistent_probe = runtime.test_upstream_group(comparison_group)
        consistency = inconsistent_probe["consistency"]
        assert inconsistent_probe["ok"] and consistency["status"] == "inconsistent"
        assert consistency["checked_samples"] == 7 and consistency["mismatched_samples"] == 7
        assert compared_names["198.51.100.61"] == compared_names["198.51.100.62"]
        assert len(set(compared_names["198.51.100.61"])) == 7
        assert {item["rcode"] for item in consistency["mismatches"][0]["responses"]} == {"NXDOMAIN", "NOERROR"}
        assert consistency["mismatches"][0]["difference_fields"] == ["响应码"]

        def ttl_only_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            ttl = 30 if endpoint["address"] == "198.51.100.61" else 90
            response.answer.append(dns.rrset.from_text(query.question[0].name, ttl, "IN", "A", "192.0.2.53"))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=ttl_only_upstream_probe):
            ttl_only_probe = runtime.test_upstream_group(comparison_group)
        assert ttl_only_probe["consistency"]["status"] == "consistent"
        assert ttl_only_probe["consistency"]["consistent_samples"] == 7

        def additional_difference_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "CNAME", "Target.Example.com."))
            address = "192.0.2.10" if endpoint["address"] == "198.51.100.61" else "192.0.2.20"
            response.additional.append(dns.rrset.from_text("host.example.com.", 30, "IN", "A", address))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=additional_difference_upstream_probe):
            additional_probe = runtime.test_upstream_group(comparison_group)
        additional_consistency = additional_probe["consistency"]
        assert additional_consistency["status"] == "inconsistent"
        assert additional_consistency["mismatches"][0]["difference_fields"] == ["Additional"]
        assert len(additional_consistency["mismatches"][0]["responses"][0]["additional_sample"]) == 1

        def answer_difference_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            address = "192.0.2.10" if endpoint["address"] == "198.51.100.61" else "192.0.2.20"
            response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", address))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=answer_difference_upstream_probe):
            answer_difference_probe = runtime.test_upstream_group(comparison_group)
        assert answer_difference_probe["consistency"]["mismatches"][0]["difference_fields"] == ["Answer"]

        def authority_difference_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            serial = 1 if endpoint["address"] == "198.51.100.61" else 2
            response.authority.append(dns.rrset.from_text("example.com.", 30, "IN", "SOA", f"ns.example.com. hostmaster.example.com. {serial} 3600 600 86400 30"))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=authority_difference_upstream_probe):
            authority_difference_probe = runtime.test_upstream_group(comparison_group)
        assert authority_difference_probe["consistency"]["mismatches"][0]["difference_fields"] == ["Authority"]

        def cname_case_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            target = "Target.Example.com." if endpoint["address"] == "198.51.100.61" else "target.example.com."
            response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "CNAME", target))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=cname_case_upstream_probe):
            cname_case_probe = runtime.test_upstream_group(comparison_group)
        assert cname_case_probe["consistency"]["status"] == "consistent"

        def response_flag_upstream_probe(query, _group, endpoint):
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", "192.0.2.53"))
            if endpoint["address"] == "198.51.100.61":
                response.flags |= dns.flags.AA | dns.flags.AD
            else:
                response.flags |= dns.flags.TC | dns.flags.RA
            return response

        with patch.object(runtime, "_query_upstream", side_effect=response_flag_upstream_probe):
            response_flag_probe = runtime.test_upstream_group(comparison_group)
        flag_consistency = response_flag_probe["consistency"]
        assert flag_consistency["status"] == "inconsistent"
        assert flag_consistency["mismatches"][0]["difference_fields"] == ["标志位"]
        assert set(flag_consistency["mismatches"][0]["responses"][0]["flags"]) == {"AA", "AD"}
        assert set(flag_consistency["mismatches"][0]["responses"][1]["flags"]) == {"TC", "RA"}

        with patch.object(runtime, "_query_upstream", side_effect=lambda query, _group, _server: dns.message.make_response(query)):
            nodata_probe = runtime.test_upstream_group({"name": "nodata-probe", "transport": "udp", "servers": [{"address": "127.0.0.1", "port": mock_port}]})
        nodata_result = nodata_probe["results"][0]
        assert nodata_probe["ok"] and nodata_result["ok"] and nodata_result["reachable"]
        assert nodata_result["rcode"] == "NOERROR" and nodata_result["answer_count"] == 0
        assert nodata_result["successful_samples"] == 7 and not nodata_result["error"]

        probe_query_names = []

        def partial_probe_response(query, _group, _server):
            probe_query_names.append(query.question[0].name.to_text())
            if len(probe_query_names) == 2:
                raise TimeoutError("simulated timeout")
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "192.0.2.53"))
            return response

        with patch.object(runtime, "_query_upstream", side_effect=partial_probe_response):
            partial_probe = runtime.test_upstream_group({"name": "partial-probe", "transport": "udp", "servers": [{"address": "127.0.0.1", "port": mock_port}]})
        partial_result = partial_probe["results"][0]
        assert not partial_probe["ok"] and not partial_result["ok"] and partial_result["reachable"]
        assert partial_result["successful_samples"] == 6 and "TimeoutError" in partial_result["error"]
        assert len(probe_query_names) == 7 and len(set(probe_query_names)) == 7
        assert all(name.startswith("probe-") and name.endswith(".example.com.") for name in probe_query_names)
        assert _api(base, "/api/upstreams/test", ["invalid"])[0] == 400
        status, upstream_state = _api(base, "/api/state")
        assert status == 200 and "probe-only" not in {group["name"] for group in upstream_state["upstreams"]}
        lab_server_stats = next(item for item in upstream_state["upstream_stats"] if item["group_name"] == "lab-upstream")
        assert lab_server_stats["attempts"] == coalescing_upstream_requests  # Manual connectivity probes add no attempts.
        stats_query = dns.message.make_query("upstream-stats-live.example.test", "A")
        stats_answer = dns.query.udp(stats_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert stats_answer.answer[0][0].address == "203.0.113.8"
        status, forwarded_stats_state = _api(base, "/api/live-state")
        forwarded_stats = next(item for item in forwarded_stats_state["upstream_stats"] if item["group_name"] == "lab-upstream")
        assert status == 200 and forwarded_stats["attempts"] == coalescing_upstream_requests + 1 and forwarded_stats["responses"] == coalescing_upstream_requests + 1
        assert forwarded_stats["last_rcode"] == "NOERROR" and forwarded_stats["last_latency_ms"] is not None
        assert set(forwarded_stats_state) == {"logs", "upstream_stats", "version", "dns_runtime"}
        assert len(forwarded_stats_state["logs"]) <= 5
        status, _ = _api(base, "/api/upstreams", {"name": "ipv6-upstream", "servers": [f"[::1]:{mock_ipv6_port}"]})
        assert status == 201
        status, tls_group_result = _api(base, "/api/upstreams", {"name": "lab-dot", "servers": ["127.0.0.1"], "transport": "tls", "tls_server_name": "dns.example.test", "source_address": "127.0.0.2", "egress_line": "中国联通", "trust_dnssec_ad": True})
        assert status == 201
        tls_group = next(group for group in tls_group_result["state"]["upstreams"] if group["name"] == "lab-dot")
        assert tls_group["servers"] == [{"address": "127.0.0.1", "port": 853}] and tls_group["tls_server_name"] == "dns.example.test" and tls_group["source_address"] == "127.0.0.2" and tls_group["egress_line"] == "中国联通" and tls_group["trust_dnssec_ad"]
        assert _api(base, "/api/upstreams", {"name": "invalid-plaintext-ad", "servers": ["127.0.0.1"], "trust_dnssec_ad": True})[0] == 400
        assert _api(base, "/api/upstreams", {"name": "invalid-ad-type", "servers": ["127.0.0.1"], "transport": "tls", "trust_dnssec_ad": "true"})[0] == 400
        status, doh_group_result = _api(base, "/api/upstreams", {"name": "lab-doh", "servers": [{"address": "https://dns.example.test/dns-query", "bootstrap_address": "192.0.2.1"}], "transport": "doh", "source_address": "127.0.0.2", "trust_dnssec_ad": True})
        assert status == 201
        doh_group = next(group for group in doh_group_result["state"]["upstreams"] if group["name"] == "lab-doh")
        assert doh_group["servers"] == [{"address": "https://dns.example.test/dns-query", "port": 443, "bootstrap_address": "192.0.2.1"}] and doh_group["source_address"] == "127.0.0.2" and doh_group["trust_dnssec_ad"]
        assert runtime._recursion_allowed("127.0.0.1") and runtime._recursion_allowed("::ffff:127.0.0.1")
        assert runtime._recursion_allowed("10.20.30.40") and runtime._recursion_allowed("fd12::10")
        assert not runtime._recursion_allowed("203.0.113.25") and not runtime._recursion_allowed("2001:db8::25")
        untrusted_ad_query = dns.message.make_query("untrusted-ad.example.test", "A")
        untrusted_ad_query.flags |= dns.flags.AD
        untrusted_ad_answer = dns.message.from_wire(runtime.answer(untrusted_ad_query.to_wire(), "127.0.0.1"))
        assert untrusted_ad_answer.answer[0][0].address == "203.0.113.8" and not (untrusted_ad_answer.flags & dns.flags.AD)
        outside_query = dns.message.make_query("outside.example.test", "A")
        outside_wire = runtime.answer(outside_query.to_wire(), "203.0.113.25")
        outside_answer = dns.message.from_wire(outside_wire)
        assert outside_answer.rcode() == dns.rcode.REFUSED and not (outside_answer.flags & dns.flags.RA)

        schedule = {"weekdays": [1], "start": "09:00", "end": "17:00"}
        status, scheduled = _api(base, "/api/policies", {"name": "工作时段策略验证", "domain": "scheduled.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.91", "priority": 999, "ttl": 30, "schedule": schedule})
        assert status == 201 and scheduled["policy"]["schedule"] == schedule
        scheduled_id = scheduled["policy"]["id"]
        status, fallback = _api(base, "/api/policies", {"name": "定时策略回退验证", "domain": "scheduled.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.92", "priority": 100, "ttl": 30})
        assert status == 201 and fallback["policy"]["schedule"] is None
        fallback_id = fallback["policy"]["id"]
        for policy_id in (scheduled_id, fallback_id):
            status, _ = _api(base, f"/api/policies/{policy_id}/enable", {})
            assert status == 200
        assert runtime._matching_policies("127.0.0.1", "scheduled.example.test", "A", datetime(2026, 11, 30, 10, 0))[0]["id"] == scheduled_id
        assert runtime._matching_policies("127.0.0.1", "scheduled.example.test", "A", datetime(2026, 11, 30, 17, 0))[0]["id"] == fallback_id
        assert runtime._matching_policies("127.0.0.1", "scheduled.example.test", "A", datetime(2026, 12, 1, 10, 0))[0]["id"] == fallback_id
        today = date.today()
        tomorrow = today + timedelta(days=1)
        expires_payload = {"name": "到期策略验证", "domain": "expiry.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.94", "priority": 1100, "ttl": 30, "expires_on": tomorrow.isoformat()}
        status, expires_policy = _api(base, "/api/policies", expires_payload)
        assert status == 201 and expires_policy["policy"]["expires_on"] == tomorrow.isoformat() and not expires_policy["policy"]["expired"]
        expires_id = expires_policy["policy"]["id"]
        expiry_fallback_payload = {"name": "到期策略回退验证", "domain": "expiry.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.95", "priority": 100, "ttl": 30}
        status, expiry_fallback = _api(base, "/api/policies", expiry_fallback_payload)
        assert status == 201
        expiry_fallback_id = expiry_fallback["policy"]["id"]
        for policy_id in (expires_id, expiry_fallback_id):
            status, _ = _api(base, f"/api/policies/{policy_id}/enable", {})
            assert status == 200
        status, future_expiry_preview = _api(base, "/api/preview", {})
        assert status == 200 and "192.0.2.94" not in future_expiry_preview["engine_preview"]["config"]
        assert any("到期策略验证" in warning and "到期时间" in warning for warning in future_expiry_preview["engine_preview"]["warnings"])
        assert runtime._matching_policies("127.0.0.1", "expiry.example.test", "A", datetime(today.year, today.month, today.day, 12))[0]["id"] == expires_id
        after_expiry = tomorrow + timedelta(days=1)
        assert runtime._matching_policies("127.0.0.1", "expiry.example.test", "A", datetime(after_expiry.year, after_expiry.month, after_expiry.day, 12))[0]["id"] == expiry_fallback_id
        expired_payload = {**expires_payload, "expires_on": (today - timedelta(days=1)).isoformat()}
        status, _ = _api(base, f"/api/policies/{expires_id}", expired_payload, method="PUT")
        assert status == 200
        status, expiry_state = _api(base, "/api/state")
        expired_state_policy = next(policy for policy in expiry_state["policies"] if policy["id"] == expires_id)
        assert status == 200 and expired_state_policy["expired"] and expired_state_policy["status"] == "启用"
        assert runtime._matching_policies("127.0.0.1", "expiry.example.test", "A", datetime(today.year, today.month, today.day, 12))[0]["id"] == expiry_fallback_id
        status, expiry_preview = _api(base, "/api/preview", {})
        expired_artifact_policy = next(policy for policy in expiry_preview["artifact"]["policies"] if policy["id"] == expires_id)
        assert status == 200 and expired_artifact_policy["status"] == "已过期" and all(policy["id"] != expires_id for policy in expiry_preview["policies"])
        assert _api(base, f"/api/policies/{expires_id}/enable", {})[0] == 400
        status, _ = _api(base, f"/api/policies/{expires_id}", expires_payload, method="PUT")
        assert status == 200 and runtime._matching_policies("127.0.0.1", "expiry.example.test", "A", datetime(today.year, today.month, today.day, 12))[0]["id"] == expires_id
        status, invalid_expiry = _api(base, "/api/policies", {**expires_payload, "name": "无效到期日", "domain": "invalid-expiry.example.test", "expires_on": "2026-2-1"})
        assert status == 400 and "YYYY-MM-DD" in invalid_expiry["error"]
        overnight = json.dumps({"weekdays": [7], "start": "22:00", "end": "02:00"})
        assert runtime._schedule_is_active(overnight, datetime(2026, 11, 29, 23, 0))
        assert runtime._schedule_is_active(overnight, datetime(2026, 11, 30, 1, 59))
        assert not runtime._schedule_is_active(overnight, datetime(2026, 11, 30, 2, 0))
        assert not runtime._schedule_is_active(overnight, datetime(2026, 11, 30, 10, 0))
        assert not runtime._schedule_is_active('{"weekdays":[1],"start":3,"end":"22:00"}', datetime(2026, 11, 30, 10, 0))
        status, invalid_schedule = _api(base, "/api/policies", {"name": "无效时间表", "domain": "invalid-schedule.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.93", "schedule": {"weekdays": [], "start": "09:00", "end": "17:00"}})
        assert status == 400 and "生效星期" in invalid_schedule["error"]
        status, dot_policy = _api(base, "/api/policies", {"name": "DNS-over-TLS 转发验证", "domain": "dot-route.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "forward", "target": "lab-dot", "priority": 900, "ttl": 30})
        assert status == 201 and dot_policy["policy"]["line"] == "中国联通"
        status, _ = _api(base, f"/api/policies/{dot_policy['policy']['id']}/enable", {})
        assert status == 200
        original_tls = dns.query.tls
        original_dot_reuse = runtime._query_dot_upstream_reusing_connection
        tls_calls = []

        def mock_tls_query(query, where, timeout, port, source=None, server_hostname=None, verify=True):
            tls_calls.append((where, port, server_hostname, verify, query.flags, query.ednsflags, source))
            response = dns.message.from_wire(_mock_response(query.to_wire()))
            response.flags |= dns.flags.AD
            return response

        def mock_dot_reuse(query, group, upstream_server, source_address):
            return mock_tls_query(
                query,
                where=upstream_server["address"],
                timeout=runtime.timeout,
                port=upstream_server["port"],
                source=source_address,
                server_hostname=group.get("tls_server_name") or upstream_server["address"],
                verify=True,
            )

        dns.query.tls = mock_tls_query
        runtime._query_dot_upstream_reusing_connection = mock_dot_reuse
        try:
            dot_query = dns.message.make_query("dot-route.example.test", "A")
            dot_query.flags |= dns.flags.AD
            dot_answer = dns.query.udp(dot_query, "127.0.0.1", port=runtime.port, timeout=2)
            dot_silent_answer = dns.query.udp(dns.message.make_query("dot-route.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
            do_query = dns.message.make_query("dot-route.example.test", "A")
            do_query.use_edns(edns=0, ednsflags=dns.flags.DO)
            do_answer = dns.query.udp(do_query, "127.0.0.1", port=runtime.port, timeout=2)
            cd_query = dns.message.make_query("dot-route.example.test", "A")
            cd_query.flags |= dns.flags.CD
            cd_answer = dns.query.udp(cd_query, "127.0.0.1", port=runtime.port, timeout=2)
        finally:
            dns.query.tls = original_tls
            runtime._query_dot_upstream_reusing_connection = original_dot_reuse
        assert dot_answer.answer[0][0].address == "203.0.113.8" and (dot_answer.flags & dns.flags.AD)
        assert not (dot_silent_answer.flags & dns.flags.AD)
        assert do_answer.ednsflags & dns.flags.DO, f"expected DNSSEC OK response bit, received EDNS={do_answer.edns} flags={do_answer.ednsflags}"
        assert do_answer.flags & dns.flags.AD, f"expected trusted AD response bit, received flags={do_answer.flags} rcode={do_answer.rcode()} calls={tls_calls}"
        assert not (cd_answer.flags & dns.flags.AD)
        assert [call[:4] for call in tls_calls] == [("127.0.0.1", 853, "dns.example.test", True)] * 3
        assert [call[6] for call in tls_calls] == ["127.0.0.2"] * 3
        assert tls_calls[0][4] & dns.flags.AD
        assert tls_calls[1][4] & dns.flags.AD and tls_calls[1][5] & dns.flags.DO
        assert tls_calls[2][4] & dns.flags.CD and not (tls_calls[2][4] & dns.flags.AD)
        status, relabeled_dot = _api(base, "/api/upstreams", {"name": "lab-dot", "servers": ["127.0.0.1"], "transport": "tls", "tls_server_name": "dns.example.test", "source_address": "127.0.0.2", "egress_line": "中国电信", "trust_dnssec_ad": True, "selection_mode": "priority"})
        assert status == 200
        assert next(group for group in relabeled_dot["state"]["upstreams"] if group["name"] == "lab-dot")["selection_mode"] == "priority"
        relabeled_policy = next(policy for policy in relabeled_dot["state"]["policies"] if policy["id"] == dot_policy["policy"]["id"])
        assert relabeled_policy["line"] == "中国电信"
        with server.connect() as db:
            exported_config = server.capture_config(db)
            stored_line = db.execute("SELECT line FROM policies WHERE id=?", (dot_policy["policy"]["id"],)).fetchone()["line"]
        exported_dot = next(group for group in exported_config["upstream_groups"] if group["name"] == "lab-dot")
        assert exported_dot["selection_mode"] == "priority"
        exported_dot_policy = next(policy for policy in exported_config["policies"] if policy["id"] == dot_policy["policy"]["id"])
        assert stored_line == exported_dot["egress_line"] == exported_dot_policy["line"] == "中国电信"
        status, doh_policy = _api(base, "/api/policies", {"name": "DNS-over-HTTPS 转发验证", "domain": "doh-route.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "forward", "target": "lab-doh", "priority": 910, "ttl": 30})
        assert status == 201
        status, _ = _api(base, f"/api/policies/{doh_policy['policy']['id']}/enable", {})
        assert status == 200
        original_https = dns.query.https
        original_doh_reuse = runtime._query_doh_upstream_reusing_client
        https_calls = []

        def mock_https_query(query, where, timeout, source=None, family=socket.AF_UNSPEC, verify=True, bootstrap_address=None):
            https_calls.append((where, verify, bootstrap_address, source, family))
            if query.question[0].rdtype == dns.rdatatype.AAAA:
                raise dns.query.httpx2.ConnectError("simulated upstream outage")
            response = dns.message.from_wire(_mock_response(query.to_wire()))
            response.flags |= dns.flags.AD
            return response

        def mock_doh_reuse(query, _group, upstream_server, source_address, source_family):
            return mock_https_query(
                query,
                where=upstream_server["address"],
                timeout=runtime.timeout,
                source=source_address,
                family=source_family,
                verify=True,
                bootstrap_address=upstream_server.get("bootstrap_address"),
            )

        dns.query.https = mock_https_query
        runtime._query_doh_upstream_reusing_client = mock_doh_reuse
        try:
            doh_upstream_query = dns.message.make_query("doh-route.example.test", "A")
            doh_upstream_answer = dns.query.udp(doh_upstream_query, "127.0.0.1", port=runtime.port, timeout=2)
            doh_upstream_query_2 = dns.message.make_query("doh-route.example.test", "A")
            doh_upstream_answer_2 = dns.query.udp(doh_upstream_query_2, "127.0.0.1", port=runtime.port, timeout=2)
            doh_ad_query = dns.message.make_query("doh-route.example.test", "A")
            doh_ad_query.flags |= dns.flags.AD
            doh_ad_answer = dns.query.udp(doh_ad_query, "127.0.0.1", port=runtime.port, timeout=2)
            doh_failure_answer = dns.query.udp(dns.message.make_query("doh-route.example.test", "AAAA"), "127.0.0.1", port=runtime.port, timeout=2)
        finally:
            dns.query.https = original_https
            runtime._query_doh_upstream_reusing_client = original_doh_reuse
        assert doh_upstream_answer.answer[0][0].address == doh_upstream_answer_2.answer[0][0].address == "203.0.113.8"
        assert not (doh_upstream_answer.flags & dns.flags.AD) and not (doh_upstream_answer_2.flags & dns.flags.AD)
        assert doh_ad_answer.flags & dns.flags.AD
        assert doh_upstream_answer_2.id == doh_upstream_query_2.id
        assert doh_failure_answer.rcode() == dns.rcode.SERVFAIL
        assert https_calls == [("https://dns.example.test/dns-query", True, "192.0.2.1", "127.0.0.2", socket.AF_INET)] * 2
        doh_query = dns.message.make_query("doh.example.test", "A")
        doh_post = urllib.request.Request(base + "/dns-query", data=doh_query.to_wire(), headers={"Content-Type": "application/dns-message"}, method="POST")
        with urllib.request.urlopen(doh_post, timeout=3) as response:
            doh_post_answer = dns.message.from_wire(response.read())
            assert response.headers.get_content_type() == "application/dns-message"
        doh_encoded = base64.urlsafe_b64encode(doh_query.to_wire()).rstrip(b"=").decode("ascii")
        with urllib.request.urlopen(base + "/dns-query?dns=" + doh_encoded, timeout=3) as response:
            doh_get_answer = dns.message.from_wire(response.read())
        assert doh_post_answer.answer[0][0].address == doh_get_answer.answer[0][0].address == "203.0.113.8"
        denied_doh_query = dns.message.make_query("outside.example.test", "A")
        denied_doh_request = urllib.request.Request(base + "/dns-query", data=denied_doh_query.to_wire(), headers={"Content-Type": "application/dns-message", "X-Forwarded-For": "203.0.113.25"}, method="POST")
        with urllib.request.urlopen(denied_doh_request, timeout=3) as response:
            denied_doh_answer = dns.message.from_wire(response.read())
        assert denied_doh_answer.rcode() == dns.rcode.REFUSED
        original_allowed_hosts = server.ALLOWED_HOSTS
        original_remote_hosts = server.REMOTE_ALLOWED_HOSTS
        server.ALLOWED_HOSTS = original_allowed_hosts | {"doh.example.test"}
        server.REMOTE_ALLOWED_HOSTS = original_remote_hosts | {"doh.example.test"}
        no_forwarded_ip = urllib.request.Request(base + "/dns-query", data=doh_query.to_wire(), headers={"Host": "doh.example.test", "Content-Type": "application/dns-message"}, method="POST")
        try:
            try:
                urllib.request.urlopen(no_forwarded_ip, timeout=3)
            except urllib.error.HTTPError as error:
                assert error.code == 400
            else:
                raise AssertionError("remote-host DoH should require a forwarded client address")
        finally:
            server.ALLOWED_HOSTS = original_allowed_hosts
            server.REMOTE_ALLOWED_HOSTS = original_remote_hosts
        invalid_forwarded = urllib.request.Request(base + "/dns-query", data=denied_doh_query.to_wire(), headers={"Content-Type": "application/dns-message", "X-Forwarded-For": "203.0.113.25, 127.0.0.1"}, method="POST")
        try:
            urllib.request.urlopen(invalid_forwarded, timeout=3)
        except urllib.error.HTTPError as error:
            assert error.code == 400
        else:
            raise AssertionError("DoH should reject ambiguous forwarded client addresses")
        wrong_media = urllib.request.Request(base + "/dns-query", data=doh_query.to_wire(), headers={"Content-Type": "application/octet-stream"}, method="POST")
        try:
            urllib.request.urlopen(wrong_media, timeout=3)
        except urllib.error.HTTPError as error:
            assert error.code == 415
        else:
            raise AssertionError("DoH POST should reject unsupported content types")
        cache_query = dns.message.make_query("cache.example.test", "A")
        udp_dispatch_before_cache_miss = runtime.worker_dispatch_wait_stats()["udp"]["count"]
        cache_first = dns.query.udp(cache_query, "127.0.0.1", port=runtime.port, timeout=2)
        udp_dispatch_after_cache_miss = runtime.worker_dispatch_wait_stats()["udp"]["count"]
        assert udp_dispatch_after_cache_miss > udp_dispatch_before_cache_miss
        time.sleep(1.1)
        cache_second_query = dns.message.make_query("cache.example.test", "A")
        cache_second_query.id = (cache_query.id + 1) % 65536
        udp_dispatch_before_cache_hit = runtime.worker_dispatch_wait_stats()["udp"]["count"]
        cache_second = dns.query.udp(cache_second_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert runtime.worker_dispatch_wait_stats()["udp"]["count"] == udp_dispatch_before_cache_hit
        assert cache_first.answer[0][0].address == cache_second.answer[0][0].address == "203.0.113.8"
        assert cache_second.id == cache_second_query.id
        assert cache_second.answer[0].ttl <= cache_first.answer[0].ttl - 1
        default_group = runtime._get_group()
        https_cache_query = dns.message.make_query("cache-https.example.test", "HTTPS")
        https_cache_response = dns.message.make_response(https_cache_query)
        https_cache_response.answer.append(dns.rrset.from_text(
            "cache-https.example.test.", 30, "IN", "HTTPS", '1 . alpn="h2"',
        ))
        https_cache_key = runtime._cache_key(default_group, https_cache_query)
        assert https_cache_key is not None
        runtime._cache_store(https_cache_key, https_cache_response)
        udp_dispatch_before_https_cache_hit = runtime.worker_dispatch_wait_stats()["udp"]["count"]
        https_cache_answer = dns.query.udp(https_cache_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert https_cache_answer.id == https_cache_query.id
        assert https_cache_answer.answer[0].rdtype == dns.rdatatype.HTTPS
        assert str(https_cache_answer.answer[0][0]) == '1 . alpn="h2"'
        assert runtime.worker_dispatch_wait_stats()["udp"]["count"] == udp_dispatch_before_https_cache_hit
        cache_stats = runtime.info()
        assert cache_stats["cache_hits"] >= 1 and cache_stats["cache_misses"] >= 1 and cache_stats["cache_entries"] >= 1
        assert default_group["_cache_server_key"] == tuple(
            (item["address"], item["port"], item.get("bootstrap_address", ""))
            for item in default_group["servers"]
        )
        cache_key = runtime._cache_key(default_group, cache_query)
        with runtime._lock:
            wire, ttl_offsets, stored_at, _expires_at = runtime._response_cache[cache_key]
            assert ttl_offsets
        fast_cached_wire = runtime._cache_get(cache_key, cache_second_query.id, fast_wire=True)
        assert isinstance(fast_cached_wire, bytes)
        assert dns.message.from_wire(fast_cached_wire).id == cache_second_query.id
        edns_cache_query = dns.message.make_query("edns-cache.example.test", "A")
        edns_cache_query.use_edns(edns=0)
        edns_cache_first = dns.query.udp(edns_cache_query, "127.0.0.1", port=runtime.port, timeout=2)
        edns_cache_second_query = dns.message.make_query("edns-cache.example.test", "A")
        edns_cache_second_query.use_edns(edns=0)
        edns_cache_second_query.id = (edns_cache_query.id + 1) % 65536
        edns_cache_second = dns.query.udp(edns_cache_second_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert edns_cache_first.answer[0][0].address == edns_cache_second.answer[0][0].address == "203.0.113.8"
        assert edns_cache_second.id == edns_cache_second_query.id
        assert edns_cache_second.edns == 0 and not edns_cache_second.options
        edns_cache_key = runtime._cache_key(default_group, edns_cache_query)
        with runtime._lock:
            wire, ttl_offsets, stored_at, expires_at = runtime._response_cache[edns_cache_key]
            assert dns.message.from_wire(wire).edns < 0
            runtime._response_cache[edns_cache_key] = (wire, ttl_offsets, time.monotonic() - 2, expires_at)
        fast_edns_wire = runtime._cache_get(
            edns_cache_key,
            edns_cache_second_query.id,
            fast_wire=True,
            edns=0,
            payload=1232,
        )
        assert isinstance(fast_edns_wire, bytes)
        fast_edns_response = dns.message.from_wire(fast_edns_wire)
        assert fast_edns_response.id == edns_cache_second_query.id and fast_edns_response.edns == 0
        assert not fast_edns_response.options and fast_edns_response.payload == edns_cache_second.payload
        assert fast_edns_response.answer[0].ttl <= edns_cache_second.answer[0].ttl - 2
        with runtime._lock:
            wire, ttl_offsets, stored_at, _expires_at = runtime._response_cache[cache_key]
            runtime._response_cache[cache_key] = (wire, ttl_offsets, stored_at, time.monotonic() - 1)
        cache_misses_before_expiry = runtime.info()["cache_misses"]
        refreshed_cache = dns.query.udp(cache_second_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert refreshed_cache.answer[0][0].address == "203.0.113.8"
        assert runtime.info()["cache_misses"] == cache_misses_before_expiry + 1
        cache_counters_before_clear = runtime.info()
        status, cleared_cache = _api(base, "/api/cache/clear", {})
        assert status == 200 and cleared_cache["cleared_entries"] >= 1
        assert cleared_cache["state"]["dns_runtime"]["cache_entries"] == 0
        assert cleared_cache["state"]["dns_runtime"]["cache_hits"] == cache_counters_before_clear["cache_hits"]
        assert cleared_cache["state"]["dns_runtime"]["cache_misses"] == cache_counters_before_clear["cache_misses"]
        assert any("清空本机上游响应缓存" in event["text"] for event in cleared_cache["state"]["events"])
        missing_query = dns.message.make_query("missing.example.test", "A")
        missing_first = dns.query.udp(missing_query, "127.0.0.1", port=runtime.port, timeout=2)
        nodata_query = dns.message.make_query("nodata.example.test", "TXT")
        nodata_first = dns.query.udp(nodata_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert missing_first.rcode() == dns.rcode.NXDOMAIN and not missing_first.answer
        assert nodata_first.rcode() == dns.rcode.NOERROR and not nodata_first.answer
        time.sleep(1.1)
        missing_second_query = dns.message.make_query("missing.example.test", "A")
        missing_second_query.id = (missing_query.id + 1) % 65536
        missing_second = dns.query.udp(missing_second_query, "127.0.0.1", port=runtime.port, timeout=2)
        nodata_second = dns.query.udp(dns.message.make_query("nodata.example.test", "TXT"), "127.0.0.1", port=runtime.port, timeout=2)
        missing_soa = next(rrset for rrset in missing_second.authority if rrset.rdtype == dns.rdatatype.SOA)
        nodata_soa = next(rrset for rrset in nodata_second.authority if rrset.rdtype == dns.rdatatype.SOA)
        assert missing_second.id == missing_second_query.id and missing_second.rcode() == dns.rcode.NXDOMAIN
        assert 0 < missing_soa.ttl <= 7
        assert nodata_second.rcode() == dns.rcode.NOERROR and 0 < nodata_soa.ttl <= 4
        missing_key = runtime._cache_key(default_group, missing_query)
        with runtime._lock:
            wire, ttl_offsets, stored_at, _expires_at = runtime._response_cache[missing_key]
            runtime._response_cache[missing_key] = (wire, ttl_offsets, stored_at, time.monotonic() - 1)
        negative_cache_misses = runtime.info()["cache_misses"]
        negative_refresh = dns.query.udp(missing_second_query, "127.0.0.1", port=runtime.port, timeout=2)
        assert negative_refresh.rcode() == dns.rcode.NXDOMAIN
        assert runtime.info()["cache_misses"] == negative_cache_misses + 1
        no_soa_misses = runtime.info()["cache_misses"]
        for _ in range(2):
            no_soa_query = dns.message.make_query("missing-without-soa.example.test", "A")
            assert dns.query.udp(no_soa_query, "127.0.0.1", port=runtime.port, timeout=2).rcode() == dns.rcode.NXDOMAIN
        assert runtime.info()["cache_misses"] == no_soa_misses + 2
        tsig_keys = dns.tsigkeyring.from_text({"verify-key.": "c2VjcmV0"})
        signed_query = dns.message.make_query("signed.example.test", "A")
        signed_query.use_tsig(tsig_keys, keyname="verify-key.")
        signed_query = dns.message.from_wire(signed_query.to_wire(), keyring=tsig_keys)
        assert runtime._cache_key(default_group, signed_query) is None
        option_query = dns.message.make_query("edns.example.test", "A")
        option_query.use_edns(options=[dns.edns.GenericOption(65001, b"opaque")])
        assert runtime._cache_key(default_group, option_query) is None
        option_response = dns.message.make_response(cache_query)
        option_response.answer.append(dns.rrset.from_text("cache.example.test", 60, "IN", "A", "203.0.113.8"))
        option_response.use_edns(options=[dns.edns.GenericOption(65001, b"opaque")])
        runtime._cache_store(("edns-option-response",), option_response)
        with runtime._lock:
            assert ("edns-option-response",) not in runtime._response_cache

        status, created = _api(base, "/api/policies", {"name": "固定回答验证", "domain": "fixed.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.42", "priority": 500, "ttl": 45})
        assert status == 201
        fixed_id = created["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{fixed_id}/enable", {})
        assert status == 200
        cached_response, matched_policies = runtime._answer_simple_cache_hit(
            dns.message.make_query("fixed.example.test", "A").to_wire(), "127.0.0.1", time.monotonic(),
        )
        assert cached_response is None and matched_policies[0]["id"] == fixed_id
        assert runtime._matching_policies("::ffff:127.0.0.1", "fixed.example.test", "A")[0]["id"] == fixed_id
        status, mapped_policy = _api(base, "/api/policies", {"name": "映射地址匹配验证", "domain": "mapped.example.test", "network": "::ffff:7f00:1/128", "line": "内网", "action_type": "answer", "target": "198.51.100.47", "priority": 520, "ttl": 30})
        assert status == 201 and ipaddress.ip_network(mapped_policy["policy"]["network"], strict=False) == ipaddress.ip_network("::ffff:127.0.0.1/128")
        mapped_id = mapped_policy["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{mapped_id}/enable", {})
        assert status == 200
        assert runtime._matching_policies("::ffff:127.0.0.1", "mapped.example.test", "A")[0]["id"] == mapped_id

        status, created = _api(base, "/api/policies", {"name": "IPv6 客户端验证", "domain": "v6.example.test", "network": "::1/128", "line": "内网", "action_type": "answer", "target": "198.51.100.46", "priority": 550, "ttl": 35})
        assert status == 201 and created["policy"]["network"] == "::1/128"
        ipv6_policy_id = created["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{ipv6_policy_id}/enable", {})
        assert status == 200
        status, ipv6_aaaa_policy = _api(base, "/api/policies", {"name": "固定 AAAA 策略验证", "domain": "fixed-v6.example.test", "network": "::1/128", "line": "内网", "action_type": "answer_aaaa", "target": "2001:db8::46", "priority": 570, "ttl": 35})
        assert status == 201 and ipv6_aaaa_policy["policy"]["target"] == "2001:db8::46"
        status, _ = _api(base, f"/api/policies/{ipv6_aaaa_policy['policy']['id']}/enable", {})
        assert status == 200
        ipv6_runtime = DnsRuntime(server.DB_PATH, host="::1", port=0, timeout=1)
        ipv6_runtime.start()
        dualstack_runtime = DnsRuntime(server.DB_PATH, host="::", port=0, timeout=1)
        dualstack_runtime.start()
        ipv6_answer_udp = dns.query.udp(dns.message.make_query("v6.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        ipv6_answer_tcp = dns.query.tcp(dns.message.make_query("v6.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        ipv6_fixed_aaaa = dns.query.udp(dns.message.make_query("fixed-v6.example.test", "AAAA"), "::1", port=ipv6_runtime.port, timeout=2)
        ipv6_fixed_a = dns.query.udp(dns.message.make_query("fixed-v6.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        dualstack_answer = dns.query.udp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=dualstack_runtime.port, timeout=2)
        assert ipv6_answer_udp.answer[0][0].address == "198.51.100.46"
        assert ipv6_answer_tcp.answer[0][0].address == "198.51.100.46"
        assert ipv6_fixed_aaaa.answer[0][0].address == "2001:db8::46" and ipv6_fixed_aaaa.answer[0][0].rdtype == dns.rdatatype.AAAA
        assert ipv6_fixed_a.answer[0][0].address == "203.0.113.8"
        assert dualstack_answer.answer[0][0].address == "192.0.2.42"
        assert ipv6_runtime.info()["endpoint"].startswith("[::1]:")
        status, created = _api(base, "/api/policies", {"name": "IPv6 上游转发验证", "domain": "v6route.example.test", "network": "::1/128", "line": "内网", "action_type": "forward", "target": "ipv6-upstream", "priority": 450, "ttl": 30})
        assert status == 201
        ipv6_forward_id = created["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{ipv6_forward_id}/enable", {})
        assert status == 200
        ipv6_forward_udp = dns.query.udp(dns.message.make_query("v6route.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        ipv6_forward_tcp = dns.query.tcp(dns.message.make_query("v6route.example.test", "AAAA"), "::1", port=ipv6_runtime.port, timeout=2)
        assert ipv6_forward_udp.answer[0][0].address == "203.0.113.8"
        assert ipv6_forward_tcp.answer[0][0].address == "2001:db8::8"

        status, created_zone = _api(base, "/api/zones", {"name": "hosted.example.test", "mname": "ns1.hosted.example.test.", "rname": "dns-admin.hosted.example.test."})
        assert status == 201
        zone = next(item for item in created_zone["state"]["zones"] if item["name"] == "hosted.example.test")
        zone_id, initial_serial = zone["id"], zone["serial"]
        assert zone["mname"] == "ns1.hosted.example.test." and zone["rname"] == "dns-admin.hosted.example.test."
        assert zone["transfer_allow_cidrs"] == ""
        denied_axfr = dns.query.tcp(dns.message.make_query("hosted.example.test", "AXFR"), "127.0.0.1", port=runtime.port, timeout=2)
        denied_axfr_udp = dns.query.udp(dns.message.make_query("hosted.example.test", "AXFR"), "127.0.0.1", port=runtime.port, timeout=2)
        assert denied_axfr.rcode() == dns.rcode.REFUSED and denied_axfr_udp.rcode() == dns.rcode.REFUSED
        status, _ = _api(base, f"/api/zones/{zone_id}/transfer-acl", {"transfer_allow_cidrs": "invalid-cidr"}, method="PUT")
        assert status == 400
        status, _ = _api(base, f"/api/zones/{zone_id}/transfer-acl", {"transfer_allow_cidrs": "0.0.0.0/0"}, method="PUT")
        assert status == 400
        status, transfer_acl = _api(base, f"/api/zones/{zone_id}/transfer-acl", {"transfer_allow_cidrs": "127.0.0.1/32"}, method="PUT")
        assert status == 200
        zone = next(item for item in transfer_acl["state"]["zones"] if item["id"] == zone_id)
        assert zone["transfer_allow_cidrs"] == "127.0.0.1/32"
        transfer_key_name = "xfr-key.hosted.example.test."
        transfer_key_secret = base64.b64encode(bytes(range(32))).decode("ascii")
        transfer_keyring = dns.tsigkeyring.from_text({transfer_key_name: transfer_key_secret})
        status, invalid_tsig = _api(base, f"/api/zones/{zone_id}/transfer-settings", {"transfer_allow_cidrs": "192.0.2.53/32", "transfer_tsig_key_name": transfer_key_name, "transfer_tsig_secret": "not-base64!"}, method="PUT")
        assert status == 400
        status, invalid_tsig = _api(base, f"/api/zones/{zone_id}/transfer-settings", {"transfer_allow_cidrs": "192.0.2.53/32", "transfer_tsig_key_name": transfer_key_name, "transfer_tsig_secret": "c2VjcmV0"}, method="PUT")
        assert status == 400
        status, current_zone_state = _api(base, "/api/state")
        zone = next(item for item in current_zone_state["zones"] if item["id"] == zone_id)
        assert status == 200 and zone["transfer_allow_cidrs"] == "127.0.0.1/32" and not zone["transfer_tsig_configured"]
        status, transfer_settings = _api(base, f"/api/zones/{zone_id}/transfer-settings", {"transfer_allow_cidrs": "127.0.0.1/32", "transfer_tsig_key_name": transfer_key_name, "transfer_tsig_secret": transfer_key_secret}, method="PUT")
        assert status == 200
        zone = next(item for item in transfer_settings["state"]["zones"] if item["id"] == zone_id)
        assert zone["transfer_tsig_key_name"] == transfer_key_name and zone["transfer_tsig_configured"]
        assert "transfer_tsig_secret" not in zone
        unsigned_after_tsig = dns.query.tcp(dns.message.make_query("hosted.example.test", "AXFR"), "127.0.0.1", port=runtime.port, timeout=2)
        assert unsigned_after_tsig.rcode() == dns.rcode.REFUSED
        denied_remote_query = dns.message.make_query("hosted.example.test", "AXFR")
        denied_remote_query.use_tsig(transfer_keyring, keyname=transfer_key_name)
        denied_remote_wire = denied_remote_query.to_wire()
        denied_remote_transfer = runtime.authoritative_transfer(denied_remote_wire, "203.0.113.25")
        assert denied_remote_transfer
        denied_remote_reply = dns.message.from_wire(denied_remote_transfer[0], keyring=transfer_keyring, request_mac=denied_remote_query.mac)
        assert denied_remote_reply.rcode() == dns.rcode.REFUSED
        signed_axfr = dns.message.make_query("hosted.example.test", "AXFR")
        signed_axfr.use_tsig(tsig_keys, keyname="verify-key.")
        denied_signed_transfer = runtime.authoritative_transfer(signed_axfr.to_wire(), "127.0.0.1")
        assert denied_signed_transfer is None
        assert any(record["owner_label"] == "@" and record["type"] == "NS" for record in zone["records"])
        apex_ns = next(record for record in zone["records"] if record["owner_label"] == "@" and record["type"] == "NS")
        assert apex_ns["value"] == zone["mname"]
        status, _ = _api(base, f"/api/zones/{zone_id}/records/{apex_ns['id']}/delete", {})
        assert status == 400
        bind_zone = "$ORIGIN import.example.test.\n$TTL 60\n@ IN SOA ns1.import.example.test. hostmaster.import.example.test. 42 7200 900 1814400 30\n@ IN NS ns1.import.example.test.\n@ IN CAA 0 issue \"letsencrypt.org\"\nns1 IN A 192.0.2.53\nwww IN A 192.0.2.54\nlegacy IN DNAME target.import.example.test.\n4 IN PTR ptr.import.example.test.\n_sip._tcp IN SRV 10 5 5060 sip.import.example.test.\nweb IN HTTPS 1 . alpn=\"h2\" ipv4hint=192.0.2.55\n_svc IN SVCB 1 svc.import.example.test. alpn=\"h2\"\n"
        status, imported_zone = _api(base, "/api/zones/import", {"name": "import.example.test", "zone_file": bind_zone})
        assert status == 201
        imported_zone_state = next(item for item in imported_zone["state"]["zones"] if item["name"] == "import.example.test")
        imported_zone_id = imported_zone_state["id"]
        assert (imported_zone_state["soa_refresh"], imported_zone_state["soa_retry"], imported_zone_state["soa_expire"]) == (7200, 900, 1814400)
        status, _ = _api(base, f"/api/zones/{imported_zone_id}/transfer-settings", {"transfer_allow_cidrs": "127.0.0.1/32", "transfer_tsig_key_name": transfer_key_name, "transfer_tsig_secret": base64.b64encode(b"different shared secret").decode("ascii")}, method="PUT")
        assert status == 400
        assert imported_zone_state["serial"] == 42 and imported_zone_state["mname"] == "ns1.import.example.test."
        imported_answer = dns.query.udp(dns.message.make_query("www.import.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert imported_answer.answer[0][0].address == "192.0.2.54" and imported_answer.flags & dns.flags.AA
        with urllib.request.urlopen(base + f"/api/zones/{imported_zone_id}/export", timeout=3) as response:
            exported_zone_text = response.read().decode("utf-8")
            assert response.status == 200 and response.headers.get_content_type() == "text/plain"
        roundtrip_zone = server.normalize_zone_file("import.example.test", exported_zone_text)
        assert roundtrip_zone["serial"] == 42 and {record["type"] for record in roundtrip_zone["records"]} >= {"A", "CAA", "DNAME", "HTTPS", "NS", "PTR", "SRV", "SVCB"}
        assert (roundtrip_zone["soa_refresh"], roundtrip_zone["soa_retry"], roundtrip_zone["soa_expire"]) == (7200, 900, 1814400)
        status, added_record = _api(base, f"/api/zones/{zone_id}/records", {"owner": "www", "type": "A", "value": "192.0.2.80", "ttl": 120})
        assert status == 201
        zone = next(item for item in added_record["state"]["zones"] if item["id"] == zone_id)
        assert zone["serial"] == initial_serial + 1
        assert not runtime._authoritative_response_cache
        www_a_record = next(record for record in zone["records"] if record["owner_label"] == "www" and record["type"] == "A")
        status, edited_record = _api(base, f"/api/zones/{zone_id}/records/{www_a_record['id']}", {"owner": "www", "type": "A", "value": "192.0.2.81", "ttl": 180}, method="PUT")
        assert status == 200
        edited_zone = next(item for item in edited_record["state"]["zones"] if item["id"] == zone_id)
        assert edited_zone["serial"] == initial_serial + 2
        status, unchanged_record = _api(base, f"/api/zones/{zone_id}/records/{www_a_record['id']}", {"owner": "www", "type": "A", "value": "192.0.2.81", "ttl": 180}, method="PUT")
        assert status == 200 and next(item for item in unchanged_record["state"]["zones"] if item["id"] == zone_id)["serial"] == initial_serial + 2
        status, added_aaaa = _api(base, f"/api/zones/{zone_id}/records", {"owner": "www", "type": "AAAA", "value": "2001:db8::80", "ttl": 120})
        assert status == 201
        multi_cache_records = (
            ("multi-a-cache", "A", ("192.0.2.82", "192.0.2.83")),
            ("multi-aaaa-cache", "AAAA", ("2001:db8::82", "2001:db8::83")),
        )
        for owner, record_type, values in multi_cache_records:
            for value in values:
                status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": owner, "type": record_type, "value": value, "ttl": 90})
                assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records/{www_a_record['id']}", {"owner": "www", "type": "CNAME", "value": "alias-target", "ttl": 180}, method="PUT")
        assert status == 400
        status, added_alias = _api(base, f"/api/zones/{zone_id}/records", {"owner": "alias", "type": "CNAME", "value": "www", "ttl": 90})
        assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "alias", "type": "A", "value": "192.0.2.81", "ttl": 120})
        assert status == 400
        for owner, record_type, value in [
            ("@", "CAA", '0 issue "letsencrypt.org"'),
            ("4", "PTR", "ptr.hosted.example.test."),
            ("_sip._tcp", "SRV", "10 5 5060 sip.hosted.example.test."),
            ("legacy", "DNAME", "new.hosted.example.test."),
            ("web", "HTTPS", '1 . alpn="h2,http/1.1" ipv4hint=192.0.2.1'),
            ("_svc", "SVCB", '1 svc.hosted.example.test. alpn="h2"'),
        ]:
            status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": owner, "type": record_type, "value": value, "ttl": 120})
            assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "child", "type": "NS", "value": "ns1.child.hosted.example.test.", "ttl": 180})
        assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "ns1.child", "type": "A", "value": "192.0.2.53", "ttl": 180})
        assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "*.wild", "type": "A", "value": "198.51.100.99", "ttl": 90})
        assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "one.wild", "type": "A", "value": "198.51.100.100", "ttl": 90})
        assert status == 201
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "www.legacy", "type": "A", "value": "192.0.2.90", "ttl": 90})
        assert status == 400
        status, _ = _api(base, f"/api/zones/{zone_id}/records", {"owner": "legacy", "type": "NS", "value": "ns1.legacy.hosted.example.test.", "ttl": 90})
        assert status == 400
        status, zone_override = _api(base, "/api/policies", {"name": "权威区域客户端覆盖验证", "domain": "www.hosted.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "198.51.100.80", "priority": 700, "ttl": 60})
        assert status == 201
        status, _ = _api(base, f"/api/policies/{zone_override['policy']['id']}/enable", {})
        assert status == 200
        authority_a = dns.query.udp(dns.message.make_query("www.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_a_v6 = dns.query.udp(dns.message.make_query("www.hosted.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        authority_aaaa = dns.query.tcp(dns.message.make_query("www.hosted.example.test", "AAAA"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_cname = dns.query.udp(dns.message.make_query("alias.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_dname = dns.query.udp(dns.message.make_query("www.legacy.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        dname_owner_query = dns.query.udp(dns.message.make_query("legacy.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        delegation_ns = dns.query.udp(dns.message.make_query("child.hosted.example.test", "NS"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_caa = dns.query.udp(dns.message.make_query("hosted.example.test", "CAA"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_ptr = dns.query.udp(dns.message.make_query("4.hosted.example.test", "PTR"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_srv = dns.query.udp(dns.message.make_query("_sip._tcp.hosted.example.test", "SRV"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_https = dns.query.udp(dns.message.make_query("web.hosted.example.test", "HTTPS"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_svcb = dns.query.udp(dns.message.make_query("_svc.hosted.example.test", "SVCB"), "127.0.0.1", port=runtime.port, timeout=2)
        authority_soa = dns.query.udp(dns.message.make_query("hosted.example.test", "SOA"), "127.0.0.1", port=runtime.port, timeout=2)
        child_referral = dns.query.udp(dns.message.make_query("www.child.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        wildcard_answer = dns.query.udp(dns.message.make_query("foo.wild.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        wildcard_nodata = dns.query.udp(dns.message.make_query("foo.wild.hosted.example.test", "AAAA"), "127.0.0.1", port=runtime.port, timeout=2)
        wildcard_exact = dns.query.udp(dns.message.make_query("one.wild.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        wildcard_empty = dns.query.udp(dns.message.make_query("wild.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        wildcard_deep_miss = dns.query.udp(dns.message.make_query("foo.bar.wild.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        nxdomain = dns.query.udp(dns.message.make_query("missing.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        nodata = dns.query.udp(dns.message.make_query("www.hosted.example.test", "MX"), "127.0.0.1", port=runtime.port, timeout=2)
        assert authority_a.answer[0][0].address == "198.51.100.80" and not (authority_a.flags & dns.flags.AA)
        public_zone_wire = runtime.answer(dns.message.make_query("www.hosted.example.test", "A").to_wire(), "203.0.113.25")
        public_zone_answer = dns.message.from_wire(public_zone_wire)
        assert public_zone_answer.rcode() == dns.rcode.NOERROR and public_zone_answer.flags & dns.flags.AA
        assert public_zone_answer.answer[0][0].address == "192.0.2.81"
        cached_zone_query = dns.message.make_query("www.hosted.example.test", "A")
        cached_zone_query.id = (public_zone_answer.id + 1) % 65536
        with patch.object(runtime, "_authoritative_answer", side_effect=AssertionError("authoritative response cache missed")):
            cached_zone_wire = runtime.answer(cached_zone_query.to_wire(), "203.0.113.25")
        cached_zone_answer = dns.message.from_wire(cached_zone_wire)
        assert cached_zone_answer.id == cached_zone_query.id and cached_zone_answer.flags & dns.flags.AA
        assert cached_zone_answer.answer[0][0].address == "192.0.2.81"
        for owner, record_type, values in multi_cache_records:
            qname = f"{owner}.hosted.example.test"
            first_query = dns.message.make_query(qname, record_type)
            first_wire = runtime.answer(first_query.to_wire(), "203.0.113.25")
            first_answer = dns.message.from_wire(first_wire)
            assert first_answer.rcode() == dns.rcode.NOERROR and first_answer.flags & dns.flags.AA
            assert {rdata.address for rrset in first_answer.answer for rdata in rrset} == set(values)
            first_ttls = [struct.unpack_from("!I", first_wire, offset)[0] for offset in runtime._wire_ttl_offsets(first_wire)]
            cached_query = dns.message.make_query(qname, record_type)
            cached_query.id = (first_answer.id + 1) % 65536
            time.sleep(1.05)
            with patch.object(runtime, "_authoritative_answer", side_effect=AssertionError("multi-record authoritative cache missed")):
                cached_wire = runtime.answer(cached_query.to_wire(), "203.0.113.25")
            cached_answer = dns.message.from_wire(cached_wire)
            cached_ttls = [struct.unpack_from("!I", cached_wire, offset)[0] for offset in runtime._wire_ttl_offsets(cached_wire)]
            assert cached_answer.id == cached_query.id and cached_answer.flags & dns.flags.AA
            assert {rdata.address for rrset in cached_answer.answer for rdata in rrset} == set(values)
            assert len(first_ttls) == len(values) and len(cached_ttls) == len(first_ttls)
            assert all(cached_ttl < first_ttl for first_ttl, cached_ttl in zip(first_ttls, cached_ttls))
        assert runtime._authoritative_response_cache
        saved_authoritative_cache = runtime._authoritative_response_cache
        bounded_authoritative_cache: dict[tuple, tuple[bytes, tuple[int, ...], float, float]] = {}
        with runtime._authoritative_cache_lock:
            runtime._authoritative_response_cache = bounded_authoritative_cache
        try:
            for cache_index in range(dns_runtime.DNS_CACHE_MAX_ENTRIES):
                runtime._authoritative_cache_store(("bounded-cache", cache_index), cached_zone_wire, 60)
            runtime._authoritative_cache_store(("bounded-cache", 0), cached_zone_wire, 60)
            runtime._authoritative_cache_store(("bounded-cache", dns_runtime.DNS_CACHE_MAX_ENTRIES), cached_zone_wire, 60)
            assert len(bounded_authoritative_cache) == dns_runtime.DNS_CACHE_MAX_ENTRIES
            assert ("bounded-cache", 0) in bounded_authoritative_cache
            assert ("bounded-cache", 1) not in bounded_authoritative_cache
            assert ("bounded-cache", dns_runtime.DNS_CACHE_MAX_ENTRIES) in bounded_authoritative_cache
            expired_key = ("bounded-cache", "expired")
            now = time.monotonic()
            ttl_offsets = runtime._wire_ttl_offsets(cached_zone_wire)
            bounded_authoritative_cache[expired_key] = (cached_zone_wire, ttl_offsets, now - 2, now - 1)
            assert runtime._authoritative_cache_get(expired_key, 1234) is None
            assert expired_key not in bounded_authoritative_cache
        finally:
            with runtime._authoritative_cache_lock:
                runtime._authoritative_response_cache = saved_authoritative_cache
        assert authority_a_v6.answer[0][0].address == "192.0.2.81" and authority_a_v6.flags & dns.flags.AA
        assert authority_aaaa.answer[0][0].address == "2001:db8::80" and authority_aaaa.flags & dns.flags.AA
        assert authority_cname.answer[0][0].rdtype == dns.rdatatype.CNAME and authority_cname.flags & dns.flags.AA
        assert authority_cname.answer[0][0].target.to_text() == "www.hosted.example.test."
        assert authority_dname.flags & dns.flags.AA and [rrset.rdtype for rrset in authority_dname.answer] == [dns.rdatatype.DNAME, dns.rdatatype.CNAME]
        assert authority_dname.answer[0].name.to_text() == "legacy.hosted.example.test."
        assert authority_dname.answer[1].name.to_text() == "www.legacy.hosted.example.test."
        assert authority_dname.answer[1][0].target.to_text() == "www.new.hosted.example.test."
        assert dname_owner_query.rcode() == dns.rcode.NOERROR and not dname_owner_query.answer and dname_owner_query.authority[0].rdtype == dns.rdatatype.SOA
        assert authority_srv.answer[0][0].target.to_text() == "sip.hosted.example.test."
        assert all(answer.answer and answer.flags & dns.flags.AA for answer in (authority_caa, authority_ptr, authority_srv, authority_https, authority_svcb))
        assert {answer.answer[0].rdtype for answer in (authority_caa, authority_ptr, authority_srv, authority_https, authority_svcb)} == {dns.rdatatype.CAA, dns.rdatatype.PTR, dns.rdatatype.SRV, dns.rdatatype.HTTPS, dns.rdatatype.SVCB}
        assert authority_soa.answer[0][0].rdtype == dns.rdatatype.SOA and authority_soa.answer[0][0].serial == initial_serial + 18
        assert authority_soa.answer[0][0].mname.to_text() == "ns1.hosted.example.test."
        assert child_referral.rcode() == dns.rcode.NOERROR and not (child_referral.flags & dns.flags.AA) and not child_referral.answer
        assert delegation_ns.rcode() == dns.rcode.NOERROR and not (delegation_ns.flags & dns.flags.AA) and not delegation_ns.answer
        assert child_referral.authority[0].rdtype == dns.rdatatype.NS
        assert next(iter(child_referral.authority[0])).target.to_text() == "ns1.child.hosted.example.test.", child_referral.to_text()
        assert child_referral.additional[0].rdtype == dns.rdatatype.A
        assert child_referral.additional[0][0].address == "192.0.2.53"
        assert wildcard_answer.answer[0][0].address == "198.51.100.99" and wildcard_answer.answer[0].name.to_text() == "foo.wild.hosted.example.test."
        assert wildcard_nodata.rcode() == dns.rcode.NOERROR and not wildcard_nodata.answer and wildcard_nodata.authority[0].rdtype == dns.rdatatype.SOA
        assert wildcard_exact.answer[0][0].address == "198.51.100.100"
        assert wildcard_empty.rcode() == dns.rcode.NOERROR and not wildcard_empty.answer and wildcard_empty.authority[0].rdtype == dns.rdatatype.SOA
        assert wildcard_deep_miss.rcode() == dns.rcode.NXDOMAIN
        large_txt_value = " ".join('"' + ("x" * 250) + '"' for _ in range(16))
        for index in range(20):
            status, added_record = _api(base, f"/api/zones/{zone_id}/records", {"owner": f"transfer-{index}", "type": "TXT", "value": large_txt_value, "ttl": 60})
            assert status == 201
        ixfr_base_serial = next(item for item in added_record["state"]["zones"] if item["id"] == zone_id)["serial"]
        status, ixfr_added = _api(base, f"/api/zones/{zone_id}/records", {"owner": "ixfr-delta", "type": "A", "value": "192.0.2.201", "ttl": 60})
        assert status == 201
        ixfr_add_zone = next(item for item in ixfr_added["state"]["zones"] if item["id"] == zone_id)
        ixfr_add_serial = ixfr_add_zone["serial"]
        axfr_messages = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, keyring=transfer_keyring, keyname=transfer_key_name))
        assert len(axfr_messages) > 1
        axfr_rrsets = [rrset for message in axfr_messages for rrset in message.answer]
        assert axfr_rrsets[0].rdtype == dns.rdatatype.SOA and axfr_rrsets[-1].rdtype == dns.rdatatype.SOA
        assert any(rrset.name.to_text() == "www.hosted.example.test." and rrset.rdtype == dns.rdatatype.AAAA for rrset in axfr_rrsets)
        ixfr_messages = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, rdtype="IXFR", serial=ixfr_base_serial, keyring=transfer_keyring, keyname=transfer_key_name))
        ixfr_rrsets = [rrset for message in ixfr_messages for rrset in message.answer]
        assert ixfr_rrsets[0].rdtype == dns.rdatatype.SOA and ixfr_rrsets[-1].rdtype == dns.rdatatype.SOA
        ixfr_soa_serials = [rrset[0].serial for rrset in ixfr_rrsets if rrset.rdtype == dns.rdatatype.SOA]
        assert ixfr_soa_serials == [ixfr_add_serial, ixfr_base_serial, ixfr_add_serial, ixfr_add_serial]
        assert any(rrset.rdtype == dns.rdatatype.A and rrset.name.to_text() == "ixfr-delta.hosted.example.test." for rrset in ixfr_rrsets)
        ixfr_record = next(record for record in ixfr_add_zone["records"] if record["owner_label"] == "ixfr-delta")
        status, ixfr_deleted = _api(base, f"/api/zones/{zone_id}/records/{ixfr_record['id']}/delete", {})
        assert status == 200
        ixfr_delete_serial = next(item for item in ixfr_deleted["state"]["zones"] if item["id"] == zone_id)["serial"]
        ixfr_deletion_messages = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, rdtype="IXFR", serial=ixfr_add_serial, keyring=transfer_keyring, keyname=transfer_key_name))
        ixfr_deletion_rrsets = [rrset for message in ixfr_deletion_messages for rrset in message.answer]
        ixfr_deletion_serials = [rrset[0].serial for rrset in ixfr_deletion_rrsets if rrset.rdtype == dns.rdatatype.SOA]
        assert ixfr_deletion_serials == [ixfr_delete_serial, ixfr_add_serial, ixfr_delete_serial, ixfr_delete_serial]
        assert any(rrset.rdtype == dns.rdatatype.A and rrset.name.to_text() == "ixfr-delta.hosted.example.test." for rrset in ixfr_deletion_rrsets)
        fallback_ixfr = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, rdtype="IXFR", serial=initial_serial, keyring=transfer_keyring, keyname=transfer_key_name))
        fallback_rrsets = [rrset for message in fallback_ixfr for rrset in message.answer]
        assert len([rrset for rrset in fallback_rrsets if rrset.rdtype == dns.rdatatype.SOA]) == 2
        assert any(rrset.rdtype == dns.rdatatype.TXT and rrset.name.to_text() == "transfer-0.hosted.example.test." for rrset in fallback_rrsets)
        status, soa_settings = _api(base, f"/api/zones/{zone_id}", {"mname": "ns2.hosted.example.test.", "rname": "dns-ops.hosted.example.test.", "default_ttl": 600, "soa_refresh": 7200, "soa_retry": 900, "soa_expire": 1814400}, method="PUT")
        assert status == 200
        updated_soa_zone = next(item for item in soa_settings["state"]["zones"] if item["id"] == zone_id)
        assert updated_soa_zone["mname"] == "ns2.hosted.example.test." and updated_soa_zone["rname"] == "dns-ops.hosted.example.test."
        assert updated_soa_zone["default_ttl"] == 600 and updated_soa_zone["serial"] == ixfr_delete_serial + 1
        assert (updated_soa_zone["soa_refresh"], updated_soa_zone["soa_retry"], updated_soa_zone["soa_expire"]) == (7200, 900, 1814400)
        status, unchanged_soa = _api(base, f"/api/zones/{zone_id}", {"mname": "ns2.hosted.example.test.", "rname": "dns-ops.hosted.example.test.", "default_ttl": 600, "soa_refresh": 7200, "soa_retry": 900, "soa_expire": 1814400}, method="PUT")
        assert status == 200 and next(item for item in unchanged_soa["state"]["zones"] if item["id"] == zone_id)["serial"] == updated_soa_zone["serial"]
        status, _ = _api(base, f"/api/zones/{zone_id}", {"mname": "ns2.hosted.example.test.", "rname": "dns-ops.hosted.example.test.", "default_ttl": 0}, method="PUT")
        assert status == 400
        status, _ = _api(base, f"/api/zones/{zone_id}", {"soa_refresh": 4294967296}, method="PUT")
        assert status == 400
        status, _ = _api(base, f"/api/zones/{zone_id}", {"soa_retry": 1.5}, method="PUT")
        assert status == 400
        soa_after_update = dns.query.udp(dns.message.make_query("hosted.example.test", "SOA"), "127.0.0.1", port=runtime.port, timeout=2)
        assert soa_after_update.answer[0].ttl == 600 and soa_after_update.answer[0][0].serial == updated_soa_zone["serial"]
        assert soa_after_update.answer[0][0].mname.to_text() == "ns2.hosted.example.test." and soa_after_update.answer[0][0].rname.to_text() == "dns-ops.hosted.example.test."
        assert (soa_after_update.answer[0][0].refresh, soa_after_update.answer[0][0].retry, soa_after_update.answer[0][0].expire) == (7200, 900, 1814400)
        negative_soa = dns.query.udp(dns.message.make_query("missing.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert (negative_soa.authority[0][0].refresh, negative_soa.authority[0][0].retry, negative_soa.authority[0][0].expire) == (7200, 900, 1814400)
        metadata_fallback = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, rdtype="IXFR", serial=ixfr_delete_serial, keyring=transfer_keyring, keyname=transfer_key_name))
        metadata_fallback_rrsets = [rrset for message in metadata_fallback for rrset in message.answer]
        metadata_fallback_soa = [rrset[0] for rrset in metadata_fallback_rrsets if rrset.rdtype == dns.rdatatype.SOA]
        assert [soa.serial for soa in metadata_fallback_soa] == [updated_soa_zone["serial"], updated_soa_zone["serial"]]
        assert all((soa.refresh, soa.retry, soa.expire) == (7200, 900, 1814400) for soa in metadata_fallback_soa)
        status, exported_config = _api(base, "/api/config/export")
        exported_zone = next(item for item in exported_config["zones"] if item["name"] == "hosted.example.test")
        assert status == 200 and exported_zone["transfer_allow_cidrs"] == "127.0.0.1/32"
        assert exported_zone["mname"] == "ns2.hosted.example.test." and exported_zone["rname"] == "dns-ops.hosted.example.test." and exported_zone["default_ttl"] == 600
        assert (exported_zone["soa_refresh"], exported_zone["soa_retry"], exported_zone["soa_expire"]) == (7200, 900, 1814400)
        assert exported_zone["transfer_tsig_key_name"] == transfer_key_name and exported_zone["transfer_tsig_secret"] == transfer_key_secret
        conflicting_config = json.loads(json.dumps(exported_config))
        conflicting_zone = next(item for item in conflicting_config["zones"] if item["name"] == "import.example.test")
        conflicting_zone["transfer_tsig_key_name"] = transfer_key_name
        conflicting_zone["transfer_tsig_secret"] = base64.b64encode(b"different shared secret").decode("ascii")
        status, _ = _api(base, "/api/config/import", conflicting_config)
        assert status == 400
        status, imported_config = _api(base, "/api/config/import", exported_config)
        assert status == 200
        restored_zone = next(item for item in imported_config["state"]["zones"] if item["name"] == "hosted.example.test")
        assert restored_zone["transfer_tsig_configured"] and "transfer_tsig_secret" not in restored_zone
        assert restored_zone["mname"] == "ns2.hosted.example.test." and restored_zone["rname"] == "dns-ops.hosted.example.test." and restored_zone["default_ttl"] == 600
        assert (restored_zone["soa_refresh"], restored_zone["soa_retry"], restored_zone["soa_expire"]) == (7200, 900, 1814400)
        up_to_date_ixfr = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, rdtype="IXFR", serial=restored_zone["serial"], keyring=transfer_keyring, keyname=transfer_key_name))
        assert len(up_to_date_ixfr) == 1 and len(up_to_date_ixfr[0].answer) == 1
        assert up_to_date_ixfr[0].answer[0][0].rdtype == dns.rdatatype.SOA and up_to_date_ixfr[0].answer[0][0].serial == restored_zone["serial"]
        restored_axfr = list(dns.query.xfr("127.0.0.1", "hosted.example.test", port=runtime.port, timeout=5, lifetime=15, relativize=False, keyring=transfer_keyring, keyname=transfer_key_name))
        assert len(restored_axfr) > 1 and restored_axfr[0].answer[0].rdtype == dns.rdatatype.SOA
        assert nxdomain.rcode() == dns.rcode.NXDOMAIN and nxdomain.flags & dns.flags.AA and nxdomain.authority[0].rdtype == dns.rdatatype.SOA
        assert nodata.rcode() == dns.rcode.NOERROR and not nodata.answer and nodata.authority[0].rdtype == dns.rdatatype.SOA
        status, disabled_zone = _api(base, f"/api/zones/{zone_id}/disable", {})
        assert status == 200
        disabled_axfr = dns.query.tcp(dns.message.make_query("hosted.example.test", "AXFR"), "127.0.0.1", port=runtime.port, timeout=2)
        assert disabled_axfr.rcode() == dns.rcode.REFUSED
        disabled_zone_answer = dns.query.udp(dns.message.make_query("alias.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert disabled_zone_answer.answer[0][0].address == "203.0.113.8" and not (disabled_zone_answer.flags & dns.flags.AA)
        status, _ = _api(base, f"/api/zones/{zone_id}/enable", {})
        assert status == 200

        edited = {"name": "固定回答验证", "domain": "fixed.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.43", "priority": 500, "ttl": 45}
        status, _ = _api(base, f"/api/policies/{fixed_id}", edited, method="PUT")
        assert status == 200
        edited_answer = dns.query.udp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert edited_answer.answer[0][0].address == "192.0.2.43"
        status, current = _api(base, "/api/state")
        assert status == 200 and current["revisions"]
        status, rolled_back = _api(base, "/api/rollback", {"revision_id": current["revisions"][0]["id"]})
        assert status == 200 and rolled_back["restored_revision"] == current["revisions"][0]["id"]
        restored_answer = dns.query.udp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert restored_answer.answer[0][0].address == "192.0.2.42"

        status, created = _api(base, "/api/policies", {"name": "后缀转发验证", "domain": "*.route.example.test", "network": "127.0.0.0/8", "line": "教育网", "action_type": "forward", "target": "lab-upstream", "priority": 400, "ttl": 60})
        assert status == 201
        forward_id = created["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{forward_id}/enable", {})
        assert status == 200

        listen_port = runtime.port
        while True:
            try:
                mock_udp.client_sources.get_nowait()
            except queue.Empty:
                break
        bound_source_answer = dns.query.udp(dns.message.make_query("bound-source.route.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert bound_source_answer.answer[0][0].address == "203.0.113.8"
        assert mock_udp.client_sources.get(timeout=1) == "127.0.0.1"
        fixed_udp = dns.query.udp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        fixed_tcp = dns.query.tcp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert fixed_udp.answer[0][0].address == "192.0.2.42" and fixed_udp.answer[0].ttl == 45
        assert fixed_tcp.answer[0][0].address == "192.0.2.42"

        routed = dns.query.udp(dns.message.make_query("www.route.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        apex = dns.query.udp(dns.message.make_query("route.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        default_tcp = dns.query.tcp(dns.message.make_query("other.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        aaaa = dns.query.udp(dns.message.make_query("fixed.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        assert routed.answer[0][0].address == "203.0.113.8"
        assert apex.answer[0][0].address == "203.0.113.8"
        assert default_tcp.answer[0][0].address == "203.0.113.8"
        assert aaaa.answer[0][0].address == "2001:db8::8"
        persistent_queries = [dns.message.make_query("tcp-one.route.example.test", "A"), dns.message.make_query("tcp-two.route.example.test", "AAAA")]
        persistent_wires = [query.to_wire() for query in persistent_queries]
        persistent_payload = b"".join(struct.pack("!H", len(wire)) + wire for wire in persistent_wires)
        with socket.create_connection(("127.0.0.1", listen_port), timeout=2) as persistent_connection:
            persistent_connection.sendall(persistent_payload)
            persistent_answers = [_socket_read_dns_message(persistent_connection) for _ in persistent_queries]
        assert persistent_answers[0].answer[0][0].address == "203.0.113.8"
        assert persistent_answers[1].answer[0][0].address == "2001:db8::8"
        assert [answer.id for answer in persistent_answers] == [query.id for query in persistent_queries]

        status, _ = _api(base, "/api/policies", {"name": "无效 A 轮询验证", "domain": "bad-pool.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "192.0.2.101,192.0.2.101", "priority": 700, "ttl": 30})
        assert status == 400
        status, a_pool = _api(base, "/api/policies", {"name": "A 多地址轮询验证", "domain": "balance.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "192.0.2.101, 192.0.2.102", "priority": 700, "ttl": 30})
        assert status == 201 and a_pool["policy"]["target"] == "192.0.2.101,192.0.2.102"
        status, _ = _api(base, f"/api/policies/{a_pool['policy']['id']}/enable", {})
        assert status == 200
        balance_one = dns.query.udp(dns.message.make_query("balance.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        balance_two = dns.query.udp(dns.message.make_query("balance.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        balanced_addresses = [rdata.address for rdata in balance_one.answer[0]]
        next_balanced_addresses = [rdata.address for rdata in balance_two.answer[0]]
        assert set(balanced_addresses) == {"192.0.2.101", "192.0.2.102"} and next_balanced_addresses == list(reversed(balanced_addresses)), f"A 轮询顺序异常：{balanced_addresses} -> {next_balanced_addresses}"
        balance_aaaa = dns.query.udp(dns.message.make_query("balance.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        assert balance_aaaa.answer[0][0].address == "2001:db8::8"
        status, _ = _api(base, "/api/policies", {"name": "混合地址轮询校验", "domain": "mixed-pool.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "192.0.2.103,2001:db8::103", "priority": 700, "ttl": 30})
        assert status == 400
        status, aaaa_pool = _api(base, "/api/policies", {"name": "AAAA 多地址轮询验证", "domain": "balance-v6.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "2001:0db8::101, 2001:db8:0:0::102", "priority": 700, "ttl": 30})
        assert status == 201 and aaaa_pool["policy"]["target"] == "2001:db8::101,2001:db8::102"
        status, _ = _api(base, f"/api/policies/{aaaa_pool['policy']['id']}/enable", {})
        assert status == 200
        balance_v6_one = dns.query.udp(dns.message.make_query("balance-v6.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        balance_v6_two = dns.query.udp(dns.message.make_query("balance-v6.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        balanced_v6_addresses = [rdata.address for rdata in balance_v6_one.answer[0]]
        next_balanced_v6_addresses = [rdata.address for rdata in balance_v6_two.answer[0]]
        assert set(balanced_v6_addresses) == {"2001:db8::101", "2001:db8::102"} and next_balanced_v6_addresses == list(reversed(balanced_v6_addresses))
        balance_v6_a = dns.query.udp(dns.message.make_query("balance-v6.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert balance_v6_a.answer[0][0].address == "203.0.113.8"

        health_tcp = _HealthTCPServer(("127.0.0.1", 0), _HealthTCPHandler)
        health_thread = threading.Thread(target=health_tcp.serve_forever, daemon=True)
        health_thread.start()
        status, health_pool = _api(base, "/api/policies", {"name": "TCP 健康摘除验证", "domain": "health.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "127.0.0.1,127.0.0.2", "probe_port": health_tcp.server_address[1], "probe_interval": 5, "priority": 710, "ttl": 30})
        assert status == 201 and health_pool["policy"]["probe_port"] == health_tcp.server_address[1]
        health_policy_id = health_pool["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{health_policy_id}/enable", {})
        assert status == 200
        health_deadline = time.monotonic() + 4
        health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        while health_deadline > time.monotonic() and len(health_state.get("healthy", [])) + len(health_state.get("unhealthy", [])) < 2:
            time.sleep(0.05)
            health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        assert health_state.get("healthy") == ["127.0.0.1"] and health_state.get("unhealthy") == ["127.0.0.2"], health_state
        health_answer = dns.query.udp(dns.message.make_query("health.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert [record.address for record in health_answer.answer[0]] == ["127.0.0.1"]
        health_tcp6 = _HealthTCP6Server(("::1", 0), _HealthTCPHandler)
        health_tcp6_thread = threading.Thread(target=health_tcp6.serve_forever, daemon=True)
        health_tcp6_thread.start()
        status, health_pool6 = _api(base, "/api/policies", {"name": "IPv6 TCP 健康摘除验证", "domain": "health-v6.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "::1,::2", "probe_port": health_tcp6.server_address[1], "probe_interval": 5, "priority": 710, "ttl": 30})
        assert status == 201
        health_policy6_id = health_pool6["policy"]["id"]
        status, _ = _api(base, f"/api/policies/{health_policy6_id}/enable", {})
        assert status == 200
        health_deadline = time.monotonic() + 4
        health_state6 = runtime.info()["target_health"].get(str(health_policy6_id), {})
        while health_deadline > time.monotonic() and len(health_state6.get("healthy", [])) + len(health_state6.get("unhealthy", [])) < 2:
            time.sleep(0.05)
            health_state6 = runtime.info()["target_health"].get(str(health_policy6_id), {})
        assert health_state6.get("healthy") == ["::1"] and health_state6.get("unhealthy") == ["::2"], health_state6
        health_answer6 = dns.query.udp(dns.message.make_query("health-v6.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        assert [record.address for record in health_answer6.answer[0]] == ["::1"]
        health_tcp6.shutdown()
        health_tcp6.server_close()
        health_tcp6 = None
        health_tcp.shutdown()
        health_tcp.server_close()
        health_tcp = None
        health_deadline = time.monotonic() + 7
        health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        while health_deadline > time.monotonic() and "127.0.0.1" not in health_state.get("unhealthy", []):
            time.sleep(0.1)
            health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        assert "127.0.0.1" in health_state.get("unhealthy", []), health_state
        health_fallback = dns.query.udp(dns.message.make_query("health.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert health_fallback.answer[0][0].address == "203.0.113.8"

        health_http = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHTTPHandler)
        health_http_thread = threading.Thread(target=health_http.serve_forever, daemon=True)
        health_http_thread.start()
        http_health_policy = {"name": "TCP 健康摘除验证", "domain": "health.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer_pool", "target": "127.0.0.1,127.0.0.2", "probe_port": health_http.server_address[1], "probe_interval": 5, "probe_type": "http", "probe_path": "/ok", "priority": 710, "ttl": 30}
        status, _ = _api(base, f"/api/policies/{health_policy_id}", http_health_policy, method="PUT")
        assert status == 200
        health_deadline = time.monotonic() + 4
        health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        while health_deadline > time.monotonic() and len(health_state.get("healthy", [])) + len(health_state.get("unhealthy", [])) < 2:
            time.sleep(0.05)
            health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        assert health_state.get("healthy") == ["127.0.0.1"] and health_state.get("unhealthy") == ["127.0.0.2"], health_state
        http_health_answer = dns.query.udp(dns.message.make_query("health.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert [record.address for record in http_health_answer.answer[0]] == ["127.0.0.1"]
        http_health_policy["probe_path"] = "/fail"
        status, _ = _api(base, f"/api/policies/{health_policy_id}", http_health_policy, method="PUT")
        assert status == 200
        health_deadline = time.monotonic() + 4
        health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        while health_deadline > time.monotonic() and len(health_state.get("unhealthy", [])) < 2:
            time.sleep(0.05)
            health_state = runtime.info()["target_health"].get(str(health_policy_id), {})
        assert health_state.get("unhealthy") == ["127.0.0.1", "127.0.0.2"], health_state
        http_health_fallback = dns.query.udp(dns.message.make_query("health.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert http_health_fallback.answer[0][0].address == "203.0.113.8"
        status, health_preview = _api(base, "/api/preview", {})
        assert health_preview["dnsdist_connected"] is None and health_preview["production_nodes_connected"] is None
        assert status == 200 and any("仅由本机 Python DNS 运行时执行" in warning for warning in health_preview["dnsdist_lab_preview"]["warnings"])
        assert any("dnsdist 规则片段不支持时间调度" in warning and "工作时段策略验证" in warning for warning in health_preview["dnsdist_lab_preview"]["warnings"])
        assert "工作时段策略验证" not in health_preview["dnsdist_lab_preview"]["config"]
        health_http.shutdown()
        health_http.server_close()
        health_http = None

        status, blocked = _api(base, "/api/policies", {"name": "恶意域名拦截验证", "domain": "*.blocked.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "block_nxdomain", "priority": 800, "ttl": 30})
        assert status == 201 and blocked["policy"]["target"] == "NXDOMAIN"
        status, _ = _api(base, f"/api/policies/{blocked['policy']['id']}/enable", {})
        assert status == 200
        blocked_udp = dns.query.udp(dns.message.make_query("coin.blocked.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        blocked_txt = dns.query.tcp(dns.message.make_query("coin.blocked.example.test", "TXT"), "127.0.0.1", port=listen_port, timeout=2)
        assert blocked_udp.rcode() == dns.rcode.NXDOMAIN and blocked_txt.rcode() == dns.rcode.NXDOMAIN
        status, refused = _api(base, "/api/policies", {"name": "拒绝响应验证", "domain": "denied.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "block_refused", "priority": 800, "ttl": 30})
        assert status == 201 and refused["policy"]["target"] == "REFUSED"
        status, _ = _api(base, f"/api/policies/{refused['policy']['id']}/enable", {})
        assert status == 200
        refused_udp = dns.query.udp(dns.message.make_query("denied.example.test", "AAAA"), "127.0.0.1", port=listen_port, timeout=2)
        assert refused_udp.rcode() == dns.rcode.REFUSED
        status, _ = _api(base, f"/api/policies/{blocked['policy']['id']}/disable", {})
        assert status == 200
        unblocked = dns.query.udp(dns.message.make_query("coin.blocked.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert unblocked.answer[0][0].address == "203.0.113.8"

        feed_text = "BÜCHER.example.test\n0.0.0.0 malware.example.test alias.example.test\nmalware.example.test\nbad_domain"
        status, feed_preview = _api(base, "/api/blocklists/preview", {"domains": feed_text})
        assert status == 200 and feed_preview["domain_count"] == 3 and feed_preview["duplicate_count"] == 1 and feed_preview["invalid_count"] == 1
        status, _ = _api(base, "/api/blocklists", {"name": "local-test-feed", "match_mode": "suffix", "client_networks": ["127.0.0.0/8", "::1/128"], "priority": 500, "domains": feed_text})
        assert status == 400
        valid_feed_text = "BÜCHER.example.test\n0.0.0.0 malware.example.test alias.example.test\nmalware.example.test"
        status, feed_created = _api(base, "/api/blocklists", {"name": "local-test-feed", "match_mode": "suffix", "client_networks": ["127.0.0.0/8", "::1/128"], "priority": 500, "domains": valid_feed_text})
        assert status == 201 and feed_created["domain_count"] == 3
        status, artifact_preview = _api(base, "/api/preview", {})
        threat_rules = [policy for policy in artifact_preview["artifact"]["policies"] if policy["name"].startswith("威胁域名库：local-test-feed")]
        assert status == 200 and len(threat_rules) == 3 and all(policy["match"]["domain_mode"] == "suffix_inclusive" for policy in threat_rules)
        assert "OrRule({NetmaskGroupRule" in artifact_preview["engine_preview"]["config"]
        time.sleep(0.55)
        runtime._active_blocklists()
        threat_root = dns.query.udp(dns.message.make_query("malware.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        threat_child = dns.query.udp(dns.message.make_query("child.malware.example.test", "TXT"), "127.0.0.1", port=listen_port, timeout=2)
        threat_idn = dns.query.udp(dns.message.make_query("xn--bcher-kva.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        threat_ipv6 = dns.query.udp(dns.message.make_query("malware.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        assert threat_root.rcode() == dns.rcode.NXDOMAIN and threat_child.rcode() == dns.rcode.NXDOMAIN and threat_idn.rcode() == dns.rcode.NXDOMAIN and threat_ipv6.rcode() == dns.rcode.NXDOMAIN
        assert not any(candidate.get("_blocklist") for candidate in runtime._matching_policies("192.0.2.77", "malware.example.test", "A"))
        exception_status, exception_policy = _api(base, "/api/policies", {"name": "威胁域名库优先级例外", "domain": "malware.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.88", "priority": 600, "ttl": 30})
        assert exception_status == 201
        status, _ = _api(base, f"/api/policies/{exception_policy['policy']['id']}/enable", {})
        assert status == 200
        exception_answer = dns.query.udp(dns.message.make_query("malware.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert exception_answer.answer[0][0].address == "192.0.2.88"
        status, _ = _api(base, f"/api/policies/{exception_policy['policy']['id']}/disable", {})
        assert status == 200
        status, _ = _api(base, f"/api/policies/{exception_policy['policy']['id']}/delete", {})
        assert status == 200
        status, replaced_feed = _api(base, "/api/blocklists", {"name": "local-test-feed", "match_mode": "exact", "client_networks": ["127.0.0.0/8"], "priority": 500, "domains": "malware.example.test"})
        assert status == 200 and replaced_feed["domain_count"] == 1
        runtime._active_blocklists()
        exact_root = dns.query.udp(dns.message.make_query("malware.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        exact_child = dns.query.udp(dns.message.make_query("child.malware.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert exact_root.rcode() == dns.rcode.NXDOMAIN and exact_child.answer[0][0].address == "203.0.113.8"
        blocklist_id = replaced_feed["blocklist_id"]

        status, created = _api(base, "/api/policies", {"name": "待发布应用验证", "domain": "apply.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.99", "priority": 600, "ttl": 30})
        assert status == 201 and created["policy"]["status"] == "待发布"
        expired_draft_payload = {"name": "过期草稿不应用验证", "domain": "expired-draft.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.100", "priority": 600, "ttl": 30, "expires_on": (date.today() - timedelta(days=1)).isoformat()}
        status, expired_draft = _api(base, "/api/policies", expired_draft_payload)
        assert status == 201 and expired_draft["policy"]["expired"]
        status, apply_result = _api(base, "/api/apply", {})
        assert status == 200 and apply_result["applied_count"] == 1
        assert apply_result["production_nodes_connected"] is None
        pending_expired = next(policy for policy in apply_result["state"]["policies"] if policy["name"] == expired_draft_payload["name"])
        assert pending_expired["status"] == "待发布" and pending_expired["expired"]
        applied = dns.query.udp(dns.message.make_query("apply.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert applied.answer[0][0].address == "192.0.2.99"
        status, current = _api(base, "/api/state")
        assert status == 200 and current["revisions"]
        status, _ = _api(base, "/api/rollback", {"revision_id": current["revisions"][0]["id"]})
        assert status == 200
        pending_fallback = dns.query.udp(dns.message.make_query("apply.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert pending_fallback.answer[0][0].address == "203.0.113.8"

        status, backup = _api(base, "/api/config/export")
        assert status == 200 and backup["schema_version"] == "dns-local-config/v1" and len(backup["zones"]) == 2
        assert len(backup["domain_blocklists"]) == 1 and backup["domain_blocklists"][0]["domains"] == ["malware.example.test"]
        assert next(zone for zone in backup["zones"] if zone["name"] == "hosted.example.test")["transfer_allow_cidrs"] == "127.0.0.1/32"
        backup_dot_group = next(group for group in backup["upstream_groups"] if group["name"] == "lab-dot")
        assert backup_dot_group["transport"] == "tls" and backup_dot_group["tls_server_name"] == "dns.example.test" and backup_dot_group["source_address"] == "127.0.0.2" and backup_dot_group["trust_dnssec_ad"] and backup_dot_group["selection_mode"] == "priority"
        backup_doh_group = next(group for group in backup["upstream_groups"] if group["name"] == "lab-doh")
        assert backup_doh_group["transport"] == "doh" and backup_doh_group["servers"][0]["bootstrap_address"] == "192.0.2.1" and backup_doh_group["source_address"] == "127.0.0.2" and backup_doh_group["trust_dnssec_ad"]
        backup_udp_group = next(group for group in backup["upstream_groups"] if group["name"] == "lab-upstream")
        assert backup_udp_group["source_address"] == "127.0.0.1"
        backup_health_policy = next(policy for policy in backup["policies"] if policy["id"] == health_policy_id)
        assert backup_health_policy["probe_port"] > 0 and backup_health_policy["probe_interval"] == 5
        assert backup_health_policy["probe_type"] == "http" and backup_health_policy["probe_path"] == "/fail"
        backup_schedule_policy = next(policy for policy in backup["policies"] if policy["id"] == scheduled_id)
        assert backup_schedule_policy["schedule"] == schedule
        backup_expiry_policy = next(policy for policy in backup["policies"] if policy["id"] == expires_id)
        assert backup_expiry_policy["expires_on"] == tomorrow.isoformat()
        legacy_expiry_config = json.loads(json.dumps(backup))
        next(policy for policy in legacy_expiry_config["policies"] if policy["id"] == scheduled_id).pop("expires_on")
        normalized_legacy_expiry = server.normalize_config(legacy_expiry_config)
        assert next(policy for policy in normalized_legacy_expiry["policies"] if policy["id"] == scheduled_id)["expires_on"] == ""
        status, imported = _api(base, "/api/config/import", {"config": backup})
        assert status == 200 and imported["imported_policies"] == len(backup["policies"]) and imported["imported_zones"] == 2
        assert imported["state"]["blocklists"][0]["domain_count"] == 1
        blocklist_id = imported["state"]["blocklists"][0]["id"]
        legacy_config = server.normalize_config({"schema_version": "dns-local-config/v1", "policies": [], "upstream_groups": []})
        assert legacy_config["domain_blocklists"] == []
        restored_schedule_policy = next(policy for policy in imported["state"]["policies"] if policy["id"] == scheduled_id)
        assert restored_schedule_policy["schedule"] == schedule
        restored_expiry_policy = next(policy for policy in imported["state"]["policies"] if policy["id"] == expires_id)
        assert restored_expiry_policy["expires_on"] == tomorrow.isoformat()
        restored_acl_zone = next(zone for zone in imported["state"]["zones"] if zone["name"] == "hosted.example.test")
        assert restored_acl_zone["transfer_allow_cidrs"] == "127.0.0.1/32"
        imported_dot_group = next(group for group in imported["state"]["upstreams"] if group["name"] == "lab-dot")
        assert imported_dot_group["transport"] == "tls" and imported_dot_group["tls_server_name"] == "dns.example.test" and imported_dot_group["source_address"] == "127.0.0.2" and imported_dot_group["trust_dnssec_ad"] and imported_dot_group["selection_mode"] == "priority"
        imported_doh_group = next(group for group in imported["state"]["upstreams"] if group["name"] == "lab-doh")
        assert imported_doh_group["transport"] == "doh" and imported_doh_group["servers"][0]["bootstrap_address"] == "192.0.2.1" and imported_doh_group["source_address"] == "127.0.0.2" and imported_doh_group["trust_dnssec_ad"]
        imported_udp_group = next(group for group in imported["state"]["upstreams"] if group["name"] == "lab-upstream")
        assert imported_udp_group["source_address"] == "127.0.0.1"
        status, _ = _api(base, f"/api/blocklists/{blocklist_id}/disable", {})
        assert status == 200
        runtime._active_blocklists()
        disabled_feed_answer = dns.query.udp(dns.message.make_query("malware.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert disabled_feed_answer.answer[0][0].address == "203.0.113.8"
        status, _ = _api(base, f"/api/blocklists/{blocklist_id}/enable", {})
        assert status == 200
        status, _ = _api(base, f"/api/blocklists/{blocklist_id}/delete", {})
        assert status == 200
        status, after_delete = _api(base, "/api/state")
        assert status == 200 and not after_delete["blocklists"]
        restored_zone_answer = dns.query.udp(dns.message.make_query("www.hosted.example.test", "A"), "::1", port=ipv6_runtime.port, timeout=2)
        assert restored_zone_answer.answer[0][0].address == "192.0.2.81" and restored_zone_answer.flags & dns.flags.AA
        restored_import_answer = dns.query.udp(dns.message.make_query("www.import.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert restored_import_answer.answer[0][0].address == "192.0.2.54" and restored_import_answer.flags & dns.flags.AA
        restored_zone = next(item for item in imported["state"]["zones"] if item["id"] == zone_id)
        aaaa_record = next(record for record in restored_zone["records"] if record["owner_label"] == "www" and record["type"] == "AAAA")
        status, deleted_record = _api(base, f"/api/zones/{zone_id}/records/{aaaa_record['id']}/delete", {})
        assert status == 200 and next(item for item in deleted_record["state"]["zones"] if item["id"] == zone_id)["serial"] == restored_zone["serial"] + 1
        deleted_aaaa = dns.query.udp(dns.message.make_query("www.hosted.example.test", "AAAA"), "127.0.0.1", port=runtime.port, timeout=2)
        assert deleted_aaaa.rcode() == dns.rcode.NOERROR and not deleted_aaaa.answer and deleted_aaaa.flags & dns.flags.AA
        status, _ = _api(base, "/api/config/import", {"config": {"schema_version": "unknown", "policies": [], "upstream_groups": []}})
        assert status == 400

        status, _ = _api(base, f"/api/policies/{fixed_id}/disable", {})
        assert status == 200
        disabled = dns.query.udp(dns.message.make_query("fixed.example.test", "A"), "127.0.0.1", port=listen_port, timeout=2)
        assert disabled.answer[0][0].address == "203.0.113.8"

        status, _ = _api(base, "/api/upstreams/lab-upstream/delete", {})
        assert status == 400

        status, state = _api(base, "/api/state")
        assert status == 200
        logs = state["logs"]
        assert len(logs) >= 7
        assert any(row[2] == "route.example.test" and row[5] == "默认上游" for row in logs)
        assert any(row[2] == "www.route.example.test" and row[5] == "教育网" for row in logs)
        assert any(row[2] == "balance.example.test" and row[7] == "A 轮询" for row in logs)
        assert any(row[2] == "balance-v6.example.test" and row[7] == "AAAA 轮询" for row in logs)
        assert any(row[2] == "denied.example.test" and row[4] == "REFUSED" and row[7] == "策略拦截" for row in logs)
        assert any(row[2] == "malware.example.test" and row[7] == "威胁域名拦截" for row in logs)
        assert runtime.flush_logs()
        with server.connect() as db:
            stamp = datetime.now(timezone.utc)
            old_stamp = (stamp - timedelta(hours=2)).isoformat(timespec="seconds")
            stamp = stamp.isoformat(timespec="seconds")
            db.execute(
                "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("203.0.113.250", "old-window.example.test", "A", "日志窗口测试", "192.0.2.22", "NOERROR", 1.25, old_stamp),
            )
            db.executemany(
                "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?)",
                [("192.0.2.20", f"page-test-{index:03d}.example.test", "A", "日志分页测试", "192.0.2.21", "NOERROR", 1.25, stamp) for index in range(205)],
            )
        status, analytics_1h = _api(base, "/api/analytics?hours=1")
        status_24h, analytics_24h = _api(base, "/api/analytics?hours=24")
        assert status == status_24h == 200 and analytics_1h["retained_limit"] == 2000
        assert analytics_1h["query_count"] >= 205 and analytics_24h["query_count"] >= analytics_1h["query_count"] + 1
        assert analytics_1h["domain_count"] >= 205 and analytics_24h["domain_count"] >= analytics_1h["domain_count"] + 1
        assert analytics_1h["top_clients"][0] == {"name": "192.0.2.20", "count": 205}
        assert next(item for item in analytics_1h["response_codes"] if item["name"] == "NOERROR")["count"] >= 205
        status, _ = _api(base, "/api/analytics?hours=2")
        assert status == 400
        status, log_page_1 = _api(base, "/api/logs?page=1&q=page-test-")
        assert status == 200 and log_page_1["page_size"] == 100 and log_page_1["retained_limit"] == 2000 and len(log_page_1["logs"]) == 100 and log_page_1["total"] == 205
        assert log_page_1["logs"][0][2] == "page-test-204.example.test"
        status, log_page_2 = _api(base, "/api/logs?page=2&q=page-test-")
        assert status == 200 and len(log_page_2["logs"]) == 100 and log_page_2["total"] == log_page_1["total"]
        status, log_match = _api(base, "/api/logs?q=page-test-204.example.test")
        assert status == 200 and log_match["total"] == 1 and log_match["logs"][0][2] == "page-test-204.example.test"
        with server.connect() as db:
            db.execute(
                "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("=1+1", "csv-injection.example.test", "A", "导出转义测试", "192.0.2.22", "NOERROR", 1.25, server.now_text()),
            )
        with urllib.request.urlopen(base + "/api/logs/export?q=csv-injection.example.test", timeout=3) as response:
            exported_csv = response.read().decode("utf-8-sig")
            assert response.headers.get_content_type() == "text/csv"
            assert "attachment" in response.headers.get("Content-Disposition", "")
        exported_rows = list(csv.reader(io.StringIO(exported_csv)))
        assert exported_rows[0] == ["时间", "客户端 IP", "查询名称", "类型", "响应码", "命中线路", "耗时", "处理动作"]
        assert len(exported_rows) == 2 and exported_rows[1][1] == "'=1+1"
        status, invalid_log_page = _api(base, "/api/logs?page=0")
        assert status == 400
        status, page_21 = _api(base, "/api/logs?page=21")
        assert status == 200 and page_21["page"] == 21 and page_21["retained_limit"] == 2000
        status, excessive_page = _api(base, "/api/logs?page=92233720368547760")
        assert status == 400
        saved_log_retention = server.QUERY_LOG_RETENTION_LIMIT
        saved_runtime_log_retention = runtime.query_log_retention_limit
        try:
            server.QUERY_LOG_RETENTION_LIMIT = 0
            runtime.query_log_retention_limit = 0
            status, unlimited_page = _api(base, "/api/logs?page=21")
            assert status == 200 and unlimited_page["retained_limit"] == 0
            status, unlimited_analytics = _api(base, "/api/analytics?hours=24")
            with server.connect() as db:
                actual_log_count = db.execute("SELECT COUNT(*) FROM query_logs").fetchone()[0]
            assert status == 200 and unlimited_analytics["retained_limit"] == 0
            assert unlimited_analytics["retained_scanned"] == actual_log_count
        finally:
            server.QUERY_LOG_RETENTION_LIMIT = saved_log_retention
            runtime.query_log_retention_limit = saved_runtime_log_retention

        with urllib.request.urlopen(base + "/metrics", timeout=3) as response:
            metrics = response.read().decode("utf-8")
            assert response.headers.get_content_type() == "text/plain" and "version=0.0.4" in response.headers.get("Content-Type", "")
        assert "dns_alternative_dns_up 1" in metrics
        assert 'dns_alternative_dns_transport_enabled{transport="udp"} 1' in metrics
        assert 'dns_alternative_dns_transport_enabled{transport="tcp"} 1' in metrics
        assert 'dns_alternative_dns_transport_enabled{transport="dot"} 0' in metrics
        assert f"dns_alternative_dns_queries_total {runtime.info()['query_count']}" in metrics
        assert f"dns_alternative_dns_udp_socket_receive_buffer_requested_bytes {runtime.info()['udp_receive_buffer_requested_bytes']}" in metrics
        assert f"dns_alternative_dns_udp_socket_receive_buffer_effective_bytes {runtime.info()['udp_receive_buffer_effective_bytes']}" in metrics
        assert "# TYPE dns_alternative_dns_query_duration_seconds histogram" in metrics
        assert "# TYPE dns_alternative_upstream_query_duration_seconds histogram" in metrics
        upstream_result_counters = runtime.upstream_result_counters()
        for metric, counter_name in (
            ("dns_alternative_upstream_attempts_total", "attempts"),
            ("dns_alternative_upstream_responses_total", "responses"),
            ("dns_alternative_upstream_transport_errors_total", "transport_errors"),
            ("dns_alternative_upstream_servfails_total", "servfails"),
        ):
            assert f"# TYPE {metric} counter" in metrics
            for transport in dns_runtime.DNS_UPSTREAM_QUERY_TRANSPORTS:
                line = next(item for item in metrics.splitlines() if item.startswith(f'{metric}{{transport="{transport}"}} '))
                assert int(line.rsplit(" ", 1)[1]) == upstream_result_counters[transport][counter_name]
        for transport in ("udp", "tcp", "dot", "doh"):
            assert f'dns_alternative_dns_query_duration_seconds_bucket{{transport="{transport}",le="+Inf"}}' in metrics
            assert f'dns_alternative_dns_query_duration_seconds_count{{transport="{transport}"}}' in metrics
            for metric in ("dns_alternative_dns_handler_duration_seconds", "dns_alternative_dns_worker_dispatch_wait_seconds"):
                assert f'{metric}_bucket{{transport="{transport}",le="+Inf"}}' in metrics
                assert f'{metric}_count{{transport="{transport}"}}' in metrics
        for transport in dns_runtime.DNS_UPSTREAM_QUERY_TRANSPORTS:
            assert f'dns_alternative_upstream_query_duration_seconds_bucket{{transport="{transport}",le="+Inf"}}' in metrics
            assert f'dns_alternative_upstream_query_duration_seconds_count{{transport="{transport}"}}' in metrics
        assert "# TYPE dns_alternative_dns_handler_duration_seconds histogram" in metrics
        assert "# TYPE dns_alternative_dns_worker_dispatch_wait_seconds histogram" in metrics
        udp_latency_count = next(line for line in metrics.splitlines() if line.startswith('dns_alternative_dns_query_duration_seconds_count{transport="udp"} '))
        tcp_latency_count = next(line for line in metrics.splitlines() if line.startswith('dns_alternative_dns_query_duration_seconds_count{transport="tcp"} '))
        assert int(udp_latency_count.rsplit(" ", 1)[1]) > 0
        assert int(tcp_latency_count.rsplit(" ", 1)[1]) > 0
        upstream_latency_count = next(line for line in metrics.splitlines() if line.startswith('dns_alternative_upstream_query_duration_seconds_count{transport="udp"} '))
        assert int(upstream_latency_count.rsplit(" ", 1)[1]) > 0
        for metric in ("dns_alternative_dns_handler_duration_seconds", "dns_alternative_dns_worker_dispatch_wait_seconds"):
            for transport in ("udp", "tcp"):
                line = next(item for item in metrics.splitlines() if item.startswith(f'{metric}_count{{transport="{transport}"}} '))
                assert int(line.rsplit(" ", 1)[1]) > 0
        assert f'dns_alternative_dns_worker_threads{{transport="udp"}} {dns_runtime.UDP_WORKER_COUNT}' in metrics
        assert f'dns_alternative_dns_worker_threads{{transport="tcp"}} {dns_runtime.TCP_WORKER_COUNT}' in metrics
        assert 'dns_alternative_dns_worker_threads{transport="dot"} 0' in metrics
        assert f'dns_alternative_dns_connection_capacity{{transport="tcp"}} {dns_runtime.TCP_CONNECTION_LIMIT}' in metrics
        assert 'dns_alternative_dns_connections{transport="tcp"} 0' in metrics
        assert 'dns_alternative_dns_worker_active{transport="udp"} 0' in metrics
        assert 'dns_alternative_dns_worker_queue_depth{transport="udp"} 0' in metrics
        assert f'dns_alternative_dns_worker_queue_capacity{{transport="udp"}} {dns_runtime.UDP_QUEUE_SIZE}' in metrics
        assert f'dns_alternative_dns_worker_queue_capacity{{transport="tcp"}} {dns_runtime.TCP_QUEUE_SIZE}' in metrics
        assert 'dns_alternative_dns_worker_backpressure_events_total{transport="udp"} ' in metrics
        assert 'dns_alternative_dns_worker_backpressure_wait_seconds_total{transport="tcp"} ' in metrics
        assert "dns_alternative_query_log_queue_depth 0" in metrics
        assert "dns_alternative_query_log_write_errors_total 0" in metrics
        assert "dns_alternative_query_log_dropped_total 0" in metrics
        assert 'id="overviewLogQueue"' in console_html
        assert "dns_alternative_cache_hits_total " in metrics
        assert "dns_alternative_cache_misses_total " in metrics
        assert "dns_alternative_cache_coalesced_queries_total " in metrics
        assert "dns_alternative_cache_entries " in metrics
        assert 'dns_alternative_pool_targets{state="healthy"}' in metrics
        assert "example.test" not in metrics

        overflow_target = ".".join(["t" * 60, "t" * 60, "t" * 60, "t" * 50]) + "."
        overflow_zone_name = "dname-overflow.example.test"
        status, overflow_zone_created = _api(base, "/api/zones", {"name": overflow_zone_name, "records": [{"owner": "@", "type": "DNAME", "value": overflow_target, "ttl": 30}]})
        assert status == 201
        overflow_zone_id = next(zone["id"] for zone in overflow_zone_created["state"]["zones"] if zone["name"] == overflow_zone_name)
        overflow_name_query = dns.query.udp(dns.message.make_query("x" * 63 + "." + overflow_zone_name, "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert overflow_name_query.rcode() == dns.rcode.YXDOMAIN and len(overflow_name_query.answer) == 1 and overflow_name_query.answer[0].rdtype == dns.rdatatype.DNAME
        status, _ = _api(base, f"/api/zones/{overflow_zone_id}/delete", {})
        assert status == 200

        status, preview = _api(base, "/api/preview", {})
        assert status == 200 and preview["dnsdist_lab_preview"]["complete_config"]
        lab_config = preview["dnsdist_lab_preview"]
        assert not lab_config["deployable"] and lab_config["listener"] == "127.0.0.1:5300"
        assert "default" in lab_config["backend_endpoints"] and {"lab-dot", "lab-doh"} <= lab_config["backend_endpoints"].keys()
        assert "validateCertificates=true" in lab_config["config"]
        assert any("仅允许本机回环" in warning for warning in lab_config["warnings"])
        status, deleted_zone = _api(base, f"/api/zones/{zone_id}/delete", {})
        assert status == 200 and len(deleted_zone["state"]["zones"]) == 1
        status, deleted_imported_zone = _api(base, f"/api/zones/{imported_zone_id}/delete", {})
        assert status == 200 and deleted_imported_zone["state"]["zones"] == []
        no_longer_authoritative = dns.query.udp(dns.message.make_query("alias.hosted.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=2)
        assert no_longer_authoritative.answer[0][0].address == "203.0.113.8" and not (no_longer_authoritative.flags & dns.flags.AA)
        status, concurrent_policy = _api(base, "/api/policies", {"name": "并发日志写入验证", "domain": "concurrency.example.test", "network": "127.0.0.0/8", "line": "内网", "action_type": "answer", "target": "192.0.2.73", "priority": 999, "ttl": 30})
        assert status == 201
        status, _ = _api(base, f"/api/policies/{concurrent_policy['policy']['id']}/enable", {})
        assert status == 200

        def query_concurrent_policy(_index: int) -> str:
            response = dns.query.udp(dns.message.make_query("concurrency.example.test", "A"), "127.0.0.1", port=runtime.port, timeout=3)
            return response.answer[0][0].address

        with ThreadPoolExecutor(max_workers=8) as pool:
            concurrent_answers = list(pool.map(query_concurrent_policy, range(128)))
        assert concurrent_answers == ["192.0.2.73"] * 128
        status, concurrent_state = _api(base, "/api/state")
        assert status == 200
        concurrent_logs = [row for row in concurrent_state["logs"] if row[2] == "concurrency.example.test"]
        assert len(concurrent_logs) == 128
        assert concurrent_state["dns_runtime"]["query_log_queue_depth"] == 0
        assert concurrent_state["dns_runtime"]["query_log_write_errors"] == 0
        assert concurrent_state["dns_runtime"]["udp_in_flight"] == 0
        assert concurrent_state["dns_runtime"]["udp_workers"] == dns_runtime.UDP_WORKER_COUNT
        assert concurrent_state["dns_runtime"]["udp_capacity"] == dns_runtime.UDP_WORKER_COUNT + dns_runtime.UDP_QUEUE_SIZE
        assert concurrent_state["dns_runtime"]["tcp_in_flight"] == 0
        assert concurrent_state["dns_runtime"]["tcp_workers"] == dns_runtime.TCP_WORKER_COUNT
        assert concurrent_state["dns_runtime"]["tcp_capacity"] == dns_runtime.TCP_WORKER_COUNT + dns_runtime.TCP_QUEUE_SIZE
        assert concurrent_state["dns_runtime"]["tcp_connection_capacity"] == dns_runtime.TCP_CONNECTION_LIMIT
        print(json.dumps({
            "result": "PASS",
            "runtime": f"127.0.0.1:{listen_port} UDP/TCP",
            "client_dns_over_tls_ingress": True,
            "fixed_a_udp_tcp": True,
            "ipv6_client_policy_udp_tcp": True,
            "ipv6_fixed_aaaa_policy": True,
            "dualstack_listener_ipv4_mapped_policy": True,
            "ipv4_mapped_v6_cidr_matching": True,
            "ipv6_upstream_forward": True,
            "authoritative_zone_a_aaaa_soa": True,
            "authoritative_multi_rdata_response_cache": True,
            "authoritative_cache_bounded_fifo_eviction": True,
            "query_config_warmed_and_retained_until_invalidated": True,
            "authoritative_zone_soa_settings_edit_and_timers": True,
            "authoritative_zone_record_edit_and_serial": True,
            "authoritative_dname_redirection_and_yxdomain": True,
            "authoritative_zone_axfr_acl": True,
            "authoritative_zone_tsig_multiframe_axfr_ixfr": True,
            "authoritative_subzone_referrals_and_glue": True,
            "authoritative_wildcard_and_empty_nonterminal": True,
            "authoritative_cname_and_negative_answers": True,
            "authoritative_caa_ptr_srv_svcb_https": True,
            "client_policy_overrides_zone_data": True,
            "authoritative_zone_enable_disable": True,
            "authoritative_zone_backup_restore": True,
            "authoritative_zone_record_delete_serial": True,
            "authoritative_zone_delete_falls_back": True,
            "suffix_forward": True,
            "suffix_root_uses_default": True,
            "default_forward_tcp": True,
            "tcp_persistent_connection_two_queries": True,
            "policy_a_multi_address_round_robin": True,
            "policy_aaaa_multi_address_round_robin": True,
            "ipv6_target_health_check": True,
            "tcp_health_check_removes_failed_pool_targets": True,
            "tcp_health_all_failed_falls_back_to_upstream": True,
            "http_health_check_uses_get_path_and_2xx_status": True,
            "http_non_2xx_marks_target_unhealthy": True,
            "prometheus_metrics_endpoint": True,
            "prometheus_query_latency_histogram_by_transport": True,
            "udp_bounded_worker_pool_and_saturation_backpressure": True,
            "bounded_tcp_server_helper_worker_pool_and_backpressure": True,
            "bounded_tcp_server_helper_stops_idle_sessions_cleanly": True,
            "dns_tcp_dot_worker_count_override_and_validation": True,
            "dns_tcp_dot_frame_read_timeout_and_persistent_query": True,
            "tcp_and_dot_idle_connections_do_not_reserve_query_workers": True,
            "dns_worker_backpressure_metrics": True,
            "management_api_optional_password_auth": True,
            "management_api_session_logout_and_secure_cookie": True,
            "management_api_origin_and_remote_host_controls": True,
            "cluster_page_discloses_single_node_scope": True,
            "recursion_acl_refuses_public_clients": True,
            "recursion_acl_preserves_public_authoritative_answers": True,
            "doh_get_post_and_forwarded_client_acl": True,
            "upstream_connectivity_test_is_authenticated_and_read_only": True,
            "upstream_egress_line_mapping_survives_policy_and_config_snapshots": True,
            "upstream_source_ip_binding_udp_tcp_dot_doh_and_backup_restore": True,
            "upstream_dns_over_tls_uses_verified_hostname": True,
            "upstream_dns_over_https_uses_verified_endpoint_and_cache": True,
            "dnssec_ad_trust_requires_authenticated_upstream_and_client_opt_in": True,
            "upstream_positive_cache_serves_hits": True,
            "upstream_cache_ttl_decrements": True,
            "upstream_cache_expiration_and_query_id_isolation": True,
            "upstream_cache_key_semantics_and_dnssec_isolation": True,
            "upstream_cache_server_identity_precomputed": True,
            "upstream_nxdomain_negative_cache_uses_soa_ttl": True,
            "upstream_nodata_negative_cache_uses_soa_ttl": True,
            "upstream_negative_without_soa_is_not_cached": True,
            "upstream_cache_bypasses_tsig_and_edns_options": True,
            "upstream_cache_manual_clear_auth_audit_and_metrics": True,
            "concurrent_cache_miss_coalescing_udp_tcp": (
                cacheable_coalescing_upstream_requests == 1
                and cache_coalesced_queries > 0
                and uncached_coalescing_upstream_requests == 1
                and uncached_followup_requests == 2
            ),
            "policy_domain_block_nxdomain_refused": True,
            "local_blocklist_preview_import_idna_hosts_suffix_matching_and_dnsdist_export": True,
            "blocklist_client_cidr_and_priority_exception": True,
            "blocklist_exact_mode_replace_enable_disable_delete": True,
            "blocklist_backup_restore_and_legacy_config_compatibility": True,
            "aaaa_falls_back": True,
            "policy_toggle_updates_runtime": True,
            "policy_edit_and_rollback": True,
            "weekly_policy_schedule_and_fallback": True,
            "policy_matching_skips_clock_without_temporal_rules": True,
            "dnsdist_preview_excludes_scheduled_policies": True,
            "overnight_policy_schedule_boundaries": True,
            "policy_schedule_backup_restore": True,
            "policy_expiry_runtime_preview_apply_edit_and_backup_restore": True,
            "query_log_search_pagination": True,
            "query_log_configurable_retention_and_unlimited_mode": True,
            "query_log_queue_overflow_drops_without_blocking_dns": True,
            "query_log_streamed_csv_export_and_formula_safety": True,
            "query_analytics_windows_top_domains_clients_and_response_codes": True,
            "parallel_dns_queries_write_logs_without_lock_errors": True,
            "runtime_log_timestamp_second_cache_preserves_local_iso_time": True,
            "empty_authoritative_zone_matching_fast_path": True,
            "asynchronous_query_logs_flush_before_state_read": True,
            "live_dashboard_and_paginated_logs_do_not_wait_for_log_writer": True,
            "query_log_batch_deadline_race_uses_nonnegative_timeout": True,
            "upstream_server_failures_use_cooldown_and_recover": True,
            "known_fast_udp_upstream_uses_bounded_first_failure_timeout": True,
            "failed_udp_upstream_recovery_probe_has_short_timeout": True,
            "upstream_priority_mode_preserves_config_order_and_fails_over": True,
            "upstream_latency_mode_prefers_recent_success_before_unobserved": True,
            "upstream_fastest_first_keeps_recovery_probes_as_fallback": True,
            "upstream_servfail_tries_alternate_servers": True,
            "upstream_observability_tracks_real_forwarding_and_is_bounded": True,
            "upstream_latency_history_is_bounded_and_aggregated": True,
            "pending_apply_and_rollback": True,
            "config_backup_restore": True,
            "fresh_database_has_no_demo_policy": True,
            "legacy_demo_policy_migration": True,
            "legacy_zone_transfer_acl_migration": True,
            "healthcheck_reports_runtime_failure": True,
            "referenced_group_delete_blocked": True,
            "query_logs": len(logs),
            "dnsdist_preview": preview["dnsdist_lab_preview"]["complete_config"],
            "proxy_protocol_v2_ipv4_ipv6_udp_tcp_and_loopback_guard": True,
            "ordinary_tcp_queries_skip_transfer_tsig_lookup": True,
            "tcp_listener_backlog": dns_runtime._TCPServer.request_queue_size,
        }, ensure_ascii=False))
    finally:
        http.shutdown()
        http.server_close()
        if ipv6_runtime:
            ipv6_runtime.stop()
        if dualstack_runtime:
            dualstack_runtime.stop()
        if health_tcp:
            health_tcp.shutdown()
            health_tcp.server_close()
        if health_tcp6:
            health_tcp6.shutdown()
            health_tcp6.server_close()
        if health_http:
            health_http.shutdown()
            health_http.server_close()
        runtime.stop()
        server.RUNTIME = None
        mock_udp.shutdown()
        mock_udp.server_close()
        mock_ipv6.shutdown()
        mock_ipv6.server_close()
        TEMP.cleanup()


if __name__ == "__main__":
    main()
