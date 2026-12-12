"""Validate the generated dnsdist config and exercise its local DNS paths."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset

from dnsdist_compiler import compile_lab_config


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        wire, sock = self.request
        sock.sendto(_response(wire, self.server.answer), self.client_address)


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        prefix = self.rfile.read(2)
        if len(prefix) != 2:
            return
        length = struct.unpack("!H", prefix)[0]
        wire = self.rfile.read(length)
        if len(wire) == length:
            response = _response(wire, self.server.answer)
            self.wfile.write(struct.pack("!H", len(response)) + response)


class _UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def _response(wire: bytes, address: str) -> bytes:
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query, recursion_available=True)
    if query.question and query.question[0].rdtype == dns.rdatatype.A:
        response.answer.append(dns.rrset.from_text(query.question[0].name, 30, "IN", "A", address))
    return response.to_wire()


def _reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            udp.bind(("127.0.0.1", port))
            return port


def _artifact() -> dict:
    return {
        "schema_version": "dns-policy/v1",
        "policies": [
            {
                "id": 1,
                "name": "engine-smoke-fixed-a",
                "status": "启用",
                "priority": 100,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "fixed.test", "domain_mode": "exact"},
                "decision": {"type": "return_a", "address": "192.0.2.55"},
                "ttl_seconds": 60,
            },
            {
                "id": 2,
                "name": "engine-smoke-pool",
                "status": "启用",
                "priority": 90,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "forward.test", "domain_mode": "suffix"},
                "decision": {"type": "forward_group", "group": "smoke-pool"},
                "ttl_seconds": 60,
            },
            {
                "id": 4,
                "name": "engine-smoke-block",
                "status": "启用",
                "priority": 110,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "blocked.test", "domain_mode": "exact"},
                "decision": {"type": "block_nxdomain"},
                "ttl_seconds": 60,
            },
            {
                "id": 5,
                "name": "engine-smoke-a-pool",
                "status": "启用",
                "priority": 105,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "balanced.test", "domain_mode": "exact"},
                "decision": {"type": "return_a_pool", "addresses": ["192.0.2.61", "192.0.2.62"]},
                "ttl_seconds": 60,
            },
            {
                "id": 6,
                "name": "engine-smoke-fixed-aaaa",
                "status": "启用",
                "priority": 106,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "fixed-v6.test", "domain_mode": "exact"},
                "decision": {"type": "return_aaaa", "address": "2001:db8::61"},
                "ttl_seconds": 60,
            },
            {
                "id": 7,
                "name": "engine-smoke-aaaa-pool",
                "status": "启用",
                "priority": 104,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "balanced-v6.test", "domain_mode": "exact"},
                "decision": {"type": "return_aaaa_pool", "addresses": ["2001:db8::71", "2001:db8::72"]},
                "ttl_seconds": 60,
            },
            {
                "id": 8,
                "name": "engine-smoke-threat-feed",
                "status": "启用",
                "priority": 100,
                "match": {"client_cidrs": ["127.0.0.1/32", "::1/128"], "domain": "threat-feed.test", "domain_mode": "suffix_inclusive"},
                "decision": {"type": "block_nxdomain"},
                "ttl_seconds": 30,
            },
            {
                "id": 9,
                "name": "engine-smoke-explicit-default-group",
                "status": "启用",
                "priority": 85,
                "match": {"client_cidr": "127.0.0.1/32", "domain": "explicit-default.test", "domain_mode": "exact"},
                "decision": {"type": "forward_group", "group": "smoke-default"},
                "ttl_seconds": 60,
            },
            {
                "id": 10,
                "name": "engine-smoke-client-specific-policy",
                "status": "启用",
                "priority": 120,
                "match": {"client_cidr": "127.0.0.2/32", "domain": "source-policy.test", "domain_mode": "exact"},
                "decision": {"type": "return_a", "address": "192.0.2.57"},
                "ttl_seconds": 60,
            },
            {
                "id": 3,
                "name": "engine-smoke-ipv6-cidr",
                "status": "启用",
                "priority": 80,
                "match": {"client_cidr": "::1/128", "domain": "ipv6.test", "domain_mode": "exact"},
                "decision": {"type": "return_a", "address": "192.0.2.56"},
                "ttl_seconds": 60,
            },
        ],
    }


def _addresses(response: dns.message.Message, rdtype: int) -> list[str]:
    return [rdata.address for rrset in response.answer for rdata in rrset if rrset.rdtype == rdtype]


def _query(name: str, port: int, tcp: bool, rdtype: int = dns.rdatatype.A, source: str | None = None) -> list[str]:
    query = dns.message.make_query(name, rdtype)
    if tcp:
        response = dns.query.tcp(query, "127.0.0.1", port=port, timeout=2, source=source)
    else:
        response = dns.query.udp(query, "127.0.0.1", port=port, timeout=2, source=source)
    return _addresses(response, rdtype)


def _start_upstream(port: int, answer: str) -> tuple[list[object], list[threading.Thread]]:
    udp = _UDPServer(("127.0.0.1", port), _UDPHandler)
    tcp = _TCPServer(("127.0.0.1", port), _TCPHandler)
    udp.answer = answer
    tcp.answer = answer
    threads = [
        threading.Thread(target=udp.serve_forever, daemon=True),
        threading.Thread(target=tcp.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()
    return [udp, tcp], threads


def _start_recursor(binary: str, work_dir: Path, name: str, port: int, answer_name: str, answer: str, extra_answer_names: tuple[str, ...] = ()) -> tuple[subprocess.Popen, Path]:
    config_dir = work_dir / name
    config_dir.mkdir()
    zone_path = config_dir / "test.zone"
    owners = {value.removesuffix(".test") for value in (answer_name, *extra_answer_names)}
    zone_path.write_text(
        "$ORIGIN test.\n"
        "$TTL 60\n"
        "@ IN SOA ns.test. hostmaster.test. 1 3600 600 86400 60\n"
        "@ IN NS ns.test.\n"
        "ns IN A 192.0.2.53\n"
        "health IN A 192.0.2.44\n"
        "".join(f"{owner} IN A {answer}\n" for owner in sorted(owners)),
        encoding="utf-8",
    )
    (config_dir / "recursor.yml").write_text(
        "incoming:\n"
        "  listen:\n"
        f'    - "127.0.0.1:{port}"\n'
        "  allow_from:\n"
        '    - "127.0.0.0/8"\n'
        "recursor:\n"
        f'  socket_dir: "{config_dir}"\n'
        "  auth_zones:\n"
        '    - zone: "test."\n'
        f'      file: "{zone_path}"\n',
        encoding="utf-8",
    )
    check = subprocess.run(
        [binary, f"--config-dir={config_dir}", "--config=check"],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if check.returncode:
        raise RuntimeError(f"pdns_recursor config check failed for {name}:\n{check.stdout}{check.stderr}")
    log_path = config_dir / "recursor.log"
    log_file = log_path.open("w", encoding="utf-8")
    try:
        process = subprocess.Popen(
            [binary, f"--config-dir={config_dir}"],
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
    finally:
        log_file.close()
    return process, log_path


def _wait_for_answer(process: subprocess.Popen, log_path: Path, name: str, port: int, expected: str, label: str) -> None:
    deadline = time.monotonic() + 10
    while True:
        if process.poll() is not None:
            raise RuntimeError(f"{label} exited during startup:\n{log_path.read_text(encoding='utf-8')}")
        try:
            if _query(name, port, False) == [expected]:
                return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{label} did not become ready:\n{log_path.read_text(encoding='utf-8')}")
        time.sleep(0.1)


def _stop_process(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _server_state(binary: str, client_config: Path, name: str) -> str | None:
    result = subprocess.run(
        [binary, "--config", str(client_config), "--client", "--execute", "showServers()"],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if result.returncode:
        raise RuntimeError(f"dnsdist console command failed:\n{result.stdout}{result.stderr}")
    for line in result.stdout.splitlines():
        if name in line:
            states = re.findall(r"(?<![A-Za-z])(UP|DOWN|up|down)(?![A-Za-z])", line)
            if states:
                return states[-1].lower()
    return None


def _wait_for_server_state(binary: str, client_config: Path, name: str, expected: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if _server_state(binary, client_config, name) == expected:
            return
        time.sleep(0.2)
    raise TimeoutError(f"dnsdist backend {name} did not become {expected}")


def _wait_for_query(name: str, port: int, expected: str, tcp: bool = False) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if _query(name, port, tcp) == [expected]:
                return
        except Exception:
            pass
        time.sleep(0.1)
    transport = "TCP" if tcp else "UDP"
    raise TimeoutError(f"dnsdist {transport} query {name} did not return {expected}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dnsdist", default="dnsdist", help="Path to the dnsdist executable")
    parser.add_argument("--recursor", help="Optionally use real pdns_recursor upstreams instead of mock servers")
    args = parser.parse_args()

    transport_groups = [
        {"name": "smoke-default", "servers": [{"address": "127.0.0.1", "port": 5399}], "transport": "udp", "source_address": "127.0.0.1", "is_default": True},
        {"name": "smoke-pool", "servers": [{"address": "127.0.0.1", "port": 5301}], "transport": "udp", "source_address": "127.0.0.1", "is_default": False},
        {"name": "smoke-ipv6", "servers": [{"address": "::1", "port": 5302}], "transport": "udp", "source_address": "::1", "is_default": False},
        {"name": "smoke-dot", "servers": [{"address": "192.0.2.53", "port": 853}], "transport": "tls", "tls_server_name": "dns.example.test", "source_address": "127.0.0.1", "is_default": False},
        {"name": "smoke-doh", "servers": [{"address": "https://dns.example.test:8443/custom", "port": 8443, "bootstrap_address": "192.0.2.53"}], "transport": "doh", "source_address": "127.0.0.1", "is_default": False},
    ]
    transport_preview = compile_lab_config(_artifact(), transport_groups)
    if transport_preview["config"].count('source="127.0.0.1"') != len(transport_groups) - 1 or transport_preview["config"].count('source="::1"') != 1:
        raise RuntimeError("dnsdist config did not preserve source_address for every backend transport")
    for invalid_source in ("not-an-ip", "2001:db8::1"):
        invalid_groups = [dict(group) for group in transport_groups]
        invalid_groups[0]["source_address"] = invalid_source
        try:
            compile_lab_config(_artifact(), invalid_groups)
        except ValueError:
            continue
        raise RuntimeError(f"dnsdist compiler accepted invalid source address {invalid_source!r}")
    with tempfile.TemporaryDirectory(prefix="dnsdist-transport-check-") as temp_dir:
        config_path = Path(temp_dir) / "dnsdist.conf"
        config_path.write_text(transport_preview["config"], encoding="utf-8")
        check = subprocess.run(
            [args.dnsdist, "--check-config", "--config", str(config_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if check.returncode:
            raise RuntimeError(f"dnsdist UDP/DoT/DoH backend config check failed:\n{check.stdout}{check.stderr}")
    print("dnsdist configured UDP/DoT/DoH backends and source-address validation: PASS")

    result = compile_lab_config(_artifact(), [
        {"name": "smoke-default", "servers": [{"address": "127.0.0.1", "port": 5399}], "transport": "udp", "source_address": "127.0.0.1", "is_default": True},
        {"name": "smoke-pool", "servers": [{"address": "127.0.0.1", "port": 5301}], "transport": "udp", "source_address": "127.0.0.1", "is_default": False},
    ])
    template_ports: dict[str, int] = {}
    for old_port in ("5300", "5399", "5301"):
        port = _reserve_port()
        while port in template_ports.values():
            port = _reserve_port()
        template_ports[old_port] = port
    config = result["config"]
    for old_port, new_port in template_ports.items():
        config = config.replace(f"127.0.0.1:{old_port}", f"127.0.0.1:{new_port}")
    used_ports = set(template_ports.values())
    extra_ports: dict[str, int] = {}
    for name in ("failed_backend", "console"):
        port = _reserve_port()
        while port in used_ports:
            port = _reserve_port()
        extra_ports[name] = port
        used_ports.add(port)

    default_entry = f'local dns_alternative_default_backend_1 = newServer({{address="127.0.0.1:{template_ports["5399"]}", source="127.0.0.1"}})'
    pool_entry = f'newServer({{address="127.0.0.1:{template_ports["5301"]}", pool="smoke-pool", source="127.0.0.1"}})'
    default_server = f'local dns_alternative_default_backend_1 = newServer({{address="127.0.0.1:{template_ports["5399"]}", source="127.0.0.1", name="smoke-default", checkName="health.test.", checkType="A", checkInterval=1, checkTimeout=500}})'
    pool_server = f'newServer({{address="127.0.0.1:{template_ports["5301"]}", pool="smoke-pool", source="127.0.0.1", name="smoke-good", checkName="health.test.", checkType="A", checkInterval=1, checkTimeout=500}})'
    if default_entry not in config or pool_entry not in config:
        raise RuntimeError("dnsdist test config did not contain the expected backend declarations")
    config = config.replace(default_entry, default_server, 1).replace(pool_entry, pool_server, 1)
    config += (
        f'\nnewServer({{address="127.0.0.1:{extra_ports["failed_backend"]}", pool="smoke-pool", name="smoke-failed", '
        'checkName="health.test.", checkType="A", checkInterval=1, checkTimeout=500})\n'
    )
    console_key = base64.b64encode(os.urandom(32)).decode("ascii")
    console_address = f'127.0.0.1:{extra_ports["console"]}'
    config += f"\nsetKey({json.dumps(console_key)})\ncontrolSocket({json.dumps(console_address)})\n"

    with tempfile.TemporaryDirectory(prefix="dnsdist-engine-verify-") as temp_dir:
        config_path = Path(temp_dir) / "dnsdist.conf"
        console_config_path = Path(temp_dir) / "dnsdist-console.conf"
        log_path = Path(temp_dir) / "dnsdist.log"
        query_log_path = Path(temp_dir) / "query.log"
        response_log_path = Path(temp_dir) / "response.log"
        cache_hit_log_path = Path(temp_dir) / "cache-hit.log"
        self_answer_log_path = Path(temp_dir) / "self-answer.log"
        policy_marker = "-- Generated policy fragment for dnsdist; review before loading."
        query_log_rule = f'addAction(AllRule(), LogAction({json.dumps(str(query_log_path))}, false, true, false, true, true))\n'
        if policy_marker not in config:
            raise RuntimeError("dnsdist config did not contain the policy insertion point for query logging")
        config = config.replace(policy_marker, query_log_rule + policy_marker, 1)
        config += (
            f'\nlocal dns_alternative_packet_cache = newPacketCache(1000)\n'
            f'getPool(""):setCache(dns_alternative_packet_cache)\n'
            f'addResponseAction(AllRule(), LogResponseAction({json.dumps(str(response_log_path))}, true, false, true, true))\n'
            f'addCacheHitResponseAction(AllRule(), LogResponseAction({json.dumps(str(cache_hit_log_path))}, true, false, true, true))\n'
            f'addSelfAnsweredResponseAction(AllRule(), LogResponseAction({json.dumps(str(self_answer_log_path))}, true, false, true, true))\n'
        )
        config_path.write_text(config, encoding="utf-8")
        console_config_path.write_text(
            f"setKey({json.dumps(console_key)})\ncontrolSocket({json.dumps(console_address)})\n",
            encoding="utf-8",
        )

        check = subprocess.run(
            [args.dnsdist, "--check-config", "--config", str(config_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if check.returncode:
            raise RuntimeError(f"dnsdist --check-config failed:\n{check.stdout}{check.stderr}")

        version = subprocess.run([args.dnsdist, "--version"], check=True, capture_output=True, text=True, timeout=10)
        print(version.stdout.strip())
        print("dnsdist generated config syntax: PASS")

        upstreams: list[object] = []
        recursors: list[tuple[subprocess.Popen, Path]] = []
        dnsdist_process: subprocess.Popen | None = None
        try:
            backends = {name: addresses[0] for name, addresses in result["backend_endpoints"].items()}
            if args.recursor:
                for name, qname, answer, extra_names in (
                    ("smoke-pool", "api.forward.test", "203.0.113.11", ()),
                    ("default", "fallback.test", "203.0.113.99", ("explicit-default.test", "source-policy.test", "cache-log.test")),
                ):
                    original_port = backends[name].rsplit(":", 1)[1]
                    port = template_ports[original_port]
                    process, recursor_log = _start_recursor(args.recursor, Path(temp_dir), f"recursor-{name}", port, qname, answer, extra_names)
                    recursors.append((process, recursor_log))
                    _wait_for_answer(process, recursor_log, qname, port, answer, f"pdns_recursor {name}")
                recursor_version = subprocess.run([args.recursor, "--version"], check=True, capture_output=True, text=True, timeout=10)
                print(recursor_version.stdout.splitlines()[0])
            else:
                for name, address in backends.items():
                    answer = "203.0.113.11" if name == "smoke-pool" else "203.0.113.99"
                    port = template_ports[address.rsplit(":", 1)[1]]
                    servers, _ = _start_upstream(port, answer)
                    upstreams.extend(servers)

            with log_path.open("w", encoding="utf-8") as log_file:
                dnsdist_process = subprocess.Popen(
                    [args.dnsdist, "--supervised", "--disable-syslog", "--config", str(config_path)],
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )

            listener_port = template_ports["5300"]
            _wait_for_answer(dnsdist_process, log_path, "fixed.test", listener_port, "192.0.2.55", "dnsdist")
            _wait_for_server_state(args.dnsdist, console_config_path, "smoke-failed", "down")
            cases = [
                ("fixed.test", "192.0.2.55"),
                ("api.forward.test", "203.0.113.11"),
                ("fallback.test", "203.0.113.99"),
                ("explicit-default.test", "203.0.113.99"),
            ]
            for tcp in (False, True):
                for name, expected in cases:
                    actual = _query(name, listener_port, tcp)
                    if actual != [expected]:
                        transport = "TCP" if tcp else "UDP"
                        raise AssertionError(f"{transport} {name}: expected {expected}, got {actual}")
                query = dns.message.make_query("blocked.test", dns.rdatatype.A)
                response = dns.query.tcp(query, "127.0.0.1", port=listener_port, timeout=2) if tcp else dns.query.udp(query, "127.0.0.1", port=listener_port, timeout=2)
                if response.rcode() != dns.rcode.NXDOMAIN:
                    transport = "TCP" if tcp else "UDP"
                    raise AssertionError(f"{transport} block rule expected NXDOMAIN, got {dns.rcode.to_text(response.rcode())}")
                for name in ("threat-feed.test", "child.threat-feed.test"):
                    threat_query = dns.message.make_query(name, dns.rdatatype.A)
                    threat_response = dns.query.tcp(threat_query, "127.0.0.1", port=listener_port, timeout=2) if tcp else dns.query.udp(threat_query, "127.0.0.1", port=listener_port, timeout=2)
                    if threat_response.rcode() != dns.rcode.NXDOMAIN:
                        transport = "TCP" if tcp else "UDP"
                        raise AssertionError(f"{transport} threat-feed {name} expected NXDOMAIN, got {dns.rcode.to_text(threat_response.rcode())}")
                balanced = _query("balanced.test", listener_port, tcp)
                if set(balanced) != {"192.0.2.61", "192.0.2.62"}:
                    transport = "TCP" if tcp else "UDP"
                    raise AssertionError(f"{transport} A pool returned unexpected targets: {balanced}")
                fixed_aaaa = _query("fixed-v6.test", listener_port, tcp, dns.rdatatype.AAAA)
                if fixed_aaaa != ["2001:db8::61"]:
                    transport = "TCP" if tcp else "UDP"
                    raise AssertionError(f"{transport} AAAA policy returned unexpected targets: {fixed_aaaa}")
                balanced_aaaa = _query("balanced-v6.test", listener_port, tcp, dns.rdatatype.AAAA)
                if set(balanced_aaaa) != {"2001:db8::71", "2001:db8::72"}:
                    transport = "TCP" if tcp else "UDP"
                    raise AssertionError(f"{transport} AAAA pool returned unexpected targets: {balanced_aaaa}")

            if _query("source-policy.test", listener_port, False, source="127.0.0.1") != ["203.0.113.99"]:
                raise AssertionError("default client did not receive the default-upstream answer")
            if _query("source-policy.test", listener_port, False, source="127.0.0.2") != ["192.0.2.57"]:
                raise AssertionError("client-specific dnsdist policy did not match the actual source address")
            if _query("cache-log.test", listener_port, False, source="127.0.0.2") != ["203.0.113.99"]:
                raise AssertionError("cache logging miss query returned an unexpected answer")
            if _query("cache-log.test", listener_port, False, source="127.0.0.2") != ["203.0.113.99"]:
                raise AssertionError("cache logging hit query returned an unexpected answer")

            def _wait_for_log_records(path: Path, qname: str, count: int) -> str:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if path.exists():
                        contents = path.read_text(encoding="utf-8", errors="replace")
                        if contents.count(qname) >= count:
                            return contents
                    time.sleep(0.05)
                contents = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
                raise AssertionError(f"dnsdist log {path.name} has fewer than {count} records for {qname}:\n{contents}")

            query_records = _wait_for_log_records(query_log_path, "cache-log.test", 2)
            source_policy_records = _wait_for_log_records(query_log_path, "source-policy.test", 2)
            _wait_for_log_records(response_log_path, "cache-log.test", 1)
            cache_hit_records = _wait_for_log_records(cache_hit_log_path, "cache-log.test", 1)
            self_answer_records = _wait_for_log_records(self_answer_log_path, "source-policy.test", 1)
            cache_query_lines = [line for line in query_records.splitlines() if "cache-log.test" in line]
            source_policy_lines = [line for line in source_policy_records.splitlines() if "source-policy.test" in line]
            if len(cache_query_lines) != 2 or any("127.0.0.2" not in line for line in cache_query_lines):
                raise AssertionError(f"query logging did not retain each request and its actual client address:\n{query_records}")
            if len(source_policy_lines) != 2 or not any("127.0.0.1" in line for line in source_policy_lines) or not any("127.0.0.2" in line for line in source_policy_lines):
                raise AssertionError(f"query logs did not preserve both client source addresses:\n{source_policy_records}")
            if cache_hit_records.count("cache-log.test") != 1:
                raise AssertionError(f"cache-hit response was not logged exactly once:\n{cache_hit_records}")
            if self_answer_records.count("source-policy.test") != 1:
                raise AssertionError(f"self-answered policy response was not logged exactly once:\n{self_answer_records}")
            print("dnsdist query and response logs (cache miss/hit, self-answer, client source policy): PASS")
            backend_type = "real Recursor" if args.recursor else "mock upstream"
            print(f"dnsdist runtime smoke ({backend_type}; fixed A/AAAA, A/AAAA address pools, named pool, default pool, block rules including suffix apex; UDP/TCP): PASS")

            if args.recursor:
                recovery, recovery_log = _start_recursor(
                    args.recursor,
                    Path(temp_dir),
                    "recursor-recovered",
                    extra_ports["failed_backend"],
                    "api.forward.test",
                    "203.0.113.12",
                )
                recursors.append((recovery, recovery_log))
                _wait_for_answer(
                    recovery,
                    recovery_log,
                    "api.forward.test",
                    extra_ports["failed_backend"],
                    "203.0.113.12",
                    "pdns_recursor recovery",
                )
            else:
                servers, _ = _start_upstream(extra_ports["failed_backend"], "203.0.113.12")
                upstreams.extend(servers)

            _wait_for_server_state(args.dnsdist, console_config_path, "smoke-failed", "up")
            _wait_for_query("api.forward.test", listener_port, "203.0.113.12")
            tcp_answer = _query("api.forward.test", listener_port, True)
            if tcp_answer not in (["203.0.113.11"], ["203.0.113.12"]):
                raise AssertionError(f"TCP api.forward.test returned unexpected pool answer: {tcp_answer}")
            print("dnsdist backend health failure, failover, and recovery (UDP/TCP): PASS")
        finally:
            if dnsdist_process is not None:
                _stop_process(dnsdist_process)
            for upstream in upstreams:
                upstream.shutdown()
                upstream.server_close()
            for process, _ in recursors:
                _stop_process(process)


if __name__ == "__main__":
    main()
