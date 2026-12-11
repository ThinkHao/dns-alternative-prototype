"""Verify that dnsdist forwards original client addresses to the Python DNS runtime."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import dns.message
import dns.rdatatype
import dns.rrset

from dns_runtime import DnsRuntime, PROXY_V2_SIGNATURE
import server


def _proxy_header(source_ip: str, destination_ip: str, destination_port: int, protocol: int) -> bytes:
    source = ipaddress.ip_address(source_ip)
    destination = ipaddress.ip_address(destination_ip)
    if source.version != destination.version:
        raise ValueError("PROXY v2 source and destination families must match")
    family = 0x1 if source.version == 4 else 0x2
    addresses = source.packed + destination.packed + struct.pack("!HH", 53000, destination_port)
    return PROXY_V2_SIGNATURE + b"\x21" + bytes([(family << 4) | protocol]) + struct.pack("!H", len(addresses)) + addresses


def _free_dns_port() -> int:
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        tcp.bind(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        udp.bind(("127.0.0.1", port))
        return port
    finally:
        tcp.close()
        udp.close()


def _read_exactly(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise RuntimeError("DNSDist closed the TCP test connection early")
        result.extend(chunk)
    return bytes(result)


def _query(port: int, protocol: int, name: str) -> tuple[str, str]:
    wire = dns.message.make_query(name, dns.rdatatype.A).to_wire()
    if protocol == 0x2:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            client.sendto(_proxy_header("198.51.100.42", "127.0.0.1", port, protocol) + wire, ("127.0.0.1", port))
            response_wire, _address = client.recvfrom(65_535)
    else:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            client.settimeout(2)
            client.sendall(_proxy_header("198.51.100.42", "127.0.0.1", port, protocol) + struct.pack("!H", len(wire)) + wire)
            response_length = struct.unpack("!H", _read_exactly(client, 2))[0]
            response_wire = _read_exactly(client, response_length)
    response = dns.message.from_wire(response_wire)
    answers = [record.address for rrset in response.answer for record in rrset if rrset.rdtype == dns.rdatatype.A]
    if answers != ["192.0.2.42"]:
        raise RuntimeError(f"expected the backend to apply client 198.51.100.42 policy, got {answers}")
    return name, answers[0]


def _run(binary: str) -> None:
    clients: list[tuple[str, str]] = []
    with tempfile.NamedTemporaryFile(prefix="dnsdist-proxy-verify-", suffix=".sqlite3", delete=False) as db_file:
        db_path = Path(db_file.name)
    original_db_path = server.DB_PATH
    try:
        server.DB_PATH = db_path
        server.init_db()
    finally:
        server.DB_PATH = original_db_path
    backend = DnsRuntime(db_path, "127.0.0.1", 0, proxy_protocol=True)

    def answer(wire: bytes, client_ip: str, transport: str = "udp") -> bytes:
        request = dns.message.from_wire(wire)
        response = dns.message.make_response(request)
        if request.question:
            client = (client_ip, request.question[0].name.to_text())
            if client not in clients:
                clients.append(client)
        if request.question and request.question[0].rdtype == dns.rdatatype.A and client_ip == "198.51.100.42":
            response.answer.append(dns.rrset.from_text(request.question[0].name, 30, "IN", "A", "192.0.2.42"))
        return response.to_wire()

    backend.answer = answer
    backend.authoritative_transfer = lambda _wire, _client_ip: None
    backend._health_loop = lambda: backend._health_stop.wait()
    backend.start()
    dnsdist = None
    try:
        port = _free_dns_port()
        with tempfile.TemporaryDirectory(prefix="dnsdist-proxy-verify-") as directory:
            root = Path(directory)
            config = root / "dnsdist.conf"
            log_path = root / "dnsdist.log"
            config.write_text(
                "\n".join((
                    f'setLocal("127.0.0.1:{port}")',
                    'setACL({"127.0.0.0/8", "::1/128"})',
                    'setProxyProtocolACL({"127.0.0.1/32"})',
                    'setVerboseHealthChecks(true)',
                    f'newServer({{address="127.0.0.1:{backend.port}", useProxyProtocol=true, healthCheckMode="auto", checkInterval=1, checkTimeout=1}})',
                    "",
                )),
                encoding="utf-8",
            )
            checked = subprocess.run([binary, "--check-config", "--config", str(config)], capture_output=True, text=True, timeout=20, check=False)
            if checked.returncode:
                raise RuntimeError(checked.stderr or checked.stdout or "dnsdist --check-config failed")
            with log_path.open("w", encoding="utf-8") as log_file:
                dnsdist = subprocess.Popen([binary, "--supervised", "--disable-syslog", "--config", str(config)], stdout=log_file, stderr=subprocess.STDOUT)

            deadline = time.monotonic() + 20
            for protocol, name in ((0x2, "proxy-v2-udp.test."), (0x1, "proxy-v2-tcp.test.")):
                while True:
                    if dnsdist.poll() is not None:
                        raise RuntimeError(log_path.read_text(encoding="utf-8"))
                    try:
                        _query(port, protocol, name)
                        break
                    except (OSError, RuntimeError):
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"dnsdist PROXY v2 integration timed out; backend saw {clients}:\n{log_path.read_text(encoding='utf-8')}")
                        time.sleep(0.1)

            expected_clients = {("198.51.100.42", "proxy-v2-udp.test."), ("198.51.100.42", "proxy-v2-tcp.test.")}
            proxied_clients = {client for client in clients if client[1].startswith("proxy-v2-")}
            if proxied_clients != expected_clients:
                raise AssertionError(f"Python backend saw unexpected clients: {clients}")
            health_deadline = time.monotonic() + 4
            while not any(client[0] == "127.0.0.1" and client[1] == "a.root-servers.net." for client in clients):
                if time.monotonic() >= health_deadline:
                    raise AssertionError(f"dnsdist did not complete a direct loopback health check: {clients}")
                time.sleep(0.1)
    finally:
        if dnsdist is not None and dnsdist.poll() is None:
            dnsdist.terminate()
            try:
                dnsdist.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dnsdist.kill()
                dnsdist.wait(timeout=5)
        backend.stop()
        for path in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            path.unlink(missing_ok=True)
    print("dnsdist PROXY v2 preserves client IP to Python DNS backend over UDP/TCP: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dnsdist", required=True)
    args = parser.parse_args()
    _run(args.dnsdist)
