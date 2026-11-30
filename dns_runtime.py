"""Small local DNS policy runtime for isolated MVP validation."""

from __future__ import annotations

import ipaddress
import json
import socket
import socketserver
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.rrset


ACTIVE_STATUS = "启用"
DEFAULT_GROUP = "default"


def now_text() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class _AddressFamilyMixin:
    def __init__(self, server_address, RequestHandlerClass):
        self.address_family = socket.AF_INET6 if ":" in str(server_address[0]) else socket.AF_INET
        super().__init__(server_address, RequestHandlerClass)

    def server_bind(self):
        if self.address_family == socket.AF_INET6 and self.server_address[0] == "::":
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class _UDPServer(_AddressFamilyMixin, socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = False


class _TCPServer(_AddressFamilyMixin, socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        response = self.server.runtime.answer(wire, self.client_address[0])
        if response:
            sock.sendto(response, self.client_address)


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        prefix = self.rfile.read(2)
        if len(prefix) != 2:
            return
        length = struct.unpack("!H", prefix)[0]
        wire = self.rfile.read(length)
        if len(wire) != length:
            return
        response = self.server.runtime.answer(wire, self.client_address[0])
        if response:
            self.wfile.write(struct.pack("!H", len(response)) + response)


class DnsRuntime:
    def __init__(self, db_path: Path, host: str = "127.0.0.1", port: int = 15300, timeout: float = 1.5):
        self.db_path = Path(db_path)
        self.host = host
        self.port = port
        self.timeout = timeout
        last_error = None
        for _ in range(30 if port == 0 else 1):
            udp_server = _UDPServer((host, port), _UDPHandler)
            chosen_port = int(udp_server.server_address[1])
            try:
                tcp_server = _TCPServer((host, chosen_port), _TCPHandler)
            except OSError as exc:
                udp_server.server_close()
                last_error = exc
                continue
            self.udp_server = udp_server
            self.tcp_server = tcp_server
            self.port = chosen_port
            break
        else:
            raise last_error or OSError("Unable to reserve a shared DNS UDP/TCP port.")
        self.udp_server.runtime = self
        self.tcp_server.runtime = self
        self.threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._server_offsets: dict[str, int] = {}
        self._policy_offsets: dict[int, int] = {}
        self._query_count = 0

    def start(self) -> None:
        for label, server in (("udp", self.udp_server), ("tcp", self.tcp_server)):
            thread = threading.Thread(target=server.serve_forever, name=f"dns-runtime-{label}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def stop(self) -> None:
        for server in (self.udp_server, self.tcp_server):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=2)

    def info(self) -> dict:
        display_host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return {
            "running": len(self.threads) == 2 and all(thread.is_alive() for thread in self.threads),
            "host": self.host,
            "port": self.port,
            "endpoint": f"{display_host}:{self.port}",
            "transports": ["udp", "tcp"],
            "query_count": self._query_count,
        }

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.db_path, timeout=3)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _matching_policies(self, client_ip: str, qname: str, qtype: str) -> list[dict]:
        try:
            client = ipaddress.ip_address(client_ip.split("%", 1)[0])
        except ipaddress.AddressValueError:
            return []
        client_addresses = [client]
        if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped:
            client_addresses.append(client.ipv4_mapped)
        qname = qname.rstrip(".").encode("idna").decode("ascii").lower()
        candidates = []
        with self._connect() as db:
            rows = db.execute("SELECT * FROM policies WHERE status=?", (ACTIVE_STATUS,)).fetchall()
        for row in rows:
            try:
                network = ipaddress.ip_network(row["network"], strict=False)
            except ValueError:
                continue
            if not any(address.version == network.version and address in network for address in client_addresses):
                continue
            domain = row["domain"].rstrip(".").lower()
            suffix_policy = domain.startswith("*.")
            root = domain[2:] if suffix_policy else domain
            matches = qname != root and qname.endswith("." + root) if suffix_policy else qname == root
            if not matches:
                continue
            if row["action_type"] in {"answer", "answer_pool"} and qtype != "A":
                continue
            if row["action_type"] == "answer_aaaa" and qtype != "AAAA":
                continue
            candidates.append({**dict(row), "prefix": network.prefixlen, "exact": not suffix_policy, "domain_length": len(root)})
        candidates.sort(key=lambda row: (-row["priority"], -row["prefix"], -int(row["exact"]), -row["domain_length"], row["id"]))
        return candidates

    def _matching_zone(self, qname: str) -> dict | None:
        normalized = qname.rstrip(".").lower()
        with self._connect() as db:
            zones = [dict(row) for row in db.execute("SELECT * FROM zones WHERE status='启用'")]
            matches = [zone for zone in zones if normalized == zone["name"] or normalized.endswith("." + zone["name"])]
            if not matches:
                return None
            zone = max(matches, key=lambda item: len(item["name"].split(".")))
            zone["records"] = [dict(row) for row in db.execute("SELECT * FROM zone_records WHERE zone_id=?", (zone["id"],))]
        return zone

    def _authoritative_answer(self, query: dns.message.Message, qname: str, qtype: str, client_ip: str, started: float) -> bytes | None:
        zone = self._matching_zone(qname)
        if zone is None:
            return None
        response = dns.message.make_response(query, recursion_available=False)
        response.flags |= dns.flags.AA
        owner = qname.rstrip(".").lower() + "."
        origin = zone["name"] + "."
        rcode = dns.rcode.NOERROR
        if query.question[0].rdclass != dns.rdataclass.IN:
            response.set_rcode(dns.rcode.REFUSED)
            rcode = dns.rcode.REFUSED
        elif qtype == "SOA" and owner == origin:
            soa = f"{zone['mname']} {zone['rname']} {zone['serial']} 3600 600 1209600 {zone['default_ttl']}"
            response.answer.append(dns.rrset.from_text(origin, zone["default_ttl"], "IN", "SOA", soa))
        else:
            owner_records = [record for record in zone["records"] if record["owner"].lower() == owner]
            if qtype == "ANY":
                selected = owner_records
            else:
                selected = [record for record in owner_records if record["type"] == qtype]
                if not selected and qtype != "CNAME":
                    selected = [record for record in owner_records if record["type"] == "CNAME"]
            if selected:
                grouped: dict[tuple[str, int], list[str]] = {}
                for record in selected:
                    grouped.setdefault((record["type"], record["ttl"]), []).append(record["value"])
                for (record_type, ttl), values in grouped.items():
                    response.answer.append(dns.rrset.from_text(owner, ttl, "IN", record_type, *values))
            else:
                owner_exists = owner == origin or bool(owner_records)
                if not owner_exists:
                    response.set_rcode(dns.rcode.NXDOMAIN)
                    rcode = dns.rcode.NXDOMAIN
                soa = f"{zone['mname']} {zone['rname']} {zone['serial']} 3600 600 1209600 {zone['default_ttl']}"
                response.authority.append(dns.rrset.from_text(origin, zone["default_ttl"], "IN", "SOA", soa))
        self._log(client_ip, qname, qtype, "权威响应", zone["name"], dns.rcode.to_text(rcode), (time.monotonic() - started) * 1000)
        return response.to_wire()

    def _get_group(self, name: str | None = None) -> dict | None:
        with self._connect() as db:
            if name is None:
                row = db.execute("SELECT * FROM upstream_groups WHERE is_default=1 LIMIT 1").fetchone()
            else:
                row = db.execute("SELECT * FROM upstream_groups WHERE name=?", (name,)).fetchone()
        if row is None:
            return None
        return {**dict(row), "servers": json.loads(row["servers_json"])}

    def _ordered_servers(self, group: dict) -> list[dict]:
        servers = group["servers"]
        if not servers:
            return []
        with self._lock:
            offset = self._server_offsets.get(group["name"], 0) % len(servers)
            self._server_offsets[group["name"]] = (offset + 1) % len(servers)
        return servers[offset:] + servers[:offset]

    def _ordered_policy_addresses(self, policy: dict) -> list[str]:
        addresses = policy["target"].split(",")
        with self._lock:
            offset = self._policy_offsets.get(policy["id"], 0) % len(addresses)
            self._policy_offsets[policy["id"]] = (offset + 1) % len(addresses)
        return addresses[offset:] + addresses[:offset]

    @staticmethod
    def _servfail(query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
        response.set_rcode(dns.rcode.SERVFAIL)
        return response

    def _log(self, client_ip: str, qname: str, qtype: str, action: str, target: str, rcode: str, elapsed_ms: float) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (client_ip, qname, qtype, action, target, rcode, round(elapsed_ms, 2), now_text()),
            )
            db.execute("DELETE FROM query_logs WHERE id NOT IN (SELECT id FROM query_logs ORDER BY id DESC LIMIT 2000)")
        with self._lock:
            self._query_count += 1

    def answer(self, wire: bytes, client_ip: str) -> bytes | None:
        started = time.monotonic()
        try:
            query = dns.message.from_wire(wire)
            if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
                response = dns.message.make_response(query, recursion_available=False)
                response.set_rcode(dns.rcode.FORMERR if not query.question else dns.rcode.NOTIMP)
                return response.to_wire()

            question = query.question[0]
            qname = question.name.to_text().rstrip(".")
            qtype = dns.rdatatype.to_text(question.rdtype)
            policy = next(iter(self._matching_policies(client_ip, qname, qtype)), None)
            if policy is None:
                authoritative = self._authoritative_answer(query, qname, qtype, client_ip, started)
                if authoritative is not None:
                    return authoritative
            if policy and policy["action_type"] in {"block_nxdomain", "block_refused"}:
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                rcode = dns.rcode.NXDOMAIN if policy["action_type"] == "block_nxdomain" else dns.rcode.REFUSED
                response.set_rcode(rcode)
                self._log(client_ip, qname, qtype, "策略拦截", policy["name"], dns.rcode.to_text(rcode), (time.monotonic() - started) * 1000)
                return response.to_wire()
            if policy and policy["action_type"] == "answer":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", "A", policy["target"]))
                self._log(client_ip, qname, qtype, "固定 A", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                return response.to_wire()
            if policy and policy["action_type"] == "answer_aaaa":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", "AAAA", policy["target"]))
                self._log(client_ip, qname, qtype, "固定 AAAA", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                return response.to_wire()
            if policy and policy["action_type"] == "answer_pool":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", "A", *self._ordered_policy_addresses(policy)))
                self._log(client_ip, qname, qtype, "A 轮询", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                # dnspython shuffles RRset data by default; preserve the rotated order.
                return response.to_wire(want_shuffle=False)

            group_name = policy["target"] if policy else None
            group = self._get_group(group_name)
            route_name = policy["line"] if policy else "默认上游"
            if group is None:
                response = self._servfail(query)
                self._log(client_ip, qname, qtype, "上游组未配置", group_name or "默认组未设置", "SERVFAIL", (time.monotonic() - started) * 1000)
                return response.to_wire()

            response = None
            for server in self._ordered_servers(group):
                try:
                    response, _used_tcp = dns.query.udp_with_fallback(
                        query,
                        where=server["address"],
                        port=server["port"],
                        timeout=self.timeout,
                    )
                    break
                except (dns.exception.DNSException, OSError):
                    response = None
            if response is None:
                response = self._servfail(query)
                self._log(client_ip, qname, qtype, "上游超时", group["name"], "SERVFAIL", (time.monotonic() - started) * 1000)
            else:
                rcode = dns.rcode.to_text(response.rcode())
                self._log(client_ip, qname, qtype, "上游转发", route_name, rcode, (time.monotonic() - started) * 1000)
            return response.to_wire()
        except (dns.exception.DNSException, ValueError, struct.error):
            return None
