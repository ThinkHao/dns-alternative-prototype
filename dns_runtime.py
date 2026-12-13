"""Small local DNS policy runtime for isolated MVP validation."""

from __future__ import annotations

import asyncio
import bisect
import ipaddress
import http.client
import json
import logging
import math
import os
import queue
import re
import secrets
import socket
import socketserver
import ssl
import sqlite3
import struct
import threading
import tempfile
import time
import weakref
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import lru_cache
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
import dns.tsig
import dns.tsigkeyring
import dns.serial


@lru_cache(maxsize=4096)
def _parse_client_ip(client_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(client_ip.split("%", 1)[0])


@lru_cache(maxsize=4096)
def _proxy_source_ip_text(source_address: bytes) -> str:
    return str(ipaddress.ip_address(source_address))


class _RecursionNetworkCacheKey:
    __slots__ = ("_networks", "_hash")

    def __init__(self, networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]):
        self._networks = networks
        self._hash = hash(networks)

    @property
    def networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return self._networks

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _RecursionNetworkCacheKey) and self._networks == other._networks


@lru_cache(maxsize=4096)
def _recursion_allowed_for_client(
    recursion_allow_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | _RecursionNetworkCacheKey,
    client_ip: str,
) -> bool:
    networks = recursion_allow_networks.networks if isinstance(recursion_allow_networks, _RecursionNetworkCacheKey) else recursion_allow_networks
    try:
        client = _parse_client_ip(client_ip)
    except ValueError:
        return False
    addresses = (client, client.ipv4_mapped) if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped else (client,)
    return any(
        address.version == network.version and address in network
        for address in addresses
        for network in networks
    )


ACTIVE_STATUS = "启用"
DEFAULT_GROUP = "default"
DEFAULT_RECURSION_ALLOW_CIDRS = (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "fc00::/7",
)
DNS_CACHE_MAX_ENTRIES = 4096
DNS_CACHE_MAX_RESPONSE_BYTES = 4096
POLICY_NETWORK_INDEX_THRESHOLD = 16
DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES = 128
DNS_POLICY_MATCH_CACHE_MAX_ENTRIES = 128
DNS_POLICY_MATCH_CACHE_MAX_MATCHES = 16
DOT_UPSTREAM_CONNECTION_CACHE_SIZE = 4
DOT_UPSTREAM_CONNECTION_IDLE_SECONDS = 30.0
DOH_UPSTREAM_CLIENT_CACHE_SIZE = 4
DOH_UPSTREAM_CLIENT_IDLE_SECONDS = 30.0
UPSTREAM_FAILURE_COOLDOWN_BASE_SECONDS = 15.0
UPSTREAM_FAILURE_COOLDOWN_MAX_SECONDS = 120.0
UPSTREAM_FAILURE_PROBE_TIMEOUT_SECONDS = 0.5
UPSTREAM_ADAPTIVE_TIMEOUT_MIN_SECONDS = 0.5
UPSTREAM_ADAPTIVE_TIMEOUT_MULTIPLIER = 3.0
UPSTREAM_LATENCY_EWMA_WEIGHT = 0.5
UPSTREAM_LATENCY_STALE_SECONDS = 60.0
UPSTREAM_STATS_PERSIST_INTERVAL_SECONDS = 5.0
UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS = 10.0
UPSTREAM_LATENCY_HISTORY_BUCKETS = 30
UPSTREAM_SERVER_STATS_MAX_ENTRIES = 2048
UPSTREAM_CONNECTIVITY_TEST_SAMPLES = 7
DNS_QUERY_DURATION_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
DNS_QUERY_DURATION_TRANSPORTS = ("udp", "tcp", "dot", "doh")
DNS_UPSTREAM_QUERY_TRANSPORTS = ("udp", "tls", "doh")
DNS_QUERY_LOG_BATCH_WINDOW_SECONDS = 0.1
DNS_QUERY_LOG_BATCH_SIZE = 256
DNS_QUERY_LOG_INSERT_CHUNK_SIZE = 100
UDP_WORKER_COUNT = 64
UDP_QUEUE_SIZE = 256
UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES = 4 * 1024 * 1024
TCP_WORKER_COUNT = 128
TCP_QUEUE_SIZE = 128
TCP_CONNECTION_LIMIT = 1024
DNS_SIMPLE_QUERY_FLAGS = int(dns.flags.RD | dns.flags.AD | dns.flags.CD)
DNS_FLAG_AD = int(dns.flags.AD)
DNS_FLAG_CD = int(dns.flags.CD)
DNS_SIMPLE_QUERY_LABEL_RE = re.compile(rb"[A-Za-z0-9_-]+\Z")
UPSTREAM_QUERY_ERRORS = (dns.exception.DNSException, OSError, EOFError, ValueError)
PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
LOGGER = logging.getLogger(__name__)
_HTTPX2 = getattr(dns.query, "httpx2", None)
if _HTTPX2:
    UPSTREAM_QUERY_ERRORS += (_HTTPX2.RequestError,)
_RUNTIME_REGISTRY_LOCK = threading.Lock()
_RUNTIME_REGISTRY: dict[str, weakref.WeakSet] = {}


def _parse_simple_query_body_fields(wire_body: bytes) -> tuple | None:
    if len(wire_body) < 15:
        return None
    flags, question_count, answer_count, authority_count, additional_count = struct.unpack_from("!5H", wire_body)
    if (
        flags & 0x8000
        or flags & 0x7800
        or flags & ~DNS_SIMPLE_QUERY_FLAGS
        or question_count != 1
        or answer_count
        or authority_count
        or additional_count > 1
    ):
        return None

    offset = 10
    labels = []
    name_length = 1
    terminated = False
    while offset < len(wire_body):
        label_length = wire_body[offset]
        offset += 1
        if label_length == 0:
            terminated = True
            break
        if label_length & 0xC0 or label_length > 63 or offset + label_length > len(wire_body):
            return None
        label = wire_body[offset:offset + label_length]
        if DNS_SIMPLE_QUERY_LABEL_RE.fullmatch(label) is None:
            return None
        labels.append(label)
        name_length += label_length + 1
        if name_length > 255:
            return None
        offset += label_length
    if not terminated or offset + 4 > len(wire_body):
        return None

    rdtype, rdclass = struct.unpack_from("!HH", wire_body, offset)
    offset += 4
    if rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR) or rdclass != dns.rdataclass.IN:
        return None

    edns = -1
    payload = 0
    ednsflags = 0
    if additional_count == 0:
        if offset != len(wire_body):
            return None
    else:
        if len(wire_body) - offset != 11 or wire_body[offset] != 0:
            return None
        opt_type, payload, opt_ttl, option_length = struct.unpack_from("!HHIH", wire_body, offset + 1)
        extended_rcode = (opt_ttl >> 24) & 0xFF
        edns = (opt_ttl >> 16) & 0xFF
        ednsflags = opt_ttl & 0xFFFF
        if opt_type != dns.rdatatype.OPT or option_length != 0 or extended_rcode or edns or ednsflags:
            return None

    qname = b".".join(labels).decode("ascii")
    return flags, tuple(labels) + (b"",), qname, rdtype, rdclass, edns, payload, ednsflags


@lru_cache(maxsize=4096)
def _cached_simple_query_body_fields(wire_body: bytes) -> tuple | None:
    return _parse_simple_query_body_fields(wire_body)


def _simple_query_body_fields(wire_body: bytes) -> tuple | None:
    if len(wire_body) > 510:
        return _parse_simple_query_body_fields(wire_body)
    return _cached_simple_query_body_fields(wire_body)


class _InFlightDNSQuery:
    __slots__ = ("event", "response_wire", "completed_at")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.response_wire: bytes | None = None
        self.completed_at: float | None = None


def parse_proxy_v2_header(payload: bytes, expected_protocol: int, trusted_peer_ip: str | None = None) -> tuple[str, bytes]:
    if len(payload) < 16 or payload[:12] != PROXY_V2_SIGNATURE:
        raise ValueError("缺少有效的 PROXY v2 头。")
    command = payload[12]
    family_protocol = payload[13]
    header_length = struct.unpack("!H", payload[14:16])[0]
    if header_length > 4096 or len(payload) < 16 + header_length:
        raise ValueError("PROXY v2 头长度无效。")
    if command == 0x20:
        if family_protocol != 0 or trusted_peer_ip is None or not ipaddress.ip_address(trusted_peer_ip).is_loopback:
            raise ValueError("仅接受来自回环来源的 PROXY v2 LOCAL 探测头。")
        return trusted_peer_ip, payload[16 + header_length:]
    if command != 0x21:
        raise ValueError("仅接受 PROXY v2 命令。")
    if family_protocol & 0x0F != expected_protocol:
        raise ValueError("PROXY v2 传输类型与 DNS 连接不匹配。")
    family = family_protocol >> 4
    address_length = {0x1: 12, 0x2: 36}.get(family)
    if address_length is None:
        raise ValueError("仅支持 IPv4 或 IPv6 的 PROXY v2 地址。")
    if header_length < address_length:
        raise ValueError("PROXY v2 头长度无效。")
    source_length = 4 if family == 0x1 else 16
    source_ip = _proxy_source_ip_text(payload[16:16 + source_length])
    return source_ip, payload[16 + header_length:]


_NOW_TEXT_LOCAL = threading.local()


def now_text_and_epoch() -> tuple[str, int]:
    current_second = int(time.time())
    if getattr(_NOW_TEXT_LOCAL, "second", None) != current_second:
        _NOW_TEXT_LOCAL.second = current_second
        _NOW_TEXT_LOCAL.value = datetime.fromtimestamp(current_second, timezone.utc).astimezone().isoformat(timespec="seconds")
    return _NOW_TEXT_LOCAL.value, current_second


def now_text() -> str:
    return now_text_and_epoch()[0]


class _AddressFamilyMixin:
    def __init__(self, server_address, RequestHandlerClass):
        self.address_family = socket.AF_INET6 if ":" in str(server_address[0]) else socket.AF_INET
        super().__init__(server_address, RequestHandlerClass)

    def server_bind(self):
        if self.address_family == socket.AF_INET6 and self.server_address[0] == "::":
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class _BoundedRequestMixIn:
    worker_thread_prefix = "dns-runtime"

    def __init__(self, server_address, RequestHandlerClass, worker_count: int, queue_size: int):
        if worker_count < 1 or queue_size < 0:
            raise ValueError("DNS 工作线程数必须大于 0，队列容量必须为非负数。")
        self.worker_count = worker_count
        self.queue_size = queue_size
        self._request_slots = threading.BoundedSemaphore(worker_count + queue_size)
        self._stats_lock = threading.Lock()
        self._active_requests = 0
        self._in_flight_requests = 0
        self._backpressure_events = 0
        self._backpressure_wait_seconds = 0.0
        self._stopping = threading.Event()
        self._in_flight_sockets: set[socket.socket] = set()
        self._executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix=self.worker_thread_prefix)
        super().__init__(server_address, RequestHandlerClass)

    def shutdown(self):
        self._stopping.set()
        super().shutdown()

    def process_request(self, request, client_address):
        wait_started = time.monotonic()
        waited = False
        while not self._request_slots.acquire(timeout=0.2):
            if not waited:
                with self._stats_lock:
                    self._backpressure_events += 1
                waited = True
            if self._stopping.is_set():
                if waited:
                    with self._stats_lock:
                        self._backpressure_wait_seconds += time.monotonic() - wait_started
                self.shutdown_request(request)
                return
        if waited:
            with self._stats_lock:
                self._backpressure_wait_seconds += time.monotonic() - wait_started
        request_socket = request if isinstance(request, socket.socket) else None
        with self._stats_lock:
            self._in_flight_requests += 1
            if request_socket:
                self._in_flight_sockets.add(request_socket)
        try:
            runtime = getattr(self, "runtime", None)
            if runtime is not None and getattr(self, "transport", "") == "udp" and not self._stopping.is_set():
                wire, sock = request
                client_ip = client_address[0]
                prepared_request = None
                prepared_matches = []
                cached = None
                with self._stats_lock:
                    self._active_requests += 1
                try:
                    try:
                        if getattr(self, "proxy_protocol", False):
                            client_ip, wire = parse_proxy_v2_header(wire, 0x2, client_ip)
                            prepared_request = (wire, sock, client_ip)
                        fields = runtime._simple_query_fields(wire)
                        if fields is not None:
                            cached = runtime.answer_cache_hit(
                                wire, client_ip, "udp", fields=fields, prepared_matches=prepared_matches,
                            )
                    except (ValueError, OSError):
                        pass
                    except Exception:
                        LOGGER.exception("UDP cache fast path failed; falling back to worker pool")
                finally:
                    with self._stats_lock:
                        self._active_requests -= 1
                if prepared_request is not None:
                    request = prepared_request
                if prepared_matches and prepared_matches[0]:
                    request = (wire, sock, client_ip, prepared_matches[0])
                if cached is not None:
                    response, handler_started = cached
                    try:
                        sock.sendto(response, client_address)
                        runtime._record_handler_duration("udp", time.monotonic() - handler_started)
                    except OSError:
                        pass
                    except Exception:
                        LOGGER.exception("UDP cached response failed")
                    finally:
                        with self._stats_lock:
                            self._in_flight_requests -= 1
                        self._request_slots.release()
                    return
            self._executor.submit(self._process_request, request, client_address, wait_started)
        except Exception:
            with self._stats_lock:
                self._in_flight_requests -= 1
                if request_socket:
                    self._in_flight_sockets.discard(request_socket)
            self._request_slots.release()
            raise

    def _process_request(self, request, client_address, queued_at: float):
        with self._stats_lock:
            self._active_requests += 1
        runtime = getattr(self, "runtime", None)
        if runtime is not None:
            runtime._record_worker_dispatch_wait(getattr(self, "transport", "udp"), time.monotonic() - queued_at)
        try:
            try:
                if not self._stopping.is_set():
                    try:
                        self.finish_request(request, client_address)
                    except Exception:
                        if not self._stopping.is_set():
                            self.handle_error(request, client_address)
            finally:
                self.shutdown_request(request)
        finally:
            with self._stats_lock:
                self._active_requests -= 1
                self._in_flight_requests -= 1
                if isinstance(request, socket.socket):
                    self._in_flight_sockets.discard(request)
            self._request_slots.release()

    def track_request_socket(self, request: socket.socket) -> None:
        with self._stats_lock:
            self._in_flight_sockets.add(request)

    def untrack_request_socket(self, request: socket.socket) -> None:
        with self._stats_lock:
            self._in_flight_sockets.discard(request)

    def stats(self) -> dict[str, int]:
        with self._stats_lock:
            active = self._active_requests
            in_flight = self._in_flight_requests
            backpressure_events = self._backpressure_events
            backpressure_wait_seconds = self._backpressure_wait_seconds
        return {
            "workers": self.worker_count,
            "active": active,
            "queued": max(0, in_flight - active),
            "in_flight": in_flight,
            "queue_capacity": self.queue_size,
            "capacity": self.worker_count + self.queue_size,
            "backpressure_events_total": backpressure_events,
            "backpressure_wait_seconds_total": backpressure_wait_seconds,
        }

    def server_close(self):
        super().server_close()
        with self._stats_lock:
            active_sockets = tuple(self._in_flight_sockets)
        for request in active_sockets:
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            request.close()
        self._executor.shutdown(wait=True)


class _AsyncDNSStreamServer:
    """Serve persistent DNS streams without reserving a worker while a client is idle."""

    request_queue_size = 128
    connection_idle_timeout = 30.0
    worker_thread_prefix = "dns-runtime-tcp-query"

    def __init__(
        self,
        server_address,
        tls_context: ssl.SSLContext | None = None,
        worker_count: int = TCP_WORKER_COUNT,
        queue_size: int = TCP_QUEUE_SIZE,
        connection_limit: int = TCP_CONNECTION_LIMIT,
    ):
        if worker_count < 1 or queue_size < 0 or connection_limit < 1:
            raise ValueError("DNS 工作线程数、连接上限和队列容量无效。")
        self.worker_count = worker_count
        self.queue_size = queue_size
        self.connection_limit = connection_limit
        self.tls_context = tls_context
        self.socket = None
        self._stats_lock = threading.Lock()
        self._active_requests = 0
        self._in_flight_requests = 0
        self._backpressure_events = 0
        self._backpressure_wait_seconds = 0.0
        self._active_connections = 0
        self._rejected_connections = 0
        self._stopping = threading.Event()
        self._ready = threading.Event()
        self._finished = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._shutdown_event: asyncio.Event | None = None
        self._server: asyncio.Server | None = None
        self._query_slots: asyncio.Semaphore | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._handlers: set[asyncio.Task] = set()
        self._executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix=self.worker_thread_prefix)
        self.runtime = None
        self.transport = "tcp"
        self.proxy_protocol = False

        family = socket.AF_INET6 if ":" in str(server_address[0]) else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            if family == socket.AF_INET6 and server_address[0] == "::":
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener.bind(server_address)
            listener.listen(self.request_queue_size)
            listener.setblocking(False)
        except Exception:
            listener.close()
            self._executor.shutdown(wait=True)
            raise
        self.socket = listener
        self.server_address = listener.getsockname()

    def serve_forever(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._serve())
        except Exception:
            if not self._stopping.is_set():
                LOGGER.exception("DNS %s listener stopped unexpectedly", self.transport)
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                LOGGER.exception("DNS %s event-loop cleanup failed", self.transport)
            loop.close()
            self._loop = None
            self._finished.set()

    async def _serve(self) -> None:
        self._query_slots = asyncio.Semaphore(self.worker_count + self.queue_size)
        self._shutdown_event = asyncio.Event()
        try:
            self._server = await asyncio.start_server(
                self._handle_connection,
                sock=self.socket,
                ssl=self.tls_context,
                ssl_handshake_timeout=10.0 if self.tls_context else None,
                backlog=self.request_queue_size,
            )
            self._ready.set()
            if self._stopping.is_set():
                self._shutdown_event.set()
            await self._shutdown_event.wait()
        finally:
            if self._server is not None:
                self._server.close()
                await self._server.wait_closed()
            for writer in tuple(self._writers):
                writer.close()
            handlers = tuple(self._handlers)
            if handlers:
                _done, pending = await asyncio.wait(handlers, timeout=2.0)
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            if self.socket:
                self.socket.close()

    def shutdown(self) -> None:
        self._stopping.set()
        loop = self._loop
        if loop and loop.is_running():
            loop.call_soon_threadsafe(self._signal_shutdown)
            self._finished.wait(timeout=5.0)

    def _signal_shutdown(self) -> None:
        if self._shutdown_event is not None:
            self._shutdown_event.set()

    def server_close(self) -> None:
        self._stopping.set()
        if self._loop and self._loop.is_running():
            self.shutdown()
        if self.socket:
            self.socket.close()
        self._executor.shutdown(wait=True)

    async def _read_exactly(self, reader: asyncio.StreamReader, length: int) -> bytes | None:
        try:
            async with asyncio.timeout(self.connection_idle_timeout):
                return await reader.readexactly(length)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            return None

    async def _acquire_query_slot(self, queued_at: float) -> bool:
        waited = False
        while not self._stopping.is_set():
            query_slots = self._query_slots
            if query_slots is None:
                return False
            if not query_slots.locked():
                await query_slots.acquire()
                if waited:
                    with self._stats_lock:
                        self._backpressure_wait_seconds += time.monotonic() - queued_at
                return True
            try:
                await asyncio.wait_for(query_slots.acquire(), timeout=0.2)
            except asyncio.TimeoutError:
                if not waited:
                    with self._stats_lock:
                        self._backpressure_events += 1
                    waited = True
                continue
            if waited:
                with self._stats_lock:
                    self._backpressure_wait_seconds += time.monotonic() - queued_at
            return True
        if waited:
            with self._stats_lock:
                self._backpressure_wait_seconds += time.monotonic() - queued_at
        return False

    def _process_dns_query(
        self, wire: bytes, client_ip: str, queued_at: float,
        prepared_matching_policies: tuple[dict, list[dict], list[dict], tuple] | None = None,
    ) -> tuple[list[bytes], float]:
        with self._stats_lock:
            self._active_requests += 1
        try:
            self.runtime._record_worker_dispatch_wait(self.transport, time.monotonic() - queued_at)
            handler_started = time.monotonic()
            transfer_started = handler_started
            responses = self.runtime.authoritative_transfer(wire, client_ip)
            if responses is None:
                if prepared_matching_policies:
                    response = self.runtime.answer(
                        wire, client_ip, transport=self.transport,
                        prepared_matching_policies=prepared_matching_policies,
                    )
                else:
                    response = self.runtime.answer(wire, client_ip, transport=self.transport)
                responses = [response] if response else []
            else:
                self.runtime._record_query_duration(self.transport, time.monotonic() - transfer_started)
            return responses, handler_started
        finally:
            with self._stats_lock:
                self._active_requests -= 1

    async def _handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        with self._stats_lock:
            if self._stopping.is_set():
                accepted = False
            elif self._active_connections >= self.connection_limit:
                self._rejected_connections += 1
                accepted = False
            else:
                self._active_connections += 1
                accepted = True
        if not accepted:
            writer.close()
            return
        self._writers.add(writer)
        if task:
            self._handlers.add(task)
        try:
            client_ip = writer.get_extra_info("peername")[0]
            client_socket = writer.get_extra_info("socket")
            if client_socket:
                try:
                    client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            if self.proxy_protocol:
                fixed_header = await self._read_exactly(reader, 16)
                if fixed_header is None:
                    return
                header_length = struct.unpack("!H", fixed_header[14:16])[0]
                if header_length > 4096:
                    return
                address_and_tlvs = await self._read_exactly(reader, header_length)
                if address_and_tlvs is None:
                    return
                try:
                    client_ip, payload = parse_proxy_v2_header(fixed_header + address_and_tlvs, 0x1, client_ip)
                except ValueError:
                    return
                if payload:
                    return
            while not self._stopping.is_set():
                prefix = await self._read_exactly(reader, 2)
                if prefix is None:
                    return
                length = struct.unpack("!H", prefix)[0]
                if length < 12:
                    return
                wire = await self._read_exactly(reader, length)
                if wire is None:
                    return
                queued_at = time.monotonic()
                if not await self._acquire_query_slot(queued_at):
                    return
                with self._stats_lock:
                    self._in_flight_requests += 1
                try:
                    with self._stats_lock:
                        self._active_requests += 1
                    prepared_matches = []
                    try:
                        cached = self.runtime.answer_cache_hit(
                            wire, client_ip, self.transport, prepared_matches=prepared_matches,
                        )
                    finally:
                        with self._stats_lock:
                            self._active_requests -= 1
                    if cached is None:
                        future = asyncio.get_running_loop().run_in_executor(
                            self._executor, self._process_dns_query, wire, client_ip, queued_at,
                            prepared_matches[0] if prepared_matches else None,
                        )
                        responses, handler_started = await future
                    else:
                        response, handler_started = cached
                        responses = [response]
                    for response in responses:
                        writer.write(struct.pack("!H", len(response)) + response)
                        await writer.drain()
                    self.runtime._record_handler_duration(self.transport, time.monotonic() - handler_started)
                finally:
                    with self._stats_lock:
                        self._in_flight_requests -= 1
                    self._query_slots.release()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError, ssl.SSLError):
            return
        except Exception:
            LOGGER.exception("DNS %s connection handler failed", self.transport)
        finally:
            self._writers.discard(writer)
            if task:
                self._handlers.discard(task)
            with self._stats_lock:
                self._active_connections = max(0, self._active_connections - 1)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
                pass

    def stats(self) -> dict[str, int | float]:
        with self._stats_lock:
            active = self._active_requests
            in_flight = self._in_flight_requests
            connections = self._active_connections
            rejected_connections = self._rejected_connections
            backpressure_events = self._backpressure_events
            backpressure_wait_seconds = self._backpressure_wait_seconds
        return {
            "workers": self.worker_count,
            "active": active,
            "queued": max(0, in_flight - active),
            "in_flight": in_flight,
            "queue_capacity": self.queue_size,
            "capacity": self.worker_count + self.queue_size,
            "connections": connections,
            "connection_capacity": self.connection_limit,
            "connections_rejected_total": rejected_connections,
            "backpressure_events_total": backpressure_events,
            "backpressure_wait_seconds_total": backpressure_wait_seconds,
        }


class _UDPServer(_BoundedRequestMixIn, _AddressFamilyMixin, socketserver.UDPServer):
    worker_thread_prefix = "dns-runtime-udp"
    allow_reuse_address = False

    def __init__(self, server_address, RequestHandlerClass, worker_count: int = UDP_WORKER_COUNT, queue_size: int = UDP_QUEUE_SIZE, receive_buffer_bytes: int = UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES):
        super().__init__(server_address, RequestHandlerClass, worker_count, queue_size)
        self.receive_buffer_requested_bytes = receive_buffer_bytes
        self.receive_buffer_warning = ""
        try:
            if receive_buffer_bytes:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer_bytes)
            self.receive_buffer_effective_bytes = self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError as exc:
            self.receive_buffer_effective_bytes = 0
            self.receive_buffer_warning = str(exc)
            LOGGER.warning("Unable to configure UDP socket receive buffer: %s", exc)
        if receive_buffer_bytes and self.receive_buffer_effective_bytes < receive_buffer_bytes:
            self.receive_buffer_warning = (
                f"requested {receive_buffer_bytes} bytes, operating system provided "
                f"{self.receive_buffer_effective_bytes} bytes"
            )
            LOGGER.warning("UDP socket receive buffer is below requested size: %s", self.receive_buffer_warning)


class _TCPServer(_BoundedRequestMixIn, _AddressFamilyMixin, socketserver.TCPServer):
    worker_thread_prefix = "dns-runtime-tcp"
    allow_reuse_address = False
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass, worker_count: int = TCP_WORKER_COUNT, queue_size: int = TCP_QUEUE_SIZE):
        super().__init__(server_address, RequestHandlerClass, worker_count, queue_size)


class _TLSServer(_TCPServer):
    worker_thread_prefix = "dns-runtime-dot"

    def __init__(self, server_address, RequestHandlerClass, tls_context: ssl.SSLContext, worker_count: int = TCP_WORKER_COUNT, queue_size: int = TCP_QUEUE_SIZE):
        self.tls_context = tls_context
        super().__init__(server_address, RequestHandlerClass, worker_count, queue_size)

    def finish_request(self, request, client_address):
        request.settimeout(10)
        try:
            tls_request = self.tls_context.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            request.close()
            return
        self.track_request_socket(tls_request)
        try:
            super().finish_request(tls_request, client_address)
        finally:
            self.untrack_request_socket(tls_request)
            tls_request.close()


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        handler_started = time.monotonic()
        prepared_matching_policies = None
        if len(self.request) == 4:
            wire, sock, client_ip, prepared_matching_policies = self.request
        elif len(self.request) == 3:
            wire, sock, client_ip = self.request
        else:
            wire, sock = self.request
            client_ip = self.client_address[0]
        if len(self.request) == 2 and getattr(self.server, "proxy_protocol", False):
            try:
                client_ip, wire = parse_proxy_v2_header(wire, 0x2, client_ip)
            except ValueError:
                return
        if prepared_matching_policies:
            response = self.server.runtime.answer(
                wire, client_ip, transport="udp",
                prepared_matching_policies=prepared_matching_policies,
            )
        else:
            response = self.server.runtime.answer(wire, client_ip, transport="udp")
        if response:
            sock.sendto(response, self.client_address)
        self.server.runtime._record_handler_duration("udp", time.monotonic() - handler_started)


class _TCPHandler(socketserver.StreamRequestHandler):
    timeout = 30

    def setup(self):
        self.request.settimeout(self.timeout)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().setup()

    def handle(self):
        client_ip = self.client_address[0]
        transport = getattr(self.server, "transport", "tcp")
        if getattr(self.server, "proxy_protocol", False):
            fixed_header = self._read_exactly(16)
            if fixed_header is None:
                return
            header_length = struct.unpack("!H", fixed_header[14:16])[0]
            if header_length > 4096:
                return
            address_and_tlvs = self._read_exactly(header_length)
            if address_and_tlvs is None:
                return
            try:
                client_ip, payload = parse_proxy_v2_header(fixed_header + address_and_tlvs, 0x1, client_ip)
            except ValueError:
                return
            if payload:
                return
        while True:
            prefix = self._read_exactly(2)
            if prefix is None:
                return
            length = struct.unpack("!H", prefix)[0]
            if length < 12:
                return
            wire = self._read_exactly(length)
            if wire is None:
                return
            transfer_started = time.monotonic()
            responses = self.server.runtime.authoritative_transfer(wire, client_ip)
            if responses is None:
                response = self.server.runtime.answer(wire, client_ip, transport=transport)
                responses = [response] if response else []
            else:
                self.server.runtime._record_query_duration(transport, time.monotonic() - transfer_started)
            for response in responses:
                self.wfile.write(struct.pack("!H", len(response)) + response)
                self.wfile.flush()
            self.server.runtime._record_handler_duration(transport, time.monotonic() - transfer_started)

    def _read_exactly(self, length: int) -> bytes | None:
        chunks = bytearray()
        while len(chunks) < length:
            try:
                chunk = self.rfile.read(length - len(chunks))
            except OSError:
                return None
            if not chunk:
                return None
            chunks.extend(chunk)
        return bytes(chunks)


class DnsRuntime:
    def __init__(self, db_path: Path, host: str = "127.0.0.1", port: int = 15300, timeout: float = 1.5, recursion_allow_cidrs: tuple[str, ...] = DEFAULT_RECURSION_ALLOW_CIDRS, dot_host: str | None = None, dot_port: int = 8853, dot_cert_file: str = "", dot_key_file: str = "", proxy_protocol: bool = False, query_log_retention_limit: int = 2000, stream_worker_count: int = TCP_WORKER_COUNT, udp_socket_receive_buffer_bytes: int = UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES, udp_worker_count: int = UDP_WORKER_COUNT):
        self.db_path = Path(db_path)
        self.host = host
        self.port = port
        self.timeout = timeout
        self._dot_tls_local = threading.local()
        self._dot_tls_context_lock = threading.Lock()
        self._dot_tls_context_value: ssl.SSLContext | None = None
        self._dot_tls_connections_lock = threading.Lock()
        self._dot_tls_connections: set[ssl.SSLSocket] = set()
        self._doh_http_local = threading.local()
        self._doh_clients_lock = threading.Lock()
        self._doh_clients: dict[int, object] = {}
        self.proxy_protocol = proxy_protocol
        if query_log_retention_limit < 0:
            raise ValueError("查询日志留存上限必须为非负整数。")
        if not 1 <= stream_worker_count <= 512:
            raise ValueError("TCP/DoT 查询工作线程数必须为 1 至 512。")
        if not 1 <= udp_worker_count <= 512:
            raise ValueError("UDP 查询工作线程数必须为 1 至 512。")
        if not 0 <= udp_socket_receive_buffer_bytes <= 64 * 1024 * 1024:
            raise ValueError("UDP socket 接收缓冲区必须为 0 至 67108864 字节；0 表示使用操作系统默认值。")
        self.query_log_retention_limit = query_log_retention_limit
        self.stream_worker_count = stream_worker_count
        self.udp_worker_count = udp_worker_count
        if proxy_protocol:
            try:
                proxy_backend_address = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError("启用 PROXY 协议时 DNS 后端必须绑定回环 IP。") from exc
            if not proxy_backend_address.is_loopback:
                raise ValueError("启用 PROXY 协议时 DNS 后端必须绑定回环 IP。")
        try:
            self.recursion_allow_networks = tuple(ipaddress.ip_network(value.strip(), strict=False) for value in recursion_allow_cidrs if value.strip())
        except ValueError as exc:
            raise ValueError(f"DNS 递归允许网段无效：{exc}") from exc
        self._recursion_network_cache_key = _RecursionNetworkCacheKey(self.recursion_allow_networks)
        if bool(dot_cert_file) != bool(dot_key_file):
            raise ValueError("启用 DNS-over-TLS 时必须同时配置证书和私钥文件。")
        self.dot_server = None
        self.dot_host = dot_host or host
        self.dot_port = dot_port
        tls_context = None
        if dot_cert_file and dot_key_file:
            if dot_port < 0 or dot_port > 65535:
                raise ValueError("DNS-over-TLS 端口必须为 0 至 65535。")
            if dot_port != 0 and dot_port == port and self.dot_host == host:
                raise ValueError("DNS-over-TLS 与普通 DNS/TCP 不能监听同一地址和端口。")
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.options |= ssl.OP_NO_COMPRESSION
            try:
                tls_context.load_cert_chain(dot_cert_file, dot_key_file)
            except (OSError, ssl.SSLError) as exc:
                raise ValueError(f"DNS-over-TLS 证书或私钥无法加载：{exc}") from exc
        last_error = None
        for _ in range(128 if port == 0 else 1):
            udp_server = None
            tcp_server = None
            try:
                udp_server = _UDPServer(
                    (host, port),
                    _UDPHandler,
                    worker_count=udp_worker_count,
                    receive_buffer_bytes=udp_socket_receive_buffer_bytes,
                )
                chosen_port = int(udp_server.server_address[1])
                tcp_server = _AsyncDNSStreamServer((host, chosen_port), worker_count=stream_worker_count)
            except OSError as exc:
                if tcp_server is not None:
                    tcp_server.server_close()
                if udp_server is not None:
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
        self.udp_server.transport = "udp"
        self.tcp_server.transport = "tcp"
        self.udp_server.proxy_protocol = proxy_protocol
        self.tcp_server.proxy_protocol = proxy_protocol
        if tls_context:
            try:
                self.dot_server = _AsyncDNSStreamServer(
                    (self.dot_host, dot_port), tls_context=tls_context, worker_count=stream_worker_count
                )
                self.dot_server.runtime = self
                self.dot_server.transport = "dot"
                self.dot_port = int(self.dot_server.server_address[1])
            except OSError:
                self.udp_server.server_close()
                self.tcp_server.server_close()
                raise
        self.threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._log_queue: queue.Queue[tuple[str, object]] = queue.Queue(maxsize=10000)
        self._log_lock = threading.Lock()
        self._log_accepting = False
        self._log_thread: threading.Thread | None = None
        self._query_log_write_errors = 0
        self._query_log_dropped = 0
        self._response_cache: OrderedDict[tuple, tuple[bytes, tuple[int, ...], float, float]] = OrderedDict()
        self._policy_response_cache_local = threading.local()
        self._policy_match_cache_local = threading.local()
        self._policy_response_cache_shared: OrderedDict = OrderedDict()
        self._policy_response_cache_shared_lock = threading.Lock()
        self._authoritative_cache_lock = threading.Lock()
        self._authoritative_response_cache: dict[tuple, tuple[bytes, tuple[int, ...], float, float]] = {}
        self._inflight_queries_lock = threading.Lock()
        self._inflight_queries: dict[tuple, _InFlightDNSQuery] = {}
        self._cache_hits = 0
        self._cache_misses = 0
        self._cache_coalesced_queries = 0
        self._server_offsets: dict[str, int] = {}
        self._upstream_server_failures: dict[tuple, tuple[int, float]] = {}
        self._upstream_server_stats: OrderedDict[tuple, dict] = OrderedDict()
        self._upstream_stats_path = self.db_path.with_name(f"{self.db_path.stem}.upstream-latency.json")
        self._upstream_stats_dirty = False
        self._upstream_stats_generation = 0
        self._upstream_stats_stop = threading.Event()
        self._upstream_stats_thread: threading.Thread | None = None
        self._upstream_result_counters = {
            transport: {"attempts": 0, "responses": 0, "transport_errors": 0, "servfails": 0}
            for transport in DNS_UPSTREAM_QUERY_TRANSPORTS
        }
        self._policy_offsets: dict[int, int] = {}
        self._query_config_lock = threading.Lock()
        self._query_config_snapshot: tuple[float, dict | None] = (0.0, None)
        self._blocklist_cache_lock = threading.Lock()
        self._blocklist_cache_snapshot: tuple[bool, list[dict]] = (False, [])
        self._query_count = 0
        self._query_duration_lock = threading.Lock()
        self._upstream_query_duration_lock = threading.Lock()
        self._worker_dispatch_wait_lock = threading.Lock()
        self._handler_duration_lock = threading.Lock()
        self._query_duration_bins = {transport: [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1) for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._query_duration_sums = {transport: 0.0 for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._upstream_query_duration_bins = {transport: [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1) for transport in DNS_UPSTREAM_QUERY_TRANSPORTS}
        self._upstream_query_duration_sums = {transport: 0.0 for transport in DNS_UPSTREAM_QUERY_TRANSPORTS}
        self._worker_dispatch_wait_bins = {transport: [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1) for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._worker_dispatch_wait_sums = {transport: 0.0 for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._handler_duration_bins = {transport: [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1) for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._handler_duration_sums = {transport: 0.0 for transport in DNS_QUERY_DURATION_TRANSPORTS}
        self._health_stop = threading.Event()
        self._health_thread: threading.Thread | None = None
        self._health_checked_at: dict[int, float] = {}
        self._health_configs: dict[int, tuple[str, int, int]] = {}
        self._target_health: dict[int, dict[str, bool]] = {}
        self._query_config_registry_key = str(self.db_path.expanduser().resolve())
        with _RUNTIME_REGISTRY_LOCK:
            _RUNTIME_REGISTRY.setdefault(self._query_config_registry_key, weakref.WeakSet()).add(self)

    def start(self) -> None:
        self._query_config()
        self._load_upstream_server_stats()
        with self._log_lock:
            self._log_accepting = True
            self._log_thread = threading.Thread(target=self._log_loop, name="dns-runtime-log-writer", daemon=True)
            self._log_thread.start()
        self._upstream_stats_stop.clear()
        self._upstream_stats_thread = threading.Thread(
            target=self._upstream_stats_persist_loop, name="dns-runtime-upstream-stats", daemon=True
        )
        self._upstream_stats_thread.start()
        servers = [("udp", self.udp_server), ("tcp", self.tcp_server)]
        if self.dot_server:
            servers.append(("dot", self.dot_server))
        for label, server in servers:
            thread = threading.Thread(target=server.serve_forever, name=f"dns-runtime-{label}", daemon=True)
            thread.start()
            self.threads.append(thread)
        self._health_stop.clear()
        self._health_thread = threading.Thread(target=self._health_loop, name="dns-runtime-health", daemon=True)
        self._health_thread.start()

    def stop(self) -> None:
        self._health_stop.set()
        for server in (self.udp_server, self.tcp_server, self.dot_server):
            if server is None:
                continue
            server.shutdown()
            server.server_close()
        self._close_all_dot_tls_connections()
        self._close_all_doh_clients()
        for thread in self.threads:
            thread.join(timeout=2)
        if self._health_thread:
            self._health_thread.join(timeout=2)
        if self._upstream_stats_thread:
            self._upstream_stats_stop.set()
            self._upstream_stats_thread.join(timeout=2)
            self._persist_upstream_server_stats()
        if self._log_thread and self._log_thread.is_alive():
            stopped = threading.Event()
            with self._log_lock:
                self._log_accepting = False
                self._log_queue.put(("stop", stopped))
            stopped.wait(10)
            self._log_thread.join(timeout=2)

    def _load_upstream_server_stats(self) -> None:
        try:
            if self._upstream_stats_path.stat().st_size > 1_048_576:
                return
            payload = json.loads(self._upstream_stats_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            return
        if not isinstance(payload, dict) or payload.get("version") != 1 or not isinstance(payload.get("entries"), list):
            return
        now_wall = time.time()
        now_monotonic = time.monotonic()
        restored = []
        for entry in payload["entries"][:UPSTREAM_SERVER_STATS_MAX_ENTRIES]:
            if not isinstance(entry, dict):
                continue
            key = entry.get("key")
            latency = entry.get("recent_latency_ms")
            observed_at = entry.get("observed_at")
            if (
                not isinstance(key, list) or len(key) != 7
                or not isinstance(key[0], str) or not isinstance(key[1], str) or key[1] not in DNS_UPSTREAM_QUERY_TRANSPORTS
                or not isinstance(key[2], str) or not isinstance(key[3], int) or isinstance(key[3], bool)
                or not 1 <= key[3] <= 65535
                or not isinstance(key[4], str) or not isinstance(key[5], str) or not isinstance(key[6], str)
                or not isinstance(latency, (int, float)) or isinstance(latency, bool)
                or not isinstance(observed_at, (int, float)) or isinstance(observed_at, bool)
            ):
                continue
            try:
                latency = float(latency)
                observed_at = float(observed_at)
            except (OverflowError, ValueError):
                continue
            if not math.isfinite(latency) or latency < 0 or not math.isfinite(observed_at):
                continue
            age = now_wall - observed_at
            if age < -5 or age > UPSTREAM_LATENCY_STALE_SECONDS:
                continue
            age = max(0.0, age)
            rcode = entry.get("last_rcode", "")
            if not isinstance(rcode, str) or rcode == dns.rcode.to_text(dns.rcode.SERVFAIL):
                continue
            restored.append((tuple(key), {
                "attempts": 0,
                "responses": 0,
                "transport_errors": 0,
                "servfails": 0,
                "last_rcode": rcode,
                "last_error": "",
                "last_latency_ms": round(float(latency), 2),
                "average_latency_ms": round(float(latency), 2),
                "recent_latency_ms": round(float(latency), 2),
                "last_latency_at": now_monotonic - age,
                "latency_history": [],
                "latency_bucket_counts": [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1),
            }))
        with self._lock:
            for key, stats in restored:
                self._upstream_server_stats[key] = stats
                self._upstream_server_stats.move_to_end(key)
            while len(self._upstream_server_stats) > UPSTREAM_SERVER_STATS_MAX_ENTRIES:
                self._upstream_server_stats.popitem(last=False)

    def _persist_upstream_server_stats(self) -> None:
        with self._lock:
            if not self._upstream_stats_dirty:
                return
            generation = self._upstream_stats_generation
            now_monotonic = time.monotonic()
            now_wall = time.time()
            entries = []
            for key, stats in self._upstream_server_stats.items():
                latency = stats.get("recent_latency_ms")
                observed = stats.get("last_latency_at")
                rcode = stats.get("last_rcode", "")
                if (
                    stats.get("last_error") or rcode == dns.rcode.to_text(dns.rcode.SERVFAIL)
                    or latency is None or observed is None or now_monotonic - observed > UPSTREAM_LATENCY_STALE_SECONDS
                    or not isinstance(latency, (int, float)) or not math.isfinite(latency) or latency < 0
                ):
                    continue
                entries.append({
                    "key": list(key),
                    "recent_latency_ms": float(latency),
                    "last_rcode": str(rcode),
                    "observed_at": now_wall - max(0.0, now_monotonic - observed),
                })
            payload = {"version": 1, "entries": entries[-UPSTREAM_SERVER_STATS_MAX_ENTRIES:]}
        temporary_path = None
        try:
            self._upstream_stats_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self._upstream_stats_path.parent,
                prefix=f".{self._upstream_stats_path.name}.", suffix=".tmp", delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                json.dump(payload, temporary_file, separators=(",", ":"), allow_nan=False)
                temporary_file.flush()
                os.fsync(temporary_file.fileno())
            os.replace(temporary_path, self._upstream_stats_path)
        except (OSError, TypeError, ValueError):
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return
        with self._lock:
            if generation == self._upstream_stats_generation:
                self._upstream_stats_dirty = False

    def _upstream_stats_persist_loop(self) -> None:
        while not self._upstream_stats_stop.wait(UPSTREAM_STATS_PERSIST_INTERVAL_SECONDS):
            self._persist_upstream_server_stats()

    def info(self) -> dict:
        display_host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        result = {
            "running": len(self.threads) == (3 if self.dot_server else 2) and all(thread.is_alive() for thread in self.threads),
            "host": self.host,
            "port": self.port,
            "endpoint": f"{display_host}:{self.port}",
            "proxy_protocol": self.proxy_protocol,
            "transports": ["udp", "tcp"] + (["dot"] if self.dot_server else []),
            "query_count": self._query_count,
            "udp_receive_buffer_requested_bytes": self.udp_server.receive_buffer_requested_bytes,
            "udp_receive_buffer_effective_bytes": self.udp_server.receive_buffer_effective_bytes,
            "udp_receive_buffer_warning": self.udp_server.receive_buffer_warning,
        }
        result["query_duration_stats"] = self.query_duration_stats()
        result["upstream_query_duration_stats"] = self.upstream_query_duration_stats()
        result.update({f"udp_{key}": value for key, value in self.udp_server.stats().items()})
        result.update({f"tcp_{key}": value for key, value in self.tcp_server.stats().items()})
        if self.dot_server:
            result.update({f"dot_{key}": value for key, value in self.dot_server.stats().items()})
            display_dot_host = f"[{self.dot_host}]" if ":" in self.dot_host and not self.dot_host.startswith("[") else self.dot_host
            result["dot_endpoint"] = f"{display_dot_host}:{self.dot_port}"
        try:
            with self._connect() as db:
                policies = db.execute("SELECT id,name,domain,target,probe_port,probe_interval,probe_type,probe_path FROM policies WHERE status=? AND action_type='answer_pool' AND probe_port>0", (ACTIVE_STATUS,)).fetchall()
        except sqlite3.Error:
            policies = []
        with self._lock:
            result["query_log_queue_depth"] = self._log_queue.qsize()
            result["query_log_write_errors"] = self._query_log_write_errors
            result["query_log_dropped"] = self._query_log_dropped
            result["cache_entries"] = len(self._response_cache)
            result["cache_hits"] = self._cache_hits
            result["cache_misses"] = self._cache_misses
            result["cache_coalesced_queries"] = self._cache_coalesced_queries
            health_state = {}
            for row in policies:
                status = self._target_health.get(row["id"], {}) if self._health_configs.get(row["id"]) == self._probe_signature(row) else {}
                health_state[str(row["id"])] = {
                    "name": row["name"],
                    "port": row["probe_port"],
                    "interval_seconds": row["probe_interval"],
                    "type": row["probe_type"],
                    "path": row["probe_path"],
                    "healthy": [address for address in row["target"].split(",") if status.get(address) is True],
                    "unhealthy": [address for address in row["target"].split(",") if status.get(address) is False],
                    "unknown": [address for address in row["target"].split(",") if address not in status],
                }
            result["target_health"] = health_state
        return result

    def clear_response_cache(self) -> int:
        with self._lock:
            cleared_entries = len(self._response_cache)
            self._response_cache.clear()
            return cleared_entries

    @staticmethod
    def _probe_signature(policy: dict) -> tuple:
        return (policy["domain"], policy["target"], policy["probe_port"], policy["probe_interval"], policy["probe_type"], policy["probe_path"])

    @staticmethod
    def _probe_target(address: str, port: int, probe_type: str, path: str, host: str) -> bool:
        if probe_type == "http":
            connection = http.client.HTTPConnection(address, port, timeout=0.5)
            try:
                connection.request("GET", path, headers={"Host": host, "Connection": "close"})
                response = connection.getresponse()
                response.read(1024)
                return 200 <= response.status < 300
            except (OSError, http.client.HTTPException):
                return False
            finally:
                connection.close()
        try:
            with socket.create_connection((address, port), timeout=0.3):
                return True
        except OSError:
            return False

    def _record_query_duration(self, transport: str, duration: float) -> None:
        self._record_duration(self._query_duration_lock, self._query_duration_bins, self._query_duration_sums, transport, duration)

    def _record_worker_dispatch_wait(self, transport: str, duration: float) -> None:
        self._record_duration(self._worker_dispatch_wait_lock, self._worker_dispatch_wait_bins, self._worker_dispatch_wait_sums, transport, duration)

    def _record_handler_duration(self, transport: str, duration: float) -> None:
        self._record_duration(self._handler_duration_lock, self._handler_duration_bins, self._handler_duration_sums, transport, duration)

    def _record_duration(self, lock: threading.Lock, bins_by_transport: dict[str, list[int]], sums_by_transport: dict[str, float], transport: str, duration: float) -> None:
        if transport not in bins_by_transport:
            return
        value = max(0.0, duration)
        bucket = bisect.bisect_left(DNS_QUERY_DURATION_BUCKETS, value)
        with lock:
            bins_by_transport[transport][bucket] += 1
            sums_by_transport[transport] += value

    def _duration_stats(self, lock: threading.Lock, bins_by_transport: dict[str, list[int]], sums_by_transport: dict[str, float]) -> dict[str, dict]:
        with lock:
            stats = {}
            for transport, bins in bins_by_transport.items():
                cumulative = []
                count = 0
                for bucket_count in bins[:-1]:
                    count += bucket_count
                    cumulative.append(count)
                count += bins[-1]
                def percentile_upper_bound(fraction: float) -> float | None:
                    if count == 0:
                        return None
                    rank = math.ceil(count * fraction)
                    return next((
                        DNS_QUERY_DURATION_BUCKETS[index]
                        for index, cumulative_count in enumerate(cumulative)
                        if cumulative_count >= rank
                    ), None)

                stats[transport] = {
                    "buckets": cumulative,
                    "count": count,
                    "sum": sums_by_transport[transport],
                    "mean_seconds": sums_by_transport[transport] / count if count else None,
                    "p50_upper_bound_seconds": percentile_upper_bound(0.50),
                    "p95_upper_bound_seconds": percentile_upper_bound(0.95),
                }
            return stats

    def query_duration_stats(self) -> dict[str, dict]:
        return self._duration_stats(self._query_duration_lock, self._query_duration_bins, self._query_duration_sums)

    def upstream_query_duration_stats(self) -> dict[str, dict]:
        return self._duration_stats(self._upstream_query_duration_lock, self._upstream_query_duration_bins, self._upstream_query_duration_sums)

    def worker_dispatch_wait_stats(self) -> dict[str, dict]:
        return self._duration_stats(self._worker_dispatch_wait_lock, self._worker_dispatch_wait_bins, self._worker_dispatch_wait_sums)

    def handler_duration_stats(self) -> dict[str, dict]:
        return self._duration_stats(self._handler_duration_lock, self._handler_duration_bins, self._handler_duration_sums)

    def _health_loop(self) -> None:
        while not self._health_stop.is_set():
            try:
                with self._connect() as db:
                    policies = [dict(row) for row in db.execute(
                        "SELECT id,domain,target,probe_port,probe_interval,probe_type,probe_path FROM policies WHERE status=? AND action_type='answer_pool' AND probe_port>0",
                        (ACTIVE_STATUS,),
                    )]
                active_ids = {row["id"] for row in policies}
                signatures = {row["id"]: self._probe_signature(row) for row in policies}
                now = time.monotonic()
                due = []
                with self._lock:
                    self._health_checked_at = {key: value for key, value in self._health_checked_at.items() if key in active_ids}
                    self._health_configs = {key: value for key, value in self._health_configs.items() if key in active_ids}
                    self._target_health = {key: value for key, value in self._target_health.items() if key in active_ids}
                    for row in policies:
                        policy_id = row["id"]
                        signature = signatures[policy_id]
                        if self._health_configs.get(policy_id) != signature:
                            self._health_configs[policy_id] = signature
                            self._health_checked_at.pop(policy_id, None)
                            self._target_health.pop(policy_id, None)
                        if now - self._health_checked_at.get(policy_id, 0) >= row["probe_interval"]:
                            self._health_checked_at[policy_id] = now
                            due.append(row)
                for row in due:
                    addresses = row["target"].split(",")
                    host = row["domain"][2:] if row["domain"].startswith("*.") else row["domain"]
                    with ThreadPoolExecutor(max_workers=min(len(addresses), 16)) as pool:
                        statuses = dict(zip(addresses, pool.map(lambda address: self._probe_target(address, row["probe_port"], row["probe_type"], row["probe_path"], host), addresses)))
                    with self._lock:
                        self._target_health[row["id"]] = statuses
            except (OSError, sqlite3.Error):
                pass
            self._health_stop.wait(0.5)

    def _healthy_policy_addresses(self, policy: dict) -> list[str]:
        addresses = policy["target"].split(",")
        if not policy.get("probe_port"):
            return addresses
        with self._lock:
            status = self._target_health.get(policy["id"], {}) if self._health_configs.get(policy["id"]) == self._probe_signature(policy) else {}
            return [address for address in addresses if status.get(address) is not False]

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

    def invalidate_query_config(self) -> None:
        with _RUNTIME_REGISTRY_LOCK:
            runtimes = tuple(_RUNTIME_REGISTRY.get(self._query_config_registry_key, ()))
        for runtime in runtimes or (self,):
            with runtime._query_config_lock:
                runtime._query_config_snapshot = (0.0, None)
            with runtime._blocklist_cache_lock:
                runtime._blocklist_cache_snapshot = (False, [])
            with runtime._authoritative_cache_lock:
                runtime._authoritative_response_cache = {}

    def _query_config(self) -> dict:
        _loaded_at, cached = self._query_config_snapshot
        if cached is not None:
            return cached
        with self._query_config_lock:
            _loaded_at, cached = self._query_config_snapshot
            if cached is not None:
                return cached
            with self._connect() as db:
                policies = [dict(row) for row in db.execute("SELECT * FROM policies WHERE status=?", (ACTIVE_STATUS,))]
                zones = [dict(row) for row in db.execute("SELECT * FROM zones WHERE status='启用'")]
                records_by_zone: dict[int, list[dict]] = {}
                for row in db.execute(
                    "SELECT zone_records.* FROM zone_records JOIN zones ON zones.id=zone_records.zone_id WHERE zones.status='启用'"
                ):
                    records_by_zone.setdefault(row["zone_id"], []).append(dict(row))
                for zone in zones:
                    records = records_by_zone.get(zone["id"], [])
                    records_by_owner: dict[str, list[dict]] = {}
                    rrset_values_by_owner: dict[str, dict[tuple[str, int], list[str]]] = {}
                    existing_names = {zone["name"].lower() + "."}
                    delegations_by_owner: dict[str, list[dict]] = {}
                    zone_name = zone["name"].lower()
                    for record in records:
                        record_owner = record["owner"].lower()
                        records_by_owner.setdefault(record_owner, []).append(record)
                        rrset_values_by_owner.setdefault(record_owner, {}).setdefault(
                            (record["type"], record["ttl"]), [],
                        ).append(record["value"])
                        current = record_owner.rstrip(".")
                        while current == zone_name or current.endswith("." + zone_name):
                            existing_names.add(current + ".")
                            if current == zone_name:
                                break
                            current = current.split(".", 1)[1]
                        delegated_owner = record_owner.rstrip(".")
                        if record["type"] == "NS" and delegated_owner != zone_name:
                            delegations_by_owner.setdefault(delegated_owner, []).append(record)
                    rrsets_by_owner = {}
                    for record_owner, grouped in rrset_values_by_owner.items():
                        by_type: dict[str, list[dns.rrset.RRset]] = {}
                        for (record_type, ttl), values in grouped.items():
                            by_type.setdefault(record_type, []).append(
                                dns.rrset.from_text(record_owner, ttl, "IN", record_type, *values)
                            )
                        rrsets_by_owner[record_owner] = {
                            "all": tuple(rrset for rrsets in by_type.values() for rrset in rrsets),
                            "by_type": {record_type: tuple(rrsets) for record_type, rrsets in by_type.items()},
                        }
                    zone["records"] = records
                    zone["records_by_owner"] = records_by_owner
                    zone["rrsets_by_owner"] = rrsets_by_owner
                    zone["existing_names"] = existing_names
                    zone["delegations_by_owner"] = delegations_by_owner
                groups: dict[str, dict] = {}
                default_group = None
                for row in db.execute("SELECT * FROM upstream_groups"):
                    group = {**dict(row), "servers": json.loads(row["servers_json"])}
                    group["_cache_server_key"] = tuple(
                        (server["address"], server["port"], server.get("bootstrap_address", ""))
                        for server in group["servers"]
                    )
                    groups[group["name"]] = group
                    if group["is_default"]:
                        default_group = group
            for row in policies:
                try:
                    if row["action_type"] == "answer":
                        row["_answer_rdata"] = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, row["target"])
                        if not row["domain"].startswith("*."):
                            owner = dns.name.from_text(row["domain"].rstrip(".") + ".")
                            row["_answer_rrset"] = dns.rrset.from_rdata(owner, row["ttl"], row["_answer_rdata"])
                    elif row["action_type"] == "answer_aaaa":
                        row["_answer_rdata"] = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.AAAA, row["target"])
                        if not row["domain"].startswith("*."):
                            owner = dns.name.from_text(row["domain"].rstrip(".") + ".")
                            row["_answer_rrset"] = dns.rrset.from_rdata(owner, row["ttl"], row["_answer_rdata"])
                    elif row["action_type"] == "answer_pool":
                        first_address = row["target"].split(",", 1)[0]
                        rdtype = dns.rdatatype.AAAA if ":" in first_address else dns.rdatatype.A
                        row["_answer_rdata_by_address"] = {
                            address: dns.rdata.from_text(dns.rdataclass.IN, rdtype, address)
                            for address in row["target"].split(",")
                        }
                except (dns.exception.DNSException, ValueError):
                    # Keep serving legacy or manually edited rows through the normal parser path.
                    row.pop("_answer_rdata", None)
                    row.pop("_answer_rdata_by_address", None)
            exact_policies: dict[str, list[tuple[dict, ipaddress.IPv4Network | ipaddress.IPv6Network, bool, str]]] = {}
            suffix_policies: dict[str, list[tuple[dict, ipaddress.IPv4Network | ipaddress.IPv6Network, bool, str]]] = {}
            for row in policies:
                domain = row["domain"].rstrip(".").lower()
                suffix_policy = domain.startswith("*.")
                root = domain[2:] if suffix_policy else domain
                try:
                    network = ipaddress.ip_network(row["network"], strict=False)
                except ValueError:
                    continue
                index = suffix_policies if suffix_policy else exact_policies
                index.setdefault(root, []).append((row, network, suffix_policy, root))
            cached = {
                "policies": policies,
                "has_dynamic_policies": any(row["schedule_json"] or row["expires_on"] for row in policies),
                "exact_policies": exact_policies,
                "suffix_policies": suffix_policies,
                "exact_policy_network_indexes": self._build_policy_network_indexes(exact_policies),
                "suffix_policy_network_indexes": self._build_policy_network_indexes(suffix_policies),
                "zones": zones,
                "zones_by_name": {zone["name"].lower(): zone for zone in zones},
                "groups": groups,
                "default_group": default_group,
            }
            self._query_config_snapshot = (time.monotonic(), cached)
            return cached

    @staticmethod
    def _build_policy_network_indexes(
        policies_by_domain: dict[str, list[tuple]],
    ) -> dict[str, dict]:
        indexes = {}
        for domain, entries in policies_by_domain.items():
            if len(entries) < POLICY_NETWORK_INDEX_THRESHOLD:
                continue
            networks_by_family = {}
            for entry in entries:
                network = entry[1]
                prefix_length = network.prefixlen
                mask = ((1 << prefix_length) - 1) << (network.max_prefixlen - prefix_length) if prefix_length else 0
                by_prefix = networks_by_family.setdefault(network.version, {})
                by_prefix.setdefault(mask, {}).setdefault(int(network.network_address), []).append(entry)
            indexes[domain] = {
                version: tuple((mask, network_map) for mask, network_map in by_prefix.items())
                for version, by_prefix in networks_by_family.items()
            }
        return indexes

    @staticmethod
    def _schedule_is_active(schedule_json: str, now: datetime) -> bool:
        if not schedule_json:
            return True
        try:
            schedule = json.loads(schedule_json)
            if not isinstance(schedule, dict) or set(schedule) != {"weekdays", "start", "end"}:
                return False
            weekdays = schedule["weekdays"]
            start_text = schedule["start"]
            end_text = schedule["end"]
            if (not isinstance(weekdays, list) or not weekdays
                    or any(isinstance(day, bool) or not isinstance(day, int) or day < 1 or day > 7 for day in weekdays)
                    or len(set(weekdays)) != len(weekdays)
                    or not isinstance(start_text, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", start_text)
                    or not isinstance(end_text, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", end_text)
                    or start_text == end_text):
                return False
            weekdays = set(weekdays)
            start_hour, start_minute = map(int, start_text.split(":"))
            end_hour, end_minute = map(int, end_text.split(":"))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return False
        current = now.hour * 60 + now.minute
        start = start_hour * 60 + start_minute
        end = end_hour * 60 + end_minute
        weekday = now.isoweekday()
        if start < end:
            return weekday in weekdays and start <= current < end
        if current >= start:
            return weekday in weekdays
        previous_weekday = ((weekday - 2) % 7) + 1
        return current < end and previous_weekday in weekdays

    def _matching_policies(
        self,
        client_ip: str,
        qname: str,
        qtype: str,
        now: datetime | None = None,
        config: dict | None = None,
        active_blocklists: list[dict] | None = None,
    ) -> list[dict]:
        qname = qname.rstrip(".")
        if not qname.isascii():
            qname = qname.encode("idna").decode("ascii")
        qname = qname.lower()
        local_now = now
        config = config if config is not None else self._query_config()
        exact_policies = config["exact_policies"]
        suffix_policies = config["suffix_policies"]
        policy_groups = []
        exact_entries = exact_policies.get(qname, ())
        if exact_entries:
            exact_indexes = config.get("exact_policy_network_indexes", {})
            policy_groups.append((exact_entries, exact_indexes.get(qname)))
        if suffix_policies:
            labels = qname.split(".")
            suffix_indexes = config.get("suffix_policy_network_indexes", {})
            for index in range(1, len(labels)):
                root = ".".join(labels[index:])
                entries = suffix_policies.get(root, ())
                if entries:
                    policy_groups.append((entries, suffix_indexes.get(root)))
        active_blocklists = active_blocklists if active_blocklists is not None else self._active_blocklists()
        if not policy_groups and not active_blocklists:
            return []
        try:
            client = _parse_client_ip(client_ip)
        except ipaddress.AddressValueError:
            return []
        client_addresses = [client]
        if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped:
            client_addresses.append(client.ipv4_mapped)
        matching_policy_entries = []
        for entries, network_index in policy_groups:
            if network_index is None:
                matching_policy_entries.extend((entry, False) for entry in entries)
                continue
            for address in client_addresses:
                for mask, network_map in network_index.get(address.version, ()):
                    matching_policy_entries.extend((entry, True) for entry in network_map.get(int(address) & mask, ()))

        candidates = []
        for (row, network, suffix_policy, root), network_matched in matching_policy_entries:
            if row["schedule_json"] or row["expires_on"]:
                if local_now is None:
                    local_now = datetime.now().astimezone()
                if not self._schedule_is_active(row["schedule_json"], local_now):
                    continue
                if row["expires_on"] and row["expires_on"] < local_now.date().isoformat():
                    continue
            if not network_matched and not any(address.version == network.version and address in network for address in client_addresses):
                continue
            if row["action_type"] in {"answer", "answer_aaaa", "answer_pool"}:
                pool_aaaa = row["action_type"] == "answer_pool" and ":" in row["target"].split(",", 1)[0]
                expected_qtype = "AAAA" if row["action_type"] == "answer_aaaa" or pool_aaaa else "A"
                if qtype != expected_qtype:
                    continue
            candidates.append({**dict(row), "prefix": network.prefixlen, "exact": not suffix_policy, "domain_length": len(root)})
        if active_blocklists:
            labels = qname.split(".")
            roots = [".".join(labels[index:]) for index in range(len(labels) - 1)]
            for source in active_blocklists:
                matched_domain = next((root for root in roots if root in source["domains"]), None)
                if matched_domain is None or (source["match_mode"] == "exact" and matched_domain != qname):
                    continue
                matching_networks = [network for network in source["networks"] if any(address.version == network.version and address in network for address in client_addresses)]
                if not matching_networks:
                    continue
                candidates.append({
                    "id": -source["id"], "name": f"威胁域名库：{source['name']}", "domain": matched_domain,
                    "network": ", ".join(source["client_networks"]), "line": "威胁域名库", "priority": source["priority"],
                    "action_type": "block_nxdomain", "target": source["name"], "ttl": 30, "status": ACTIVE_STATUS,
                    "prefix": max(network.prefixlen for network in matching_networks), "exact": source["match_mode"] == "exact",
                    "domain_length": len(matched_domain), "_blocklist": True,
                })
        candidates.sort(key=lambda row: (-row["priority"], -row["prefix"], -int(row["exact"]), -row["domain_length"], row["id"]))
        return candidates

    def _cached_matching_policies(
        self,
        client_ip: str,
        qname: str,
        qtype: str,
        *,
        config: dict,
        active_blocklists: list[dict] | None,
    ) -> list[dict]:
        active_blocklists = active_blocklists if active_blocklists is not None else self._active_blocklists()
        cache_local = getattr(self, "_policy_match_cache_local", None)
        if cache_local is None:
            cache_local = threading.local()
            self._policy_match_cache_local = cache_local
        cache = getattr(cache_local, "matches", None)
        if cache is None:
            cache = OrderedDict()
            cache_local.matches = cache
        if (
            getattr(cache_local, "config", None) is not config
            or getattr(cache_local, "active_blocklists", None) is not active_blocklists
        ):
            cache.clear()
            cache_local.config = config
            cache_local.active_blocklists = active_blocklists

        if config.get("has_dynamic_policies"):
            return self._matching_policies(
                client_ip, qname, qtype, config=config, active_blocklists=active_blocklists,
            )

        cache_qname = qname.rstrip(".")
        if not cache_qname.isascii():
            cache_qname = cache_qname.encode("idna").decode("ascii")
        cache_key = (client_ip, cache_qname.lower(), qtype)
        cached = cache.get(cache_key)
        if cached is not None:
            cache.move_to_end(cache_key)
            return cached

        matches = self._matching_policies(
            client_ip, qname, qtype, config=config, active_blocklists=active_blocklists,
        )
        if (
            len(matches) <= DNS_POLICY_MATCH_CACHE_MAX_MATCHES
            and all(policy.get("action_type") != "answer_pool" for policy in matches)
        ):
            cache[cache_key] = matches
            cache.move_to_end(cache_key)
            while len(cache) > DNS_POLICY_MATCH_CACHE_MAX_ENTRIES:
                cache.popitem(last=False)
        return matches

    def _active_blocklists(self) -> list[dict]:
        loaded, cached = self._blocklist_cache_snapshot
        if loaded:
            return cached
        with self._blocklist_cache_lock:
            loaded, cached = self._blocklist_cache_snapshot
            if loaded:
                return cached
            with self._connect() as db:
                rows = db.execute("SELECT id,name,match_mode,client_networks_json,priority,domains_json FROM domain_blocklists WHERE status='启用'").fetchall()
            cache = []
            for row in rows:
                try:
                    networks = tuple(ipaddress.ip_network(value, strict=False) for value in json.loads(row["client_networks_json"]))
                    domains = frozenset(json.loads(row["domains_json"]))
                except (ValueError, TypeError, json.JSONDecodeError):
                    continue
                cache.append({"id": row["id"], "name": row["name"], "match_mode": row["match_mode"], "client_networks": [str(value) for value in networks], "networks": networks, "priority": row["priority"], "domains": domains})
            self._blocklist_cache_snapshot = (True, cache)
            return cache

    def _recursion_allowed(self, client_ip: str) -> bool:
        networks = self.recursion_allow_networks
        cache_key = getattr(self, "_recursion_network_cache_key", None)
        if cache_key is None or cache_key.networks is not networks:
            cache_key = _RecursionNetworkCacheKey(networks)
            self._recursion_network_cache_key = cache_key
        return _recursion_allowed_for_client(cache_key, client_ip)

    def _matching_zone(self, qname: str, config: dict | None = None) -> dict | None:
        config = config if config is not None else self._query_config()
        zones_by_name = config["zones_by_name"]
        if not zones_by_name:
            return None
        normalized = qname.rstrip(".").lower()
        labels = normalized.split(".")
        for index in range(len(labels)):
            zone = zones_by_name.get(".".join(labels[index:]))
            if zone is not None:
                return zone
        return None

    @staticmethod
    def _transfer_client_allowed(client_ip: str, cidrs: str) -> bool:
        try:
            client = ipaddress.ip_address(client_ip.split("%", 1)[0])
        except ValueError:
            return False
        addresses = [client]
        if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped:
            addresses.append(client.ipv4_mapped)
        for value in cidrs.split(","):
            try:
                network = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError:
                continue
            if any(address.version == network.version and address in network for address in addresses):
                return True
        return False

    def _transfer_tsig_keyring(self) -> dict:
        with self._connect() as db:
            rows = db.execute(
                "SELECT transfer_tsig_key_name,transfer_tsig_secret FROM zones "
                "WHERE transfer_tsig_key_name<>'' AND transfer_tsig_secret<>''"
            ).fetchall()
        return dns.tsigkeyring.from_text({row[0]: row[1] for row in rows})

    def _zone_snapshot(self, zone_id: int, serial: int) -> list[dict] | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT records_json FROM zone_history WHERE zone_id=? AND serial=?",
                (zone_id, serial),
            ).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _transfer_rrsets(records: list[dict]) -> list[dns.rrset.RRset]:
        grouped = {}
        for record in records:
            key = (record["owner"], record["type"], record["ttl"])
            grouped.setdefault(key, []).append(record["value"])
        return [
            dns.rrset.from_text(owner, ttl, "IN", record_type, *values)
            for (owner, record_type, ttl), values in grouped.items()
        ]

    def authoritative_transfer(self, wire: bytes, client_ip: str) -> list[bytes] | None:
        if len(wire) < 12:
            return None
        try:
            flags = struct.unpack_from("!H", wire, 2)[0]
            question_count = struct.unpack_from("!H", wire, 4)[0]
            if flags & 0x7800 or question_count != 1:
                return None
            _qname, name_length = dns.name.from_wire(wire, 12)
            question_offset = 12 + name_length
            if len(wire) < question_offset + 4:
                return None
            rdtype = struct.unpack_from("!H", wire, question_offset)[0]
        except (dns.exception.DNSException, struct.error):
            return None
        if rdtype not in {dns.rdatatype.AXFR, dns.rdatatype.IXFR}:
            return None
        try:
            keyring = self._transfer_tsig_keyring()
            query = dns.message.from_wire(wire, keyring=keyring or None)
        except dns.exception.DNSException:
            return None
        if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
            return None
        question = query.question[0]

        started = time.monotonic()
        qname = question.name.to_text().rstrip(".").lower()
        zone = self._matching_zone(qname)
        if question.rdclass != dns.rdataclass.IN or zone is None or zone["name"] != qname:
            zone = None
        expected_key_name = zone["transfer_tsig_key_name"] if zone else ""
        if expected_key_name:
            tsig_authorized = bool(
                query.had_tsig
                and query.keyname == dns.name.from_text(expected_key_name)
                and query.keyalgorithm == dns.tsig.default_algorithm
            )
        else:
            tsig_authorized = not query.had_tsig
        authorized = bool(zone and tsig_authorized and self._transfer_client_allowed(client_ip, zone["transfer_allow_cidrs"]))
        response = dns.message.make_response(query, recursion_available=False)
        if not authorized:
            response.set_rcode(dns.rcode.REFUSED)
            self._log(client_ip, qname, dns.rdatatype.to_text(question.rdtype), "区域传送拒绝", zone["name"] if zone else "未授权区域", "REFUSED", (time.monotonic() - started) * 1000)
            return [response.to_wire()]

        origin = zone["name"] + "."
        def soa_for(serial: int) -> dns.rrset.RRset:
            return dns.rrset.from_text(
                origin, zone["default_ttl"], "IN", "SOA",
                f"{zone['mname']} {zone['rname']} {serial} {zone['soa_refresh']} {zone['soa_retry']} {zone['soa_expire']} {zone['default_ttl']}",
            )

        current_soa = soa_for(zone["serial"])
        current_records = [
            {"owner": record["owner"], "type": record["type"], "value": record["value"], "ttl": record["ttl"]}
            for record in zone["records"]
        ]
        if question.rdtype == dns.rdatatype.IXFR and query.authority:
            requested_serial = next(
                (rdata.serial for rrset in query.authority if rrset.rdtype == dns.rdatatype.SOA for rdata in rrset),
                None,
            )
        else:
            requested_serial = None
        if requested_serial is not None and requested_serial == zone["serial"]:
            rrsets = [current_soa]
        elif requested_serial is not None and dns.serial.Serial(zone["serial"]) < dns.serial.Serial(requested_serial):
            rrsets = [current_soa]
        elif requested_serial is not None and (old_records := self._zone_snapshot(zone["id"], requested_serial)) is not None:
            old_keys = {(item["owner"], item["type"], item["value"], item["ttl"]) for item in old_records}
            current_keys = {(item["owner"], item["type"], item["value"], item["ttl"]) for item in current_records}
            deleted = [item for item in old_records if (item["owner"], item["type"], item["value"], item["ttl"]) not in current_keys]
            added = [item for item in current_records if (item["owner"], item["type"], item["value"], item["ttl"]) not in old_keys]
            rrsets = [current_soa, soa_for(requested_serial), *self._transfer_rrsets(deleted), current_soa, *self._transfer_rrsets(added), current_soa]
        else:
            rrsets = [current_soa, *self._transfer_rrsets(current_records), current_soa]
        responses = []

        def new_response(first: bool) -> dns.message.Message:
            message = dns.message.make_response(query, recursion_available=False)
            message.flags |= dns.flags.AA
            if not first:
                message.question.clear()
            if message.want_tsig_sign:
                message.tsig = None
                message.keyring = None
                message.request_mac = b""
                message.want_tsig_sign = False
            return message

        current = new_response(True)
        for rrset in rrsets:
            current.answer.append(rrset)
            if len(current.to_wire()) <= 60000:
                continue
            current.answer.pop()
            responses.append(current)
            current = new_response(False)
            current.answer.append(rrset)
        responses.append(current)
        response_wires = []
        tsig_context = None
        for message in responses:
            if query.had_tsig:
                message.use_tsig(query.keyring, query.keyname, algorithm=query.keyalgorithm)
                message.request_mac = query.mac
                response_wires.append(message.to_wire(multi=True, tsig_ctx=tsig_context))
                tsig_context = message.tsig_ctx
            else:
                response_wires.append(message.to_wire())
        self._log(client_ip, qname, dns.rdatatype.to_text(question.rdtype), "权威区域传送", zone["name"], "NOERROR", (time.monotonic() - started) * 1000)
        return response_wires

    def _authoritative_answer(self, query: dns.message.Message, qname: str, qtype: str, client_ip: str, started: float) -> bytes | None:
        zone = self._matching_zone(qname)
        if zone is None:
            return None
        response = dns.message.make_response(query, recursion_available=False)
        owner = qname.rstrip(".").lower() + "."
        origin = zone["name"] + "."
        rcode = dns.rcode.NOERROR
        action = "权威响应"
        if query.question[0].rdclass != dns.rdataclass.IN:
            response.set_rcode(dns.rcode.REFUSED)
            rcode = dns.rcode.REFUSED
        else:
            bare_owner = owner.rstrip(".")
            labels = bare_owner.split(".")
            records_by_owner = zone["records_by_owner"]
            rrsets_by_owner = zone["rrsets_by_owner"]
            delegated_owner = None
            for index in range(len(labels)):
                candidate = ".".join(labels[index:])
                if candidate in zone["delegations_by_owner"]:
                    delegated_owner = candidate
                    break
            if delegated_owner is not None:
                delegations = zone["delegations_by_owner"][delegated_owner]
                action = "权威委派"
                response.authority.extend(
                    dns.rrset.from_text(delegated_owner + ".", ttl, "IN", "NS", *values)
                    for ttl, values in self._group_zone_records(delegations).items()
                )
                glue: dict[tuple[str, str, int], list[str]] = {}
                delegated_name = dns.name.from_text(delegated_owner + ".")
                for ns_record in delegations:
                    nameserver = dns.name.from_text(ns_record["value"], origin=dns.name.root)
                    if not nameserver.is_subdomain(delegated_name):
                        continue
                    nameserver_owner = nameserver.to_text().lower()
                    for record in records_by_owner.get(nameserver_owner, []):
                        if record["type"] in {"A", "AAAA"}:
                            glue.setdefault((nameserver_owner, record["type"], record["ttl"]), []).append(record["value"])
                for (glue_owner, record_type, ttl), values in glue.items():
                    response.additional.append(dns.rrset.from_text(glue_owner, ttl, "IN", record_type, *values))
            else:
                response.flags |= dns.flags.AA
                if qtype == "SOA" and owner == origin:
                    soa = f"{zone['mname']} {zone['rname']} {zone['serial']} {zone['soa_refresh']} {zone['soa_retry']} {zone['soa_expire']} {zone['default_ttl']}"
                    response.answer.append(dns.rrset.from_text(origin, zone["default_ttl"], "IN", "SOA", soa))
                else:
                    selected_rrsets = self._select_zone_rrsets(rrsets_by_owner.get(owner), qtype)
                    existing_names = zone["existing_names"]
                    owner_exists = owner in existing_names
                    dname_match = None
                    for index in range(1, len(labels)):
                        ancestor = ".".join(labels[index:]) + "."
                        dname_match = next(
                            (record for record in records_by_owner.get(ancestor, []) if record["type"] == "DNAME"),
                            None,
                        )
                        if dname_match:
                            break
                    if dname_match:
                        dname_owner = dns.name.from_text(dname_match["owner"])
                        target = dns.name.from_text(dname_match["value"], origin=dns.name.root)
                        response.answer.append(dns.rrset.from_text(
                            dname_match["owner"], dname_match["ttl"], "IN", "DNAME", dname_match["value"]
                        ))
                        try:
                            replacement = dns.name.Name(dns.name.from_text(owner).labels[:-len(dname_owner.labels)] + target.labels)
                            replacement.to_wire()
                        except dns.name.NameTooLong:
                            response.set_rcode(dns.rcode.YXDOMAIN)
                            rcode = dns.rcode.YXDOMAIN
                        else:
                            response.answer.append(dns.rrset.from_text(
                                owner, dname_match["ttl"], "IN", "CNAME", replacement.to_text()
                            ))
                        action = "权威 DNAME 重定向"
                    else:
                        if not selected_rrsets and not owner_exists:
                            for index in range(1, len(labels)):
                                ancestor = ".".join(labels[index:]) + "."
                                if ancestor not in existing_names:
                                    continue
                                if index == 1:
                                    wildcard_rrsets = rrsets_by_owner.get("*." + ancestor)
                                    if wildcard_rrsets:
                                        owner_exists = True
                                        selected_rrsets = self._select_zone_rrsets(wildcard_rrsets, qtype)
                                break
                    if not dname_match and selected_rrsets:
                        for rrset in selected_rrsets:
                            answer_rrset = rrset.copy()
                            if answer_rrset.name.to_text().lower() != owner:
                                answer_rrset.name = dns.name.from_text(owner)
                            response.answer.append(answer_rrset)
                    elif not dname_match:
                        if not owner_exists:
                            response.set_rcode(dns.rcode.NXDOMAIN)
                            rcode = dns.rcode.NXDOMAIN
                        soa = f"{zone['mname']} {zone['rname']} {zone['serial']} {zone['soa_refresh']} {zone['soa_retry']} {zone['soa_expire']} {zone['default_ttl']}"
                        response.authority.append(dns.rrset.from_text(origin, zone["default_ttl"], "IN", "SOA", soa))
        self._log(client_ip, qname, qtype, action, zone["name"], dns.rcode.to_text(rcode), (time.monotonic() - started) * 1000)
        return response.to_wire()

    @staticmethod
    def _group_zone_records(records: list[dict]) -> dict[int, list[str]]:
        grouped: dict[int, list[str]] = {}
        for record in records:
            grouped.setdefault(record["ttl"], []).append(record["value"])
        return grouped

    @staticmethod
    def _select_zone_rrsets(rrsets: dict | None, qtype: str) -> tuple[dns.rrset.RRset, ...]:
        if rrsets is None:
            return ()
        if qtype == "ANY":
            return rrsets["all"]
        selected = rrsets["by_type"].get(qtype, ())
        if not selected and qtype != "CNAME":
            return rrsets["by_type"].get("CNAME", ())
        return selected

    def _get_group(self, name: str | None = None) -> dict | None:
        config = self._query_config()
        if name is None:
            return config["default_group"]
        return config["groups"].get(name)

    def _ordered_servers(self, group: dict) -> list[dict]:
        servers = group["servers"]
        if not servers:
            return []
        now = time.monotonic()
        with self._lock:
            if group.get("selection_mode", "latency") == "priority":
                available = []
                recovering = []
                cooling_down = []
                for server in servers:
                    key = self._upstream_server_key(group, server)
                    failure = self._upstream_server_failures.get(key)
                    stats = self._upstream_server_stats.get(key)
                    servfail = stats and stats.get("last_rcode") == dns.rcode.to_text(dns.rcode.SERVFAIL)
                    if failure and failure[1] > now:
                        cooling_down.append(server)
                    elif servfail or (failure and failure[0] > 0 and failure[1] > 0):
                        if failure and failure[0] > 0 and failure[1] > 0:
                            self._upstream_server_failures[key] = (failure[0], 0.0)
                        recovering.append(server)
                    else:
                        available.append(server)
                if available or recovering:
                    return available + recovering + cooling_down
                offset = self._server_offsets.get(group["name"], 0)
                self._server_offsets[group["name"]] = offset + 1
                server_offset = offset % len(servers)
                return servers[server_offset:] + servers[:server_offset]

            offset = self._server_offsets.get(group["name"], 0)
            self._server_offsets[group["name"]] = offset + 1
            server_offset = offset % len(servers)
            ordered = servers[server_offset:] + servers[:server_offset]
            rotation_order = {
                self._upstream_server_key(group, server): index
                for index, server in enumerate(ordered)
            }
            available = []
            cooling_down = []
            for server in servers:
                key = self._upstream_server_key(group, server)
                failure = self._upstream_server_failures.get(key)
                if failure and failure[1] > now:
                    cooling_down.append(server)
                else:
                    available.append(server)
                    if failure and failure[1] > 0:
                        self._upstream_server_failures[key] = (failure[0], 0.0)

            def latency_order(server: dict) -> tuple[int, float, int]:
                key = self._upstream_server_key(group, server)
                rotation = rotation_order[key]
                failure = self._upstream_server_failures.get(key)
                if failure and failure[0] > 0 and failure[1] <= now:
                    # Recovery probes must not delay a recently successful endpoint.
                    return (6, 0.0, rotation)
                stats = self._upstream_server_stats.get(key)
                if not stats:
                    # Prefer a recent known-good endpoint; unknown endpoints remain ahead of stale or failed ones.
                    return (2, 0.0, rotation)
                latency = stats.get("recent_latency_ms")
                observed_at = stats.get("last_latency_at")
                if latency is None or observed_at is None:
                    return (2, 0.0, rotation)
                stale = now - observed_at >= UPSTREAM_LATENCY_STALE_SECONDS
                servfail = stats.get("last_rcode") == dns.rcode.to_text(dns.rcode.SERVFAIL)
                if stale:
                    # Retain historical latency so a known-slow endpoint does not
                    # jump ahead of a recently successful one after samples expire.
                    return (5 if servfail else 4, float(latency), rotation)
                if servfail:
                    return (3, float(latency), rotation)
                return (1, float(latency), rotation)

            available.sort(key=latency_order)
            if available:
                return available + cooling_down
            return ordered

    @staticmethod
    def _upstream_server_key(group: dict, server: dict) -> tuple:
        return (
            group["name"],
            group.get("transport", "udp"),
            server["address"],
            server["port"],
            server.get("bootstrap_address", ""),
            group.get("tls_server_name", ""),
            group.get("source_address", ""),
        )

    def _record_upstream_result(
        self,
        group: dict,
        server: dict,
        *,
        success: bool,
        latency_ms: float | None = None,
        rcode: int | None = None,
        error: str | None = None,
    ) -> None:
        if latency_ms is not None:
            self._record_duration(
                self._upstream_query_duration_lock,
                self._upstream_query_duration_bins,
                self._upstream_query_duration_sums,
                group.get("transport", "udp"),
                max(0.0, float(latency_ms)) / 1000,
            )
        key = self._upstream_server_key(group, server)
        now = time.monotonic()
        with self._lock:
            if latency_ms is not None or rcode is not None or error:
                self._upstream_stats_generation += 1
                self._upstream_stats_dirty = True
                transport = group.get("transport", "udp")
                counters = self._upstream_result_counters.get(transport)
                if counters is not None:
                    counters["attempts"] += 1
                    counters["responses"] += int(rcode is not None)
                    counters["transport_errors"] += int(not success)
                    counters["servfails"] += int(rcode == dns.rcode.SERVFAIL)
                stats = self._upstream_server_stats.get(key)
                if stats is None:
                    stats = {
                        "attempts": 0,
                        "responses": 0,
                        "transport_errors": 0,
                        "servfails": 0,
                        "last_rcode": "",
                        "last_error": "",
                        "last_latency_ms": None,
                        "average_latency_ms": None,
                        "recent_latency_ms": None,
                        "last_latency_at": None,
                        "latency_history": [],
                        "latency_bucket_counts": [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1),
                    }
                    self._upstream_server_stats[key] = stats
                else:
                    self._upstream_server_stats.move_to_end(key)
                stats["attempts"] += 1
                stats["responses"] += int(rcode is not None)
                stats["transport_errors"] += int(not success)
                stats["servfails"] += int(rcode == dns.rcode.SERVFAIL)
                stats["last_rcode"] = dns.rcode.to_text(rcode) if rcode is not None else ""
                stats["last_error"] = str(error or "")[:64]
                if latency_ms is not None:
                    latency_ms = max(0.0, float(latency_ms))
                    bucket_counts = stats.get("latency_bucket_counts")
                    if bucket_counts is None:
                        bucket_counts = [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1)
                        stats["latency_bucket_counts"] = bucket_counts
                    latency_seconds = latency_ms / 1000
                    bucket_index = bisect.bisect_left(DNS_QUERY_DURATION_BUCKETS, latency_seconds)
                    bucket_counts[bucket_index] += 1
                    count = stats["attempts"]
                    previous_average = stats["average_latency_ms"] or 0.0
                    stats["average_latency_ms"] = round(previous_average + (latency_ms - previous_average) / count, 2)
                    stats["last_latency_ms"] = round(latency_ms, 2)
                    previous_recent = stats["recent_latency_ms"]
                    if previous_recent is None:
                        stats["recent_latency_ms"] = round(latency_ms, 2)
                    else:
                        stats["recent_latency_ms"] = round(
                            previous_recent * (1 - UPSTREAM_LATENCY_EWMA_WEIGHT)
                            + latency_ms * UPSTREAM_LATENCY_EWMA_WEIGHT,
                            2,
                        )
                    stats["last_latency_at"] = now
                    history = stats["latency_history"]
                    bucket_start = int(now / UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS) * UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS
                    if history and history[-1][0] == bucket_start:
                        bucket = history[-1]
                        bucket[1] += 1
                        bucket[2] += latency_ms
                        bucket[3] = min(bucket[3], latency_ms)
                        bucket[4] = max(bucket[4], latency_ms)
                    else:
                        history.append([bucket_start, 1, latency_ms, latency_ms, latency_ms])
                        if len(history) > UPSTREAM_LATENCY_HISTORY_BUCKETS:
                            del history[0]
                if len(self._upstream_server_stats) > UPSTREAM_SERVER_STATS_MAX_ENTRIES:
                    self._upstream_server_stats.popitem(last=False)
            if success:
                self._upstream_server_failures.pop(key, None)
            else:
                previous = self._upstream_server_failures.get(key)
                failures = previous[0] + 1 if previous else 1
                cooldown = min(
                    UPSTREAM_FAILURE_COOLDOWN_BASE_SECONDS * (2 ** min(failures - 1, 3)),
                    UPSTREAM_FAILURE_COOLDOWN_MAX_SECONDS,
                )
                self._upstream_server_failures[key] = (failures, now + cooldown)

    def upstream_result_counters(self) -> dict[str, dict[str, int]]:
        with self._lock:
            return {transport: dict(counters) for transport, counters in self._upstream_result_counters.items()}

    def upstream_stats(self, groups: list[dict] | None = None) -> list[dict]:
        if groups is None:
            groups = list(self._query_config()["groups"].values())
        with self._lock:
            stats_by_server = {
                key: {
                    **value,
                    "latency_history": [list(bucket) for bucket in value.get("latency_history", [])],
                    "latency_bucket_counts": list(value.get("latency_bucket_counts", [0] * (len(DNS_QUERY_DURATION_BUCKETS) + 1))),
                }
                for key, value in self._upstream_server_stats.items()
            }
            failures_by_server = dict(self._upstream_server_failures)
        now = time.monotonic()
        result = []
        for group in groups:
            for server in group["servers"]:
                key = self._upstream_server_key(group, server)
                stats = stats_by_server.get(key, {})
                failure = failures_by_server.get(key)
                cooldown_remaining = max(0.0, failure[1] - now) if failure else 0.0
                latency_history = [
                    {
                        "age_seconds": round(max(0.0, now - bucket[0]), 1),
                        "samples": int(bucket[1]),
                        "average_latency_ms": round(bucket[2] / bucket[1], 2),
                        "min_latency_ms": round(bucket[3], 2),
                        "max_latency_ms": round(bucket[4], 2),
                    }
                    for bucket in stats.get("latency_history", [])
                    if now - bucket[0] <= UPSTREAM_LATENCY_HISTORY_BUCKET_SECONDS * UPSTREAM_LATENCY_HISTORY_BUCKETS
                ]
                latency_bucket_counts = stats.get("latency_bucket_counts", [])
                latency_samples = sum(latency_bucket_counts)
                p95_upper_bound_ms = None
                if latency_samples:
                    p95_rank = math.ceil(latency_samples * 0.95)
                    cumulative_samples = 0
                    for index, bucket_count in enumerate(latency_bucket_counts):
                        cumulative_samples += bucket_count
                        if cumulative_samples >= p95_rank:
                            if index < len(DNS_QUERY_DURATION_BUCKETS):
                                p95_upper_bound_ms = DNS_QUERY_DURATION_BUCKETS[index] * 1000
                            break
                result.append({
                    "group_name": group["name"],
                    "transport": group.get("transport", "udp"),
                    "address": server["address"],
                    "port": server.get("port"),
                    "attempts": stats.get("attempts", 0),
                    "responses": stats.get("responses", 0),
                    "transport_errors": stats.get("transport_errors", 0),
                    "servfails": stats.get("servfails", 0),
                    "last_rcode": stats.get("last_rcode", ""),
                    "last_error": stats.get("last_error", ""),
                    "last_latency_ms": stats.get("last_latency_ms"),
                    "average_latency_ms": stats.get("average_latency_ms"),
                    "p95_upper_bound_ms": p95_upper_bound_ms,
                    "latency_samples": latency_samples,
                    "latency_history": latency_history,
                    "consecutive_failures": failure[0] if failure else 0,
                    "cooldown_remaining_seconds": round(cooldown_remaining, 2),
                })
        return result

    def _query_upstream(self, query: dns.message.Message, group: dict, server: dict, *, timeout: float | None = None) -> dns.message.Message:
        query_timeout = self.timeout if timeout is None else timeout
        source_address = group.get("source_address") or None
        if group.get("transport", "udp") == "doh":
            source_family = socket.AF_UNSPEC
            if source_address:
                source_family = socket.AF_INET6 if ":" in source_address else socket.AF_INET
            if _HTTPX2 and threading.current_thread().name.startswith(("dns-runtime-udp_", "dns-runtime-tcp_", "dns-runtime-dot_")):
                return self._query_doh_upstream_reusing_client(query, group, server, source_address, source_family)
            return dns.query.https(
                query,
                where=server["address"],
                timeout=self.timeout,
                source=source_address,
                family=source_family,
                verify=True,
                bootstrap_address=server.get("bootstrap_address"),
            )
        if group.get("transport", "udp") == "tls":
            if threading.current_thread().name.startswith(("dns-runtime-udp_", "dns-runtime-tcp_", "dns-runtime-dot_")):
                return self._query_dot_upstream_reusing_connection(query, group, server, source_address)
            return dns.query.tls(
                query,
                where=server["address"],
                port=server["port"],
                timeout=self.timeout,
                source=source_address,
                server_hostname=group.get("tls_server_name") or server["address"],
                verify=True,
            )
        response, _used_tcp = dns.query.udp_with_fallback(
            query,
            where=server["address"],
            port=server["port"],
            timeout=query_timeout,
            source=source_address,
        )
        return response

    def _dot_tls_context(self) -> ssl.SSLContext:
        context = self._dot_tls_context_value
        if context is None:
            with self._dot_tls_context_lock:
                context = self._dot_tls_context_value
                if context is None:
                    context = dns.query.make_ssl_context(verify=True, check_hostname=True, alpns=["dot"])
                    self._dot_tls_context_value = context
        return context

    def _new_dot_tls_socket(self, group: dict, server: dict, source_address: str | None) -> ssl.SSLSocket:
        address = server["address"]
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        raw_socket = socket.socket(family, socket.SOCK_STREAM)
        tls_socket = None
        try:
            raw_socket.settimeout(self.timeout)
            if source_address:
                raw_socket.bind((source_address, 0))
            raw_socket.connect((address, server["port"]))
            raw_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tls_socket = self._dot_tls_context().wrap_socket(
                raw_socket,
                server_hostname=group.get("tls_server_name") or address,
                do_handshake_on_connect=False,
            )
            tls_socket.settimeout(self.timeout)
            tls_socket.do_handshake()
            tls_socket.setblocking(False)
            return tls_socket
        except Exception:
            if tls_socket is not None:
                self._close_dot_tls_socket(tls_socket)
            raw_socket.close()
            raise

    def _dot_tls_cache(self) -> OrderedDict:
        cache = getattr(self._dot_tls_local, "connections", None)
        if cache is None:
            cache = OrderedDict()
            self._dot_tls_local.connections = cache
        return cache

    @staticmethod
    def _close_dot_tls_socket(connection: ssl.SSLSocket) -> None:
        try:
            connection.close()
        except OSError:
            pass

    def _drop_dot_tls_socket(self, key: tuple, connection: ssl.SSLSocket) -> None:
        cache = self._dot_tls_cache()
        cached = cache.get(key)
        if cached is not None and cached[0] is connection:
            cache.pop(key, None)
        with self._dot_tls_connections_lock:
            self._dot_tls_connections.discard(connection)
        self._close_dot_tls_socket(connection)

    def _get_dot_tls_socket(self, key: tuple, group: dict, server: dict, source_address: str | None, force_new: bool = False) -> tuple[ssl.SSLSocket, bool]:
        cache = self._dot_tls_cache()
        now = time.monotonic()
        for cached_key, (cached_socket, last_used) in tuple(cache.items()):
            if now - last_used > DOT_UPSTREAM_CONNECTION_IDLE_SECONDS or cached_socket.fileno() < 0:
                cache.pop(cached_key, None)
                with self._dot_tls_connections_lock:
                    self._dot_tls_connections.discard(cached_socket)
                self._close_dot_tls_socket(cached_socket)
        if not force_new:
            cached = cache.pop(key, None)
            if cached is not None:
                connection, _last_used = cached
                cache[key] = (connection, now)
                return connection, True
        connection = self._new_dot_tls_socket(group, server, source_address)
        cache[key] = (connection, now)
        with self._dot_tls_connections_lock:
            self._dot_tls_connections.add(connection)
        while len(cache) > DOT_UPSTREAM_CONNECTION_CACHE_SIZE:
            _evicted_key, (evicted_socket, _last_used) = cache.popitem(last=False)
            with self._dot_tls_connections_lock:
                self._dot_tls_connections.discard(evicted_socket)
            self._close_dot_tls_socket(evicted_socket)
        return connection, False

    def _close_all_dot_tls_connections(self) -> None:
        with self._dot_tls_connections_lock:
            connections = tuple(self._dot_tls_connections)
            self._dot_tls_connections.clear()
        for connection in connections:
            self._close_dot_tls_socket(connection)

    def _query_dot_upstream_reusing_connection(self, query: dns.message.Message, group: dict, server: dict, source_address: str | None) -> dns.message.Message:
        server_hostname = group.get("tls_server_name") or server["address"]
        key = (server["address"], server["port"], source_address or "", server_hostname.lower().rstrip("."))
        connection, reused = self._get_dot_tls_socket(key, group, server, source_address)
        try:
            response = dns.query.tls(
                query,
                where=server["address"],
                port=server["port"],
                timeout=self.timeout,
                sock=connection,
            )
        except UPSTREAM_QUERY_ERRORS:
            self._drop_dot_tls_socket(key, connection)
            if not reused:
                raise
            connection, _reused = self._get_dot_tls_socket(key, group, server, source_address, force_new=True)
            try:
                response = dns.query.tls(
                    query,
                    where=server["address"],
                    port=server["port"],
                    timeout=self.timeout,
                    sock=connection,
                )
            except UPSTREAM_QUERY_ERRORS:
                self._drop_dot_tls_socket(key, connection)
                raise
        cache = self._dot_tls_cache()
        if key in cache and cache[key][0] is connection:
            cache[key] = (connection, time.monotonic())
            cache.move_to_end(key)
        return response

    def _doh_client_cache(self) -> OrderedDict:
        cache = getattr(self._doh_http_local, "clients", None)
        if cache is None:
            cache = OrderedDict()
            self._doh_http_local.clients = cache
        return cache

    @staticmethod
    def _close_doh_client(client: object) -> None:
        try:
            client.close()
        except Exception:
            pass

    def _drop_doh_client(self, key: tuple, client: object) -> None:
        cache = self._doh_client_cache()
        cached = cache.get(key)
        if cached is not None and cached[0] is client:
            cache.pop(key, None)
        with self._doh_clients_lock:
            self._doh_clients.pop(id(client), None)
        self._close_doh_client(client)

    def _new_doh_client(self, server: dict, source_address: str | None, source_family: int):
        # Mirror dns.query.https() transport settings while keeping its HTTP client alive.
        transport = dns.query._HTTPTransport(
            local_address=source_address,
            http1=True,
            http2=True,
            verify=True,
            local_port=0,
            bootstrap_address=server.get("bootstrap_address"),
            resolver=None,
            family=source_family,
        )
        return _HTTPX2.Client(http1=True, http2=True, verify=True, transport=transport)

    def _get_doh_client(self, key: tuple, server: dict, source_address: str | None, source_family: int, force_new: bool = False):
        cache = self._doh_client_cache()
        now = time.monotonic()
        for cached_key, (cached_client, last_used) in tuple(cache.items()):
            if now - last_used > DOH_UPSTREAM_CLIENT_IDLE_SECONDS:
                cache.pop(cached_key, None)
                with self._doh_clients_lock:
                    self._doh_clients.pop(id(cached_client), None)
                self._close_doh_client(cached_client)
        if not force_new:
            cached = cache.pop(key, None)
            if cached is not None:
                client, _last_used = cached
                cache[key] = (client, now)
                return client, True
        client = self._new_doh_client(server, source_address, source_family)
        cache[key] = (client, now)
        with self._doh_clients_lock:
            self._doh_clients[id(client)] = client
        while len(cache) > DOH_UPSTREAM_CLIENT_CACHE_SIZE:
            _evicted_key, (evicted_client, _last_used) = cache.popitem(last=False)
            with self._doh_clients_lock:
                self._doh_clients.pop(id(evicted_client), None)
            self._close_doh_client(evicted_client)
        return client, False

    def _close_all_doh_clients(self) -> None:
        with self._doh_clients_lock:
            clients = tuple(self._doh_clients.values())
            self._doh_clients.clear()
        for client in clients:
            self._close_doh_client(client)

    def _query_doh_upstream_reusing_client(self, query: dns.message.Message, group: dict, server: dict, source_address: str | None, source_family: int) -> dns.message.Message:
        key = (server["address"], server["port"], source_address or "", server.get("bootstrap_address", ""), source_family)
        client, reused = self._get_doh_client(key, server, source_address, source_family)
        try:
            response = dns.query.https(
                query,
                where=server["address"],
                timeout=self.timeout,
                source=source_address,
                family=source_family,
                verify=True,
                bootstrap_address=server.get("bootstrap_address"),
                session=client,
            )
        except (OSError, EOFError, _HTTPX2.RequestError):
            self._drop_doh_client(key, client)
            if not reused:
                raise
            client, _reused = self._get_doh_client(key, server, source_address, source_family, force_new=True)
            try:
                response = dns.query.https(
                    query,
                    where=server["address"],
                    timeout=self.timeout,
                    source=source_address,
                    family=source_family,
                    verify=True,
                    bootstrap_address=server.get("bootstrap_address"),
                    session=client,
                )
            except (OSError, EOFError, _HTTPX2.RequestError):
                self._drop_doh_client(key, client)
                raise
        cache = self._doh_client_cache()
        if key in cache and cache[key][0] is client:
            cache[key] = (client, time.monotonic())
            cache.move_to_end(key)
        return response

    def _query_upstream_group(self, query: dns.message.Message, group: dict) -> dns.message.Message | None:
        last_servfail = None
        for server in self._ordered_servers(group):
            started = time.monotonic()
            try:
                with self._lock:
                    server_key = self._upstream_server_key(group, server)
                    previous_failure = self._upstream_server_failures.get(server_key)
                    server_stats = self._upstream_server_stats.get(server_key, {})
                    recent_latency_ms = server_stats.get("recent_latency_ms")
                probe_timeout = min(self.timeout, UPSTREAM_FAILURE_PROBE_TIMEOUT_SECONDS)
                query_timeout = None
                if group.get("transport", "udp") == "udp" and previous_failure and probe_timeout < self.timeout:
                    query_timeout = probe_timeout
                elif (
                    group.get("transport", "udp") == "udp"
                    and len(group["servers"]) > 1
                    and recent_latency_ms is not None
                ):
                    adaptive_timeout = min(
                        self.timeout,
                        max(
                            UPSTREAM_ADAPTIVE_TIMEOUT_MIN_SECONDS,
                            float(recent_latency_ms) / 1000 * UPSTREAM_ADAPTIVE_TIMEOUT_MULTIPLIER,
                        ),
                    )
                    if adaptive_timeout < self.timeout:
                        query_timeout = adaptive_timeout
                if query_timeout is not None:
                    response = self._query_upstream(query, group, server, timeout=query_timeout)
                else:
                    response = self._query_upstream(query, group, server)
            except UPSTREAM_QUERY_ERRORS as exc:
                self._record_upstream_result(
                    group,
                    server,
                    success=False,
                    latency_ms=(time.monotonic() - started) * 1000,
                    error=type(exc).__name__,
                )
                continue
            self._record_upstream_result(
                group,
                server,
                success=True,
                latency_ms=(time.monotonic() - started) * 1000,
                rcode=response.rcode(),
            )
            if response.rcode() == dns.rcode.SERVFAIL:
                last_servfail = response
                continue
            return response
        return last_servfail

    def test_upstream_group(self, group: dict, test_domain: str | None = None, test_type: str = "A") -> dict:
        if test_type not in {"A", "AAAA"}:
            raise ValueError("真实域名一致性测试仅支持 A 或 AAAA 记录。")
        domain_name = None
        if test_domain is not None:
            if not isinstance(test_domain, str) or not test_domain.strip():
                raise ValueError("真实域名不能为空。")
            try:
                domain_name = dns.name.from_text(test_domain.strip(), origin=dns.name.root)
            except dns.exception.DNSException as exc:
                raise ValueError("真实域名格式不正确。") from exc
        probe_qnames = tuple(f"probe-{secrets.token_hex(6)}.example.com." for _ in range(UPSTREAM_CONNECTIVITY_TEST_SAMPLES))
        semantic_flag_mask = dns.flags.AA | dns.flags.AD | dns.flags.TC | dns.flags.RA
        semantic_flag_names = (
            (dns.flags.AA, "AA"),
            (dns.flags.AD, "AD"),
            (dns.flags.TC, "TC"),
            (dns.flags.RA, "RA"),
        )

        def signature(response: dns.message.Message) -> tuple:
            sections = []
            for rrsets in (response.answer, response.authority, response.additional):
                records = []
                for rrset in rrsets:
                    if rrset.rdtype == dns.rdatatype.OPT:
                        continue
                    records.append((
                        rrset.name.canonicalize().to_digestable(),
                        int(rrset.rdclass),
                        int(rrset.rdtype),
                        tuple(sorted(rdata.to_digestable() for rdata in rrset)),
                    ))
                sections.append(tuple(sorted(records)))
            return response.rcode(), response.flags & semantic_flag_mask, *sections

        def section_sample(rrsets) -> list[str]:
            return sorted(
                f"{rrset.name.to_text()} {dns.rdatatype.to_text(rrset.rdtype)} {rdata.to_text()}"
                for rrset in rrsets
                if rrset.rdtype != dns.rdatatype.OPT
                for rdata in rrset
            )[:4]

        def check(server: dict) -> dict:
            label = server["address"] if group["transport"] == "doh" else f'{server["address"]}:{server["port"]}'
            latencies = []
            successful_samples = 0
            reachable_samples = 0
            errors = []
            sample_responses = []
            rcode = ""
            answer_count = 0
            for qname in probe_qnames:
                query = dns.message.make_query(qname, "A")
                sample_started = time.monotonic()
                try:
                    response = self._query_upstream(query, group, server)
                    latencies.append((time.monotonic() - sample_started) * 1000)
                    reachable_samples += 1
                    rcode = dns.rcode.to_text(response.rcode())
                    answer_count = sum(len(rrset) for rrset in response.answer)
                    sample_responses.append({
                        "signature": signature(response),
                        "rcode": rcode,
                        "flags": [name for bit, name in semantic_flag_names if response.flags & bit],
                        "answer_count": sum(len(rrset) for rrset in response.answer),
                        "answer_sample": section_sample(response.answer),
                        "authority_sample": section_sample(response.authority),
                        "additional_sample": section_sample(response.additional),
                    })
                    sample_ok = response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)
                    successful_samples += int(sample_ok)
                    if not sample_ok:
                        errors.append(f"DNS 返回 {rcode}")
                except UPSTREAM_QUERY_ERRORS as exc:
                    latencies.append((time.monotonic() - sample_started) * 1000)
                    sample_responses.append(None)
                    errors.append(f"{type(exc).__name__}: {str(exc)[:200]}")

            ordered_latencies = sorted(latencies)
            median_latency = ordered_latencies[len(ordered_latencies) // 2] if ordered_latencies else None
            slowest_latency = ordered_latencies[-1] if ordered_latencies else None
            return {
                "server": label,
                "ok": successful_samples == UPSTREAM_CONNECTIVITY_TEST_SAMPLES,
                "reachable": reachable_samples > 0,
                "rcode": rcode,
                "answer_count": answer_count,
                "sample_count": UPSTREAM_CONNECTIVITY_TEST_SAMPLES,
                "successful_samples": successful_samples,
                "latency_ms": round(median_latency, 2) if median_latency is not None else None,
                "median_latency_ms": round(median_latency, 2) if median_latency is not None else None,
                "slowest_latency_ms": round(slowest_latency, 2) if slowest_latency is not None else None,
                "error": "; ".join(dict.fromkeys(errors))[:200],
                "_sample_responses": sample_responses,
            }

        with ThreadPoolExecutor(max_workers=min(len(group["servers"]), 8)) as pool:
            results = list(pool.map(check, group["servers"]))
        sample_responses_by_server = [result.pop("_sample_responses") for result in results]
        mismatches = []
        checked_samples = 0
        unavailable_samples = 0
        if len(results) > 1:
            for sample_index, qname in enumerate(probe_qnames):
                observations = [samples[sample_index] for samples in sample_responses_by_server]
                if any(observation is None for observation in observations):
                    unavailable_samples += 1
                    continue
                checked_samples += 1
                signatures = [observation["signature"] for observation in observations]
                if len(set(signatures)) > 1:
                    reference = signatures[0]
                    difference_fields = [
                        field
                        for index, field in enumerate(("响应码", "标志位", "Answer", "Authority", "Additional"))
                        if any(candidate[index] != reference[index] for candidate in signatures[1:])
                    ]
                    mismatches.append({
                        "query": qname,
                        "difference_fields": difference_fields,
                        "responses": [
                            {
                                "server": result["server"],
                                "rcode": observation["rcode"],
                                "flags": observation["flags"],
                                "answer_count": observation["answer_count"],
                                "answer_sample": observation["answer_sample"],
                                "authority_sample": observation["authority_sample"],
                                "additional_sample": observation["additional_sample"],
                            }
                            for result, observation in zip(results, observations)
                        ],
                    })
        consistency = {
            "applicable": len(results) > 1,
            "status": "single_upstream" if len(results) < 2 else "inconsistent" if mismatches else "incomplete" if unavailable_samples else "consistent",
            "checked_samples": checked_samples,
            "consistent_samples": checked_samples - len(mismatches),
            "mismatched_samples": len(mismatches),
            "unavailable_samples": unavailable_samples,
            "mismatches": mismatches,
        }
        domain_consistency = None
        if domain_name is not None:
            domain_query = f"{domain_name.to_text()} {test_type}"

            def check_domain(server: dict) -> tuple[dict, dict | None]:
                label = server["address"] if group["transport"] == "doh" else f'{server["address"]}:{server["port"]}'
                query = dns.message.make_query(domain_name, test_type)
                started = time.monotonic()
                try:
                    response = self._query_upstream(query, group, server)
                    rcode = dns.rcode.to_text(response.rcode())
                    observation = {
                        "signature": signature(response),
                        "rcode": rcode,
                        "flags": [name for bit, name in semantic_flag_names if response.flags & bit],
                        "answer_count": sum(len(rrset) for rrset in response.answer),
                        "answer_sample": section_sample(response.answer),
                        "authority_sample": section_sample(response.authority),
                        "additional_sample": section_sample(response.additional),
                    }
                    latency_ms = (time.monotonic() - started) * 1000
                    return ({
                        "server": label,
                        "ok": response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN),
                        "rcode": rcode,
                        "latency_ms": round(latency_ms, 2),
                        "answer_count": observation["answer_count"],
                        "answer_sample": observation["answer_sample"],
                        "authority_sample": observation["authority_sample"],
                        "additional_sample": observation["additional_sample"],
                        "flags": observation["flags"],
                    }, observation)
                except UPSTREAM_QUERY_ERRORS as exc:
                    latency_ms = (time.monotonic() - started) * 1000
                    return ({
                        "server": label,
                        "ok": False,
                        "rcode": "",
                        "latency_ms": round(latency_ms, 2),
                        "answer_count": 0,
                        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    }, None)

            with ThreadPoolExecutor(max_workers=min(len(group["servers"]), 8)) as pool:
                checked_domain_results = list(pool.map(check_domain, group["servers"]))
            domain_results = [result for result, _observation in checked_domain_results]
            domain_observations = [observation for _result, observation in checked_domain_results]
            domain_mismatches = []
            domain_checked_samples = 0
            domain_unavailable_samples = 0
            if len(domain_results) > 1:
                if any(not result["ok"] for result in domain_results) or any(observation is None for observation in domain_observations):
                    domain_unavailable_samples = 1
                else:
                    domain_checked_samples = 1
                    signatures = [observation["signature"] for observation in domain_observations]
                    if len(set(signatures)) > 1:
                        reference = signatures[0]
                        difference_fields = [
                            field
                            for index, field in enumerate(("响应码", "标志位", "Answer", "Authority", "Additional"))
                            if any(candidate[index] != reference[index] for candidate in signatures[1:])
                        ]
                        domain_mismatches.append({
                            "query": domain_query,
                            "difference_fields": difference_fields,
                            "responses": [
                                {
                                    "server": result["server"],
                                    "rcode": observation["rcode"],
                                    "flags": observation["flags"],
                                    "answer_count": observation["answer_count"],
                                    "answer_sample": observation["answer_sample"],
                                    "authority_sample": observation["authority_sample"],
                                    "additional_sample": observation["additional_sample"],
                                }
                                for result, observation in checked_domain_results
                            ],
                        })
            domain_consistency = {
                "query": domain_query,
                "applicable": len(domain_results) > 1,
                "status": "single_upstream" if len(domain_results) < 2 else "inconsistent" if domain_mismatches else "incomplete" if domain_unavailable_samples else "consistent",
                "checked_samples": domain_checked_samples,
                "consistent_samples": domain_checked_samples - len(domain_mismatches),
                "mismatched_samples": len(domain_mismatches),
                "unavailable_samples": domain_unavailable_samples,
                "mismatches": domain_mismatches,
                "results": domain_results,
            }
        return {
            "query": "probe-*.example.com. A",
            "sample_count": UPSTREAM_CONNECTIVITY_TEST_SAMPLES,
            "transport": group["transport"],
            "ok": all(result["ok"] for result in results),
            "consistency": consistency,
            "domain_consistency": domain_consistency,
            "results": results,
        }

    def _ordered_policy_addresses(self, policy: dict) -> list[str]:
        addresses = policy.get("healthy_addresses") or policy["target"].split(",")
        with self._lock:
            offset = self._policy_offsets.get(policy["id"], 0) % len(addresses)
            self._policy_offsets[policy["id"]] = (offset + 1) % len(addresses)
        return addresses[offset:] + addresses[:offset]

    @staticmethod
    def _cache_key_from_fields(
        group: dict,
        opcode: int,
        flags: int,
        name_labels: tuple[bytes, ...],
        rdtype: int,
        rdclass: int,
        edns: int,
        payload: int,
        ednsflags: int,
    ) -> tuple:
        servers = group.get("_cache_server_key")
        if servers is None:
            servers = tuple((server["address"], server["port"], server.get("bootstrap_address", "")) for server in group["servers"])
        return (
            group["name"], group.get("transport", "udp"), group.get("tls_server_name", ""),
            group.get("source_address", ""), bool(group.get("trust_dnssec_ad", False)), servers,
            opcode, flags, name_labels, rdtype, rdclass, edns, payload, ednsflags,
        )

    @staticmethod
    def _cache_key(group: dict, query: dns.message.Message) -> tuple | None:
        if (
            DnsRuntime._has_message_signature(query)
            or query.options
            or len(query.question) != 1
            or query.answer
            or query.authority
            or any(rrset.rdtype != dns.rdatatype.OPT for rrset in query.additional)
        ):
            return None
        question = query.question[0]
        return DnsRuntime._cache_key_from_fields(
            group,
            query.opcode(),
            query.flags,
            question.name.labels,
            question.rdtype,
            question.rdclass,
            query.edns,
            query.payload,
            query.ednsflags,
        )

    @staticmethod
    def _simple_query_fields(wire: bytes) -> tuple | None:
        if len(wire) < 17:
            return None
        query_id = struct.unpack_from("!H", wire)[0]
        fields = _simple_query_body_fields(wire[2:])
        return (query_id, *fields) if fields is not None else None

    @staticmethod
    def _simple_query_message(fields: tuple) -> dns.message.Message:
        query_id, flags, name_labels, _qname, rdtype, rdclass, edns, payload, ednsflags = fields
        query = dns.message.Message(id=query_id)
        query.question.append(dns.rrset.RRset(dns.name.Name(name_labels), rdclass, rdtype))
        if edns >= 0:
            query.use_edns(edns=edns, payload=payload, ednsflags=ednsflags)
        query.flags = flags
        return query

    @staticmethod
    def _echo_dnssec_ok(query: dns.message.Message, response: dns.message.Message) -> None:
        if query.edns >= 0 and query.ednsflags & dns.flags.DO:
            if response.edns < 0:
                response.use_edns(edns=query.edns, payload=query.payload, ednsflags=dns.flags.DO)
            else:
                response.ednsflags |= dns.flags.DO

    @staticmethod
    def _wire_ttl_offsets(wire: bytes) -> tuple[int, ...]:
        if len(wire) < 12:
            raise ValueError("DNS 响应头不完整")

        def skip_name(offset: int) -> int:
            while offset < len(wire):
                length = wire[offset]
                if length & 0xC0 == 0xC0:
                    if offset + 1 >= len(wire):
                        raise ValueError("DNS 名称压缩指针不完整")
                    return offset + 2
                if length & 0xC0 or offset + 1 + length > len(wire):
                    raise ValueError("DNS 名称编码无效")
                offset += 1 + length
                if length == 0:
                    return offset
            raise ValueError("DNS 名称不完整")

        counts = struct.unpack_from("!4H", wire, 4)
        offset = 12
        for _ in range(counts[0]):
            offset = skip_name(offset) + 4
        if offset > len(wire):
            raise ValueError("DNS 问题区不完整")

        ttl_offsets = []
        for count in counts[1:]:
            for _ in range(count):
                offset = skip_name(offset)
                if offset + 10 > len(wire):
                    raise ValueError("DNS 资源记录头不完整")
                rdtype, _rdclass, _ttl = struct.unpack_from("!HHI", wire, offset)
                rdlength = struct.unpack_from("!H", wire, offset + 8)[0]
                if offset + 10 + rdlength > len(wire):
                    raise ValueError("DNS 资源记录数据不完整")
                if rdtype != dns.rdatatype.OPT:
                    ttl_offsets.append(offset + 4)
                offset += 10 + rdlength
        return tuple(ttl_offsets)

    @staticmethod
    def _has_message_signature(message: dns.message.Message) -> bool:
        return message.had_tsig or any(
            rrset.rdtype == dns.rdatatype.TSIG
            or rrset.rdtype == dns.rdatatype.SIG and any(getattr(rdata, "type_covered", -1) == 0 for rdata in rrset)
            for rrset in message.additional
        )

    @staticmethod
    def _simple_authoritative_rrsets(zone: dict, qname: str, qtype: str) -> tuple[dns.rrset.RRset, ...]:
        if qtype not in {"A", "AAAA"}:
            return ()
        owner = qname.rstrip(".").lower() + "."
        labels = owner.rstrip(".").split(".")
        records_by_owner = zone["records_by_owner"]
        for index in range(len(labels)):
            ancestor = ".".join(labels[index:])
            if ancestor in zone["delegations_by_owner"]:
                return ()
            if index and any(record["type"] == "DNAME" for record in records_by_owner.get(ancestor + ".", [])):
                return ()
        selected = DnsRuntime._select_zone_rrsets(zone["rrsets_by_owner"].get(owner), qtype)
        if len(selected) != 1:
            return ()
        return selected

    @staticmethod
    def _authoritative_cache_key(zone: dict, fields: tuple) -> tuple:
        _query_id, flags, name_labels, _qname, rdtype, rdclass, edns, payload, ednsflags = fields
        return (zone["id"], zone["serial"], flags, name_labels, rdtype, rdclass, edns, payload, ednsflags)

    def _authoritative_cache_get(self, key: tuple, query_id: int) -> bytes | None:
        now = time.monotonic()
        cache = self._authoritative_response_cache
        cached = cache.get(key)
        if cached is None:
            return None
        wire, ttl_offsets, stored_at, expires_at = cached
        if expires_at <= now:
            with self._authoritative_cache_lock:
                if cache is self._authoritative_response_cache and cache.get(key) is cached:
                    cache.pop(key, None)
            return None
        response_wire = bytearray(wire)
        struct.pack_into("!H", response_wire, 0, query_id)
        elapsed = int(now - stored_at)
        for ttl_offset in ttl_offsets:
            ttl = struct.unpack_from("!I", response_wire, ttl_offset)[0]
            struct.pack_into("!I", response_wire, ttl_offset, max(0, ttl - elapsed))
        return bytes(response_wire)

    def _authoritative_cache_store(self, key: tuple, wire: bytes, ttl: int) -> None:
        if ttl <= 0 or len(wire) > DNS_CACHE_MAX_RESPONSE_BYTES:
            return
        try:
            ttl_offsets = self._wire_ttl_offsets(wire)
        except ValueError:
            return
        if not ttl_offsets:
            return
        stored_at = time.monotonic()
        with self._authoritative_cache_lock:
            cache = self._authoritative_response_cache
            cache.pop(key, None)
            cache[key] = (wire, ttl_offsets, stored_at, stored_at + ttl)
            while len(cache) > DNS_CACHE_MAX_ENTRIES:
                cache.pop(next(iter(cache)))

    def _cache_get(
        self,
        key: tuple,
        query_id: int,
        *,
        fast_wire: bool = False,
        edns: int = -1,
        payload: int = 1232,
        ednsflags: int = 0,
        clear_ad: bool = False,
        count_miss: bool = True,
    ) -> dns.message.Message | bytes | None:
        now = time.monotonic()
        with self._lock:
            cached = self._response_cache.get(key)
            if cached is None:
                if count_miss:
                    self._cache_misses += 1
                return None
            wire, ttl_offsets, stored_at, expires_at = cached
            if expires_at <= now:
                self._response_cache.pop(key, None)
                if count_miss:
                    self._cache_misses += 1
                return None
            self._response_cache.move_to_end(key)
            self._cache_hits += 1
        elapsed = int(now - stored_at)
        if fast_wire:
            response_wire = bytearray(wire)
            struct.pack_into("!H", response_wire, 0, query_id)
            for ttl_offset in ttl_offsets:
                ttl = struct.unpack_from("!I", response_wire, ttl_offset)[0]
                struct.pack_into("!I", response_wire, ttl_offset, max(0, ttl - elapsed))
            if clear_ad:
                flags = struct.unpack_from("!H", response_wire, 2)[0] & ~DNS_FLAG_AD
                struct.pack_into("!H", response_wire, 2, flags)
            if edns >= 0:
                additional_count = struct.unpack_from("!H", response_wire, 10)[0]
                struct.pack_into("!H", response_wire, 10, additional_count + 1)
                opt_ttl = (edns << 16) | (ednsflags & dns.flags.DO)
                response_wire.extend(b"\x00" + struct.pack("!HHIH", dns.rdatatype.OPT, payload, opt_ttl, 0))
            return bytes(response_wire)
        response = dns.message.from_wire(wire)
        response.id = query_id
        for section in (response.answer, response.authority, response.additional):
            for rrset in section:
                if rrset.rdtype != dns.rdatatype.OPT:
                    rrset.ttl = max(0, rrset.ttl - elapsed)
        if edns >= 0:
            response.use_edns(edns=edns, payload=payload, ednsflags=ednsflags & dns.flags.DO)
        return response

    def _cache_store(self, key: tuple, response: dns.message.Message) -> None:
        rcode = response.rcode()
        has_answer = bool(response.answer)
        is_positive = rcode == dns.rcode.NOERROR and has_answer
        is_negative = rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) and not has_answer
        if self._has_message_signature(response) or response.options or response.flags & dns.flags.TC or not (is_positive or is_negative):
            return
        rrsets = [
            rrset
            for section in (response.answer, response.authority, response.additional)
            for rrset in section
            if rrset.rdtype != dns.rdatatype.OPT
        ]
        if not rrsets:
            return
        ttl = min(rrset.ttl for rrset in rrsets)
        cached_response = dns.message.from_wire(response.to_wire())
        cached_response.use_edns(edns=-1)
        if is_negative:
            soa_rrsets = [rrset for rrset in response.authority if rrset.rdtype == dns.rdatatype.SOA]
            if not soa_rrsets:
                return
            soa_ttl = min(
                min(rrset.ttl, min(rdata.minimum for rdata in rrset))
                for rrset in soa_rrsets
            )
            ttl = min(ttl, soa_ttl)
            for rrset in cached_response.authority:
                if rrset.rdtype == dns.rdatatype.SOA:
                    rrset.ttl = min(rrset.ttl, ttl)
        if ttl <= 0:
            return
        wire = cached_response.to_wire()
        if len(wire) > DNS_CACHE_MAX_RESPONSE_BYTES:
            return
        try:
            ttl_offsets = self._wire_ttl_offsets(wire)
        except ValueError:
            return
        stored_at = time.monotonic()
        with self._lock:
            self._response_cache[key] = (wire, ttl_offsets, stored_at, stored_at + ttl)
            self._response_cache.move_to_end(key)
            while len(self._response_cache) > DNS_CACHE_MAX_ENTRIES:
                self._response_cache.popitem(last=False)

    def _join_inflight_query(self, key: tuple) -> tuple[_InFlightDNSQuery, bool]:
        with self._inflight_queries_lock:
            flight = self._inflight_queries.get(key)
            if flight is not None:
                return flight, False
            flight = _InFlightDNSQuery()
            self._inflight_queries[key] = flight
            return flight, True

    def _record_cache_coalesced_query(self) -> None:
        with self._lock:
            self._cache_coalesced_queries += 1

    def _complete_inflight_query(
        self, key: tuple, flight: _InFlightDNSQuery, response_wire: bytes | None,
    ) -> None:
        with self._inflight_queries_lock:
            flight.response_wire = response_wire
            flight.completed_at = time.monotonic()
            if self._inflight_queries.get(key) is flight:
                del self._inflight_queries[key]
            flight.event.set()

    @staticmethod
    def _servfail(query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
        response.set_rcode(dns.rcode.SERVFAIL)
        return response

    def _answer_simple_cache_hit(
        self,
        wire: bytes,
        client_ip: str,
        started: float,
        fields: tuple | None = None,
        *,
        config: dict | None = None,
        active_blocklists: list[dict] | None = None,
        allow_shared_policy_response: bool = False,
    ) -> tuple[bytes | None, list[dict] | None]:
        if fields is None:
            fields = self._simple_query_fields(wire)
        if fields is None:
            return None, None
        query_id, flags, name_labels, qname, rdtype, _rdclass, edns, payload, ednsflags = fields
        qtype = dns.rdatatype.to_text(rdtype)
        config = config if config is not None else self._query_config()
        active_blocklists = active_blocklists if active_blocklists is not None else self._active_blocklists()
        matching_policies = []
        if config["exact_policies"] or config["suffix_policies"] or active_blocklists:
            matching_policies = self._cached_matching_policies(
                client_ip, qname, qtype, config=config, active_blocklists=active_blocklists,
            )
            if matching_policies:
                policy = matching_policies[0]
                policy_response_cache_key = self._static_policy_response_cache_key(policy, fields)
                cached_policy_response = self._cached_policy_response(
                    policy_response_cache_key, query_id, allow_shared=allow_shared_policy_response,
                )
                if cached_policy_response is not None:
                    action = "固定 A" if policy["action_type"] == "answer" else "固定 AAAA"
                    self._log(client_ip, qname, qtype, action, policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                    return cached_policy_response, matching_policies
                return None, matching_policies
        zone = self._matching_zone(qname, config)
        if zone is not None:
            key = self._authoritative_cache_key(zone, fields)
            cached_wire = self._authoritative_cache_get(key, query_id)
            if cached_wire is not None:
                self._log(client_ip, qname, qtype, "权威响应", zone["name"], "NOERROR", (time.monotonic() - started) * 1000)
                return cached_wire, matching_policies
            return None, matching_policies
        if not self._recursion_allowed(client_ip):
            return None, matching_policies
        group = config["default_group"]
        if group is None:
            return None, matching_policies

        trust_upstream_ad = bool(group.get("trust_dnssec_ad", False)) and group.get("transport", "udp") in {"tls", "doh"}
        client_disables_dnssec = bool(flags & DNS_FLAG_CD)
        client_requests_dnssec_status = bool(flags & DNS_FLAG_AD)
        cache_flags = flags
        if trust_upstream_ad:
            if client_disables_dnssec:
                cache_flags &= ~DNS_FLAG_AD
            else:
                cache_flags |= DNS_FLAG_AD
        key = self._cache_key_from_fields(
            group, 0, cache_flags, name_labels, rdtype, dns.rdataclass.IN, edns, payload, ednsflags,
        )
        clear_cached_ad = not trust_upstream_ad or not client_requests_dnssec_status or client_disables_dnssec
        cached = self._cache_get(
            key,
            query_id,
            fast_wire=True,
            edns=edns,
            payload=payload,
            ednsflags=ednsflags,
            clear_ad=clear_cached_ad,
            count_miss=False,
        )
        if cached is None:
            return None, matching_policies
        if isinstance(cached, bytes):
            rcode_code = cached[3] & 0x0F
            if rcode_code == dns.rcode.NOERROR:
                rcode = "NOERROR"
            elif rcode_code == dns.rcode.NXDOMAIN:
                rcode = "NXDOMAIN"
            else:
                rcode = dns.rcode.to_text(rcode_code)
            self._log(client_ip, qname, qtype, "上游缓存命中", "默认上游", rcode, (time.monotonic() - started) * 1000)
            return cached, matching_policies
        if clear_cached_ad:
            cached.flags &= ~DNS_FLAG_AD
        rcode = dns.rcode.to_text(cached.rcode())
        self._log(client_ip, qname, qtype, "上游缓存命中", "默认上游", rcode, (time.monotonic() - started) * 1000)
        return cached.to_wire(), matching_policies

    def _log(self, client_ip: str, qname: str, qtype: str, action: str, target: str, rcode: str, elapsed_ms: float) -> None:
        created_at, created_at_epoch = now_text_and_epoch()
        values = (client_ip, qname, qtype, action, target, rcode, round(elapsed_ms, 2), created_at, created_at_epoch)
        dropped = False
        with self._log_lock:
            accepting = self._log_accepting
            if accepting:
                try:
                    self._log_queue.put_nowait(("log", values))
                except queue.Full:
                    dropped = True
        if not accepting:
            self._write_log_batch([values])
        with self._lock:
            self._query_count += 1
            if dropped:
                self._query_log_dropped += 1

    def flush_logs(self, timeout: float = 5.0) -> bool:
        done = threading.Event()
        with self._log_lock:
            if not self._log_accepting:
                return True
            self._log_queue.put(("flush", done))
        return done.wait(timeout)

    def _log_loop(self) -> None:
        while True:
            kind, value = self._log_queue.get()
            if kind == "stop":
                self._log_queue.task_done()
                value.set()
                return
            if kind == "flush":
                self._log_queue.task_done()
                value.set()
                continue

            batch = [value]
            control = None
            deadline = time.monotonic() + DNS_QUERY_LOG_BATCH_WINDOW_SECONDS
            while len(batch) < DNS_QUERY_LOG_BATCH_SIZE and time.monotonic() < deadline:
                try:
                    next_kind, next_value = self._log_queue.get(timeout=max(0.0, deadline - time.monotonic()))
                except queue.Empty:
                    break
                if next_kind == "log":
                    batch.append(next_value)
                else:
                    control = (next_kind, next_value)
                    break

            self._write_log_batch(batch)
            for _ in batch:
                self._log_queue.task_done()
            if control:
                control_kind, control_value = control
                self._log_queue.task_done()
                control_value.set()
                if control_kind == "stop":
                    return

    def _write_log_batch(self, batch: list[tuple]) -> None:
        try:
            with self._connect() as db:
                insert_sql = "INSERT INTO query_logs(client_ip,qname,qtype,action,target,rcode,latency_ms,created_at,created_at_epoch) VALUES"
                for offset in range(0, len(batch), DNS_QUERY_LOG_INSERT_CHUNK_SIZE):
                    rows = batch[offset:offset + DNS_QUERY_LOG_INSERT_CHUNK_SIZE]
                    placeholders = ",".join(["(?,?,?,?,?,?,?,?,?)"] * len(rows))
                    values = tuple(value for row in rows for value in row)
                    db.execute(insert_sql + placeholders, values)
                if self.query_log_retention_limit:
                    db.execute(
                        "DELETE FROM query_logs WHERE id NOT IN "
                        "(SELECT id FROM query_logs ORDER BY id DESC LIMIT ?)",
                        (self.query_log_retention_limit,),
                    )
        except Exception as exc:
            with self._lock:
                self._query_log_write_errors += len(batch)
            print(f"DNS query log batch write failed: {exc}", flush=True)

    def answer(
        self, wire: bytes, client_ip: str, transport: str = "udp",
        *, prepared_matching_policies: tuple[dict, list[dict], list[dict], tuple] | None = None,
    ) -> bytes | None:
        started = time.monotonic()
        try:
            return self._answer(wire, client_ip, prepared_matching_policies=prepared_matching_policies)
        finally:
            self._record_query_duration(transport, time.monotonic() - started)

    def answer_cache_hit(
        self, wire: bytes, client_ip: str, transport: str, *, fields: tuple | None = None,
        prepared_matches: list | None = None,
    ) -> tuple[bytes, float] | None:
        started = time.monotonic()
        config = self._query_config_snapshot[1]
        blocklists_loaded, active_blocklists = self._blocklist_cache_snapshot
        if config is None or not blocklists_loaded:
            return None
        with self._log_lock:
            if (
                not self._log_accepting
                or self._log_queue.qsize() >= self._log_queue.maxsize - self.stream_worker_count * 3
            ):
                return None
        fields = fields if fields is not None else self._simple_query_fields(wire)
        if fields is None:
            return None
        cached, _matching_policies = self._answer_simple_cache_hit(
            wire, client_ip, started, fields, config=config, active_blocklists=active_blocklists,
            allow_shared_policy_response=True,
        )
        if cached is None:
            if (
                prepared_matches is not None and _matching_policies and not active_blocklists
                and not config.get("has_dynamic_policies", True)
            ):
                prepared_matches.append((config, _matching_policies, active_blocklists, fields))
            return None
        self._record_query_duration(transport, time.monotonic() - started)
        return cached, started

    @staticmethod
    def _static_policy_response_cache_key(policy: dict, fields: tuple | None) -> tuple | None:
        if (
            fields is None
            or policy["action_type"] not in {"answer", "answer_aaaa"}
            or policy["schedule_json"]
            or policy["expires_on"]
        ):
            return None
        return (
            policy["id"], policy["domain"], policy["action_type"], policy["target"], policy["ttl"],
            fields[1], fields[2], fields[4], fields[5], fields[6], fields[7], fields[8],
        )

    def _policy_response_cache(self) -> OrderedDict:
        cache_local = getattr(self, "_policy_response_cache_local", None)
        if cache_local is None:
            cache_local = threading.local()
            self._policy_response_cache_local = cache_local
        cache = getattr(cache_local, "responses", None)
        if cache is None:
            cache = OrderedDict()
            cache_local.responses = cache
        return cache

    def _cached_policy_response(self, key: tuple | None, query_id: int, *, allow_shared: bool = False) -> bytes | None:
        if key is None:
            return None
        cache = self._policy_response_cache()
        template = cache.get(key)
        if template is None:
            if not allow_shared:
                return None
            shared_cache = getattr(self, "_policy_response_cache_shared", None)
            shared_lock = getattr(self, "_policy_response_cache_shared_lock", None)
            if shared_cache is None or shared_lock is None:
                return None
            with shared_lock:
                template = shared_cache.get(key)
                if template is not None:
                    shared_cache.move_to_end(key)
            if template is None:
                return None
            cache[key] = template
            while len(cache) > DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES:
                cache.popitem(last=False)
        else:
            cache.move_to_end(key)
        return struct.pack("!H", query_id) + template[2:]

    def _store_policy_response(self, key: tuple | None, wire: bytes) -> None:
        if key is None:
            return
        cache = self._policy_response_cache()
        cache[key] = b"\x00\x00" + wire[2:]
        cache.move_to_end(key)
        while len(cache) > DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES:
            cache.popitem(last=False)
        shared_cache = getattr(self, "_policy_response_cache_shared", None)
        shared_lock = getattr(self, "_policy_response_cache_shared_lock", None)
        if shared_cache is not None and shared_lock is not None:
            with shared_lock:
                shared_cache[key] = b"\x00\x00" + wire[2:]
                shared_cache.move_to_end(key)
                while len(shared_cache) > DNS_POLICY_RESPONSE_CACHE_MAX_ENTRIES:
                    shared_cache.popitem(last=False)

    def _answer(
        self, wire: bytes, client_ip: str, *,
        prepared_matching_policies: tuple[dict, list[dict], list[dict], tuple] | None = None,
    ) -> bytes | None:
        started = time.monotonic()
        flight = None
        flight_key = None
        flight_owner = False
        flight_response_wire = None
        matching_policies = None
        prepared_fields = None
        try:
            if prepared_matching_policies is not None:
                config, _matches, blocklists, prepared_fields = prepared_matching_policies
                if not (
                    self._query_config_snapshot[1] is config
                    and self._blocklist_cache_snapshot[1] is blocklists
                    and not blocklists
                ):
                    prepared_matching_policies = None
            fields = prepared_fields if prepared_fields is not None else self._simple_query_fields(wire)
            if fields is not None:
                if prepared_matching_policies is None:
                    cached, matching_policies = self._answer_simple_cache_hit(wire, client_ip, started, fields)
                    if cached is not None:
                        return cached
                query = self._simple_query_message(fields)
            else:
                query = dns.message.from_wire(wire)
            if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
                response = dns.message.make_response(query, recursion_available=False)
                response.set_rcode(dns.rcode.FORMERR if not query.question else dns.rcode.NOTIMP)
                return response.to_wire()

            client_requests_dnssec_status = bool(query.flags & dns.flags.AD) or (
                query.edns >= 0 and bool(query.ednsflags & dns.flags.DO)
            )
            client_disables_dnssec = bool(query.flags & dns.flags.CD)
            question = query.question[0]
            qname = question.name.to_text().rstrip(".")
            qtype = dns.rdatatype.to_text(question.rdtype)
            if qtype in {"AXFR", "IXFR"}:
                response = dns.message.make_response(query, recursion_available=False)
                response.set_rcode(dns.rcode.REFUSED)
                self._log(client_ip, qname, qtype, "区域传送需 TCP", "UDP/DNS 消息", "REFUSED", (time.monotonic() - started) * 1000)
                return response.to_wire()
            policy = None
            if prepared_matching_policies is not None:
                matching_policies = prepared_matching_policies[1]
            elif matching_policies is None:
                matching_policies = self._matching_policies(client_ip, qname, qtype)
            for candidate in matching_policies:
                if candidate["action_type"] == "answer_pool":
                    candidate["healthy_addresses"] = self._healthy_policy_addresses(candidate)
                    if not candidate["healthy_addresses"]:
                        continue
                policy = candidate
                break
            policy_response_cache_key = self._static_policy_response_cache_key(policy, fields) if policy else None
            if policy_response_cache_key is not None:
                cached_policy_response = self._cached_policy_response(policy_response_cache_key, query.id)
                if cached_policy_response is not None:
                    action = "固定 A" if policy["action_type"] == "answer" else "固定 AAAA"
                    self._log(client_ip, qname, qtype, action, policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                    return cached_policy_response
            if policy is None:
                authoritative = self._authoritative_answer(query, qname, qtype, client_ip, started)
                if authoritative is not None:
                    if fields is not None and not matching_policies:
                        zone = self._matching_zone(qname)
                        if zone is not None:
                            rrsets = self._simple_authoritative_rrsets(zone, qname, qtype)
                            if rrsets:
                                key = self._authoritative_cache_key(zone, fields)
                                ttl = min(rrset.ttl for rrset in rrsets)
                                self._authoritative_cache_store(key, authoritative, ttl)
                    return authoritative
            if policy and policy["action_type"] in {"block_nxdomain", "block_refused"}:
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                rcode = dns.rcode.NXDOMAIN if policy["action_type"] == "block_nxdomain" else dns.rcode.REFUSED
                response.set_rcode(rcode)
                action = "威胁域名拦截" if policy.get("_blocklist") else "策略拦截"
                self._log(client_ip, qname, qtype, action, policy["name"], dns.rcode.to_text(rcode), (time.monotonic() - started) * 1000)
                return response.to_wire()
            if policy and policy["action_type"] == "answer":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                rrset = policy.get("_answer_rrset")
                if rrset is not None and question.name.to_text().rstrip(".") == policy["domain"].rstrip(".").lower():
                    response.answer.append(rrset)
                else:
                    rdata = policy.get("_answer_rdata")
                    if rdata is not None:
                        response.answer.append(dns.rrset.from_rdata(question.name, policy["ttl"], rdata))
                    else:
                        response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", "A", policy["target"]))
                self._log(client_ip, qname, qtype, "固定 A", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                response_wire = response.to_wire()
                self._store_policy_response(policy_response_cache_key, response_wire)
                return response_wire
            if policy and policy["action_type"] == "answer_aaaa":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                rrset = policy.get("_answer_rrset")
                if rrset is not None and question.name.to_text().rstrip(".") == policy["domain"].rstrip(".").lower():
                    response.answer.append(rrset)
                else:
                    rdata = policy.get("_answer_rdata")
                    if rdata is not None:
                        response.answer.append(dns.rrset.from_rdata(question.name, policy["ttl"], rdata))
                    else:
                        response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", "AAAA", policy["target"]))
                self._log(client_ip, qname, qtype, "固定 AAAA", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                response_wire = response.to_wire()
                self._store_policy_response(policy_response_cache_key, response_wire)
                return response_wire
            if policy and policy["action_type"] == "answer_pool":
                response = dns.message.make_response(query, recursion_available=bool(query.flags & dns.flags.RD))
                addresses = self._ordered_policy_addresses(policy)
                rdata_by_address = policy.get("_answer_rdata_by_address")
                if rdata_by_address is not None:
                    rrset = dns.rrset.RRset(question.name, dns.rdataclass.IN, dns.rdatatype.from_text(qtype))
                    for address in addresses:
                        rrset.add(rdata_by_address[address], policy["ttl"])
                    response.answer.append(rrset)
                else:
                    response.answer.append(dns.rrset.from_text(question.name, policy["ttl"], "IN", qtype, *addresses))
                self._log(client_ip, qname, qtype, f"{qtype} 轮询", policy["line"], "NOERROR", (time.monotonic() - started) * 1000)
                # dnspython shuffles RRset data by default; preserve the rotated order.
                return response.to_wire(want_shuffle=False)

            group_name = policy["target"] if policy else None
            if not self._recursion_allowed(client_ip):
                response = dns.message.make_response(query, recursion_available=False)
                response.set_rcode(dns.rcode.REFUSED)
                self._log(client_ip, qname, qtype, "递归访问控制拒绝", group_name or "默认上游", "REFUSED", (time.monotonic() - started) * 1000)
                return response.to_wire()
            group = self._get_group(group_name)
            route_name = policy["line"] if policy else "默认上游"
            if group is None:
                response = self._servfail(query)
                self._log(client_ip, qname, qtype, "上游组未配置", group_name or "默认组未设置", "SERVFAIL", (time.monotonic() - started) * 1000)
                return response.to_wire()

            trust_upstream_ad = bool(group.get("trust_dnssec_ad", False)) and group.get("transport", "udp") in {"tls", "doh"}
            if trust_upstream_ad:
                if client_disables_dnssec:
                    query.flags &= ~dns.flags.AD
                else:
                    query.flags |= dns.flags.AD
            cache_key = self._cache_key(group, query)
            clear_cached_ad = not trust_upstream_ad or not client_requests_dnssec_status or client_disables_dnssec
            cached = self._cache_get(
                cache_key,
                query.id,
                fast_wire=query.edns < 0 or (query.edns == 0 and query.ednsflags == 0),
                edns=query.edns,
                payload=query.payload,
                ednsflags=query.ednsflags,
                clear_ad=clear_cached_ad,
            ) if cache_key is not None else None
            if cached is not None:
                if isinstance(cached, bytes):
                    rcode = dns.rcode.to_text(cached[3] & 0x0F)
                    self._log(client_ip, qname, qtype, "上游缓存命中", route_name, rcode, (time.monotonic() - started) * 1000)
                    return cached
                self._echo_dnssec_ok(query, cached)
                if clear_cached_ad:
                    cached.flags &= ~dns.flags.AD
                rcode = dns.rcode.to_text(cached.rcode())
                self._log(client_ip, qname, qtype, "上游缓存命中", route_name, rcode, (time.monotonic() - started) * 1000)
                return cached.to_wire()

            if cache_key is not None:
                flight_key = cache_key
                flight, flight_owner = self._join_inflight_query(cache_key)
                if not flight_owner:
                    flight.event.wait()
                    if flight.response_wire is not None:
                        cached = self._cache_get(
                            cache_key,
                            query.id,
                            fast_wire=query.edns < 0 or (query.edns == 0 and query.ednsflags == 0),
                            edns=query.edns,
                            payload=query.payload,
                            ednsflags=query.ednsflags,
                            clear_ad=clear_cached_ad,
                            count_miss=False,
                        )
                        if cached is not None:
                            if isinstance(cached, bytes):
                                rcode = dns.rcode.to_text(cached[3] & 0x0F)
                                self._record_cache_coalesced_query()
                                self._log(client_ip, qname, qtype, "上游并发合并", route_name, rcode, (time.monotonic() - started) * 1000)
                                return cached
                            self._echo_dnssec_ok(query, cached)
                            if clear_cached_ad:
                                cached.flags &= ~dns.flags.AD
                            rcode = dns.rcode.to_text(cached.rcode())
                            self._record_cache_coalesced_query()
                            self._log(client_ip, qname, qtype, "上游并发合并", route_name, rcode, (time.monotonic() - started) * 1000)
                            return cached.to_wire()

                        shared_wire = bytearray(flight.response_wire)
                        completed_at = flight.completed_at
                        if completed_at is None:
                            completed_at = time.monotonic()
                        elapsed = int(max(0.0, time.monotonic() - completed_at))
                        try:
                            ttl_offsets = self._wire_ttl_offsets(shared_wire)
                        except ValueError:
                            ttl_offsets = ()
                        for ttl_offset in ttl_offsets:
                            ttl = struct.unpack_from("!I", shared_wire, ttl_offset)[0]
                            struct.pack_into("!I", shared_wire, ttl_offset, max(0, ttl - elapsed))
                        struct.pack_into("!H", shared_wire, 0, query.id)
                        if clear_cached_ad:
                            flags = struct.unpack_from("!H", shared_wire, 2)[0] & ~DNS_FLAG_AD
                            struct.pack_into("!H", shared_wire, 2, flags)
                        shared_response = bytes(shared_wire)
                        rcode = dns.rcode.to_text(shared_response[3] & 0x0F)
                        self._record_cache_coalesced_query()
                        self._log(client_ip, qname, qtype, "上游并发合并", route_name, rcode, (time.monotonic() - started) * 1000)
                        return shared_response
            if flight_owner:
                cached = self._cache_get(
                    cache_key,
                    query.id,
                    fast_wire=query.edns < 0 or (query.edns == 0 and query.ednsflags == 0),
                    edns=query.edns,
                    payload=query.payload,
                    ednsflags=query.ednsflags,
                    clear_ad=False,
                    count_miss=False,
                )
                if cached is not None:
                    if isinstance(cached, bytes):
                        flight_response_wire = cached
                        response_wire = cached
                        if clear_cached_ad:
                            response_wire_buffer = bytearray(response_wire)
                            flags = struct.unpack_from("!H", response_wire_buffer, 2)[0] & ~DNS_FLAG_AD
                            struct.pack_into("!H", response_wire_buffer, 2, flags)
                            response_wire = bytes(response_wire_buffer)
                        rcode = dns.rcode.to_text(response_wire[3] & 0x0F)
                        self._log(client_ip, qname, qtype, "上游缓存命中", route_name, rcode, (time.monotonic() - started) * 1000)
                        return response_wire
                    self._echo_dnssec_ok(query, cached)
                    flight_response_wire = cached.to_wire()
                    if clear_cached_ad:
                        cached.flags &= ~dns.flags.AD
                    rcode = dns.rcode.to_text(cached.rcode())
                    self._log(client_ip, qname, qtype, "上游缓存命中", route_name, rcode, (time.monotonic() - started) * 1000)
                    return cached.to_wire()

            response = self._query_upstream_group(query, group)
            if response is None:
                response = self._servfail(query)
                self._log(client_ip, qname, qtype, "上游超时", group["name"], "SERVFAIL", (time.monotonic() - started) * 1000)
            else:
                rcode = dns.rcode.to_text(response.rcode())
                if cache_key is not None and response.rcode() != dns.rcode.SERVFAIL:
                    self._cache_store(cache_key, response)
                action = "上游 SERVFAIL" if response.rcode() == dns.rcode.SERVFAIL else "上游转发"
                self._log(client_ip, qname, qtype, action, route_name, rcode, (time.monotonic() - started) * 1000)
            self._echo_dnssec_ok(query, response)
            if flight_owner:
                flight_response_wire = response.to_wire()
            if not trust_upstream_ad or not client_requests_dnssec_status or client_disables_dnssec:
                response.flags &= ~dns.flags.AD
            return response.to_wire()
        except (dns.exception.DNSException, ValueError, struct.error):
            return None
        finally:
            if flight_owner and flight is not None and flight_key is not None:
                self._complete_inflight_query(flight_key, flight, flight_response_wire)
