#!/usr/bin/env python3
"""Measure concurrent UDP/TCP DNS response throughput and latency."""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

import dns.inet
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype


def _parse_metrics_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("invalid metrics URL") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or "@" in parsed.netloc or parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError("must be an HTTP(S) metrics URL without credentials, query parameters, or a fragment")
    return value


def _parse_metrics_ca(value: str) -> str:
    path = Path(value).expanduser()
    if not path.is_file():
        raise argparse.ArgumentTypeError("metrics CA file does not exist")
    return str(path)


def _read_metrics(url: str, ca_file: str | None = None, insecure: bool = False) -> dict[tuple[str, tuple[tuple[str, str], ...]], float]:
    handlers = [ProxyHandler({})]
    if ca_file or insecure:
        context = ssl.create_default_context()
        if insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context.load_verify_locations(cafile=ca_file)
        handlers.append(HTTPSHandler(context=context))
    opener = build_opener(*handlers)
    request = Request(url, headers={"Accept": "text/plain; version=0.0.4", "User-Agent": "dns-alternative-benchmark/1"})
    try:
        with opener.open(request, timeout=5) as response:
            body = response.read().decode("utf-8")
    except (OSError, URLError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"unable to read server metrics from {url}: {exc}") from exc

    samples: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        sample, _, _timestamp = line.partition(" ")
        name, labels = sample, ()
        if "{" in sample and sample.endswith("}"):
            name, raw_labels = sample.split("{", 1)
            labels = tuple(sorted(
                (match.group(1), match.group(2).replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n"))
                for match in re.finditer(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"', raw_labels[:-1])
            ))
        value_text = line[len(sample):].strip().split(None, 1)[0]
        try:
            value = float(value_text)
        except ValueError:
            continue
        if math.isfinite(value):
            samples[(name, labels)] = value
    if not any(name.startswith("dns_alternative_") for name, _labels in samples):
        raise RuntimeError(f"{url} did not return DNS Alternative Prometheus metrics")
    return samples


def _sample(samples: dict, name: str, **labels: str) -> float | None:
    return samples.get((name, tuple(sorted(labels.items()))))


def _counter_delta(before: dict, after: dict, name: str, **labels: str) -> int | None:
    first = _sample(before, name, **labels)
    last = _sample(after, name, **labels)
    if first is None or last is None or last < first:
        return None
    return int(last - first)


def _histogram_delta(before: dict, after: dict, name: str, transport: str) -> dict:
    count = _counter_delta(before, after, f"{name}_count", transport=transport)
    if count is None:
        return {"count": None, "p95_bucket_seconds": None, "mean_seconds": None}
    mean_seconds = None
    if count:
        first_sum = _sample(before, f"{name}_sum", transport=transport)
        last_sum = _sample(after, f"{name}_sum", transport=transport)
        if first_sum is not None and last_sum is not None and last_sum >= first_sum:
            mean_seconds = round((last_sum - first_sum) / count, 6)
    if count == 0:
        return {"count": 0, "p95_bucket_seconds": None, "mean_seconds": None}

    bucket_deltas = []
    for bound in ("0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "+Inf"):
        first = _sample(before, f"{name}_bucket", transport=transport, le=bound)
        last = _sample(after, f"{name}_bucket", transport=transport, le=bound)
        if first is None or last is None or last < first:
            return {"count": count, "p95_bucket_seconds": None, "mean_seconds": mean_seconds}
        bucket_deltas.append((bound, int(last - first)))
    rank = math.ceil(count * 0.95)
    for bound, cumulative_count in bucket_deltas:
        if cumulative_count >= rank:
            return {
                "count": count,
                "p95_bucket_seconds": float(bound) if bound != "+Inf" else None,
                "mean_seconds": mean_seconds,
            }
    return {"count": count, "p95_bucket_seconds": None, "mean_seconds": mean_seconds}


def _server_metrics_delta(before: dict, after: dict, protocol: str) -> dict:
    transport = protocol.lower()
    cache_hits = _counter_delta(before, after, "dns_alternative_cache_hits_total")
    cache_misses = _counter_delta(before, after, "dns_alternative_cache_misses_total")
    cache_coalesced = _counter_delta(before, after, "dns_alternative_cache_coalesced_queries_total")
    cache_requests = cache_hits + cache_misses + cache_coalesced
    return {
        "measurement_scope": "includes_warmup; concurrent clients may affect deltas",
        "histograms": {
            "dns_query": _histogram_delta(before, after, "dns_alternative_dns_query_duration_seconds", transport),
            "handler": _histogram_delta(before, after, "dns_alternative_dns_handler_duration_seconds", transport),
            "worker_dispatch": _histogram_delta(before, after, "dns_alternative_dns_worker_dispatch_wait_seconds", transport),
            "upstream": {
                upstream_transport: _histogram_delta(before, after, "dns_alternative_upstream_query_duration_seconds", upstream_transport)
                for upstream_transport in ("udp", "tls", "doh")
            },
        },
        "counter_deltas": {
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_coalesced_queries": cache_coalesced,
            "cache_hit_ratio_percent": None if not cache_requests else round(cache_hits * 100 / cache_requests, 2),
            "query_log_write_errors": _counter_delta(before, after, "dns_alternative_query_log_write_errors_total"),
            "query_log_dropped": _counter_delta(before, after, "dns_alternative_query_log_dropped_total"),
            "upstream_results": {
                upstream_transport: {
                    counter_name: _counter_delta(
                        before,
                        after,
                        f"dns_alternative_upstream_{counter_name}_total",
                        transport=upstream_transport,
                    )
                    for counter_name in ("attempts", "responses", "transport_errors", "servfails")
                }
                for upstream_transport in ("udp", "tls", "doh")
            },
        },
        "gauges_after": {
            "query_log_queue_depth": _sample(after, "dns_alternative_query_log_queue_depth"),
            "worker_queue_depth": _sample(after, "dns_alternative_dns_worker_queue_depth", transport=transport),
            "udp_socket_receive_buffer_requested_bytes": _sample(after, "dns_alternative_dns_udp_socket_receive_buffer_requested_bytes"),
            "udp_socket_receive_buffer_effective_bytes": _sample(after, "dns_alternative_dns_udp_socket_receive_buffer_effective_bytes"),
        },
    }


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _unique_ratio_percent(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 99") from exc
    if not 1 <= number <= 99:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 99")
    return number


def _target_unique_query_count(query_count: int, ratio_percent: int) -> int:
    return (query_count * ratio_percent + 50) // 100


def _is_unique_ratio_query(index: int, query_count: int, ratio_percent: int) -> bool:
    unique_count = _target_unique_query_count(query_count, ratio_percent)
    return ((index + 1) * unique_count // query_count) > (index * unique_count // query_count)


def _request(server: str, port: int, name: str, rdtype: int, protocol: str, timeout: float, sock: socket.socket | None = None, *, edns: bool = False) -> tuple[float, str | None, str | None]:
    started = time.perf_counter()
    try:
        query = dns.message.make_query(name, rdtype)
        if edns:
            query.use_edns(edns=0, payload=1232)
        if protocol == "udp":
            response = dns.query.udp(query, server, port=port, timeout=timeout, sock=sock)
        else:
            response = dns.query.tcp(query, server, port=port, timeout=timeout, sock=sock)
        return (time.perf_counter() - started) * 1000, dns.rcode.to_text(response.rcode()), None
    except Exception as exc:
        return (time.perf_counter() - started) * 1000, None, type(exc).__name__


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise EOFError("connection closed before DNS response was complete")
        chunks.extend(chunk)
    return bytes(chunks)


def _request_reused_tcp_socket(
    sock: socket.socket,
    name: str,
    query_type: int,
    query_id: int,
    *,
    edns: bool = False,
) -> tuple[float, str | None, str | None]:
    started = time.perf_counter()
    try:
        question = dns.name.from_text(name).to_wire() + struct.pack("!HH", query_type, 1)
        additional = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
        wire = struct.pack("!HHHHHH", query_id, dns.flags.RD, 1, 0, 0, int(edns)) + question + additional
        sock.sendall(struct.pack("!H", len(wire)) + wire)
        response_length = int.from_bytes(_recv_exact(sock, 2), "big")
        if response_length < 12:
            raise ValueError("invalid DNS response length")
        response = _recv_exact(sock, response_length)
        response_id, response_flags = struct.unpack_from("!HH", response)
        if response_id != query_id or not response_flags & 0x8000:
            raise dns.query.BadResponse
        return (time.perf_counter() - started) * 1000, dns.rcode.to_text(response_flags & 0x0F), None
    except Exception as exc:
        return (time.perf_counter() - started) * 1000, None, type(exc).__name__


def _run_reused_tcp(args: argparse.Namespace, query_name, query_type: int) -> tuple[list[tuple[float, str | None, str | None]], int, float]:
    worker_count = min(args.concurrency, args.queries)
    start_time = [0.0]
    ready_barrier = threading.Barrier(
        worker_count + 1,
        action=lambda: start_time.__setitem__(0, time.perf_counter()),
    )

    def run_worker(worker_index: int) -> tuple[list[tuple[float, str | None, str | None]], int]:
        worker_samples: list[tuple[float, str | None, str | None]] = []
        warmup_failures = 0
        sock: socket.socket | None = None
        connection_error: OSError | None = None
        try:
            sock = socket.create_connection((args.server, args.port), timeout=args.timeout)
            sock.settimeout(args.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            connection_error = exc

        try:
            for index in range(worker_index, args.warmup, worker_count):
                if sock is None:
                    warmup_failures += 1
                    continue
                sample = _request_reused_tcp_socket(
                    sock,
                    query_name(index, warmup=True),
                    query_type,
                    index & 0xFFFF,
                    edns=args.edns,
                )
                warmup_failures += sample[2] is not None

            ready_barrier.wait(timeout=args.timeout + 5)
            request_indexes = range(worker_index, args.queries, worker_count)
            if sock is None:
                error = type(connection_error).__name__ if connection_error else "ConnectionError"
                worker_samples = [(0.0, None, error) for _ in request_indexes]
            else:
                for offset, index in enumerate(request_indexes):
                    sample = _request_reused_tcp_socket(
                        sock,
                        query_name(index),
                        query_type,
                        index & 0xFFFF,
                        edns=args.edns,
                    )
                    worker_samples.append(sample)
                    if sample[2] is not None:
                        worker_samples.extend(
                            (0.0, None, sample[2])
                            for _ in range(offset + 1, len(request_indexes))
                        )
                        break
        finally:
            if sock is not None:
                sock.close()
        return worker_samples, warmup_failures

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(run_worker, worker_index) for worker_index in range(worker_count)]
        try:
            ready_barrier.wait(timeout=args.timeout + 5)
        except threading.BrokenBarrierError as exc:
            ready_barrier.abort()
            raise RuntimeError("TCP benchmark workers did not become ready before the timeout") from exc
        worker_results = [future.result() for future in futures]

    duration = time.perf_counter() - start_time[0]
    samples = [sample for group, _ in worker_results for sample in group]
    warmup_failures = sum(failures for _, failures in worker_results)
    return samples, warmup_failures, duration


def _run_reused_udp(args: argparse.Namespace, query_name, query_type: int) -> tuple[list[tuple[float, str | None, str | None]], int, float]:
    worker_count = min(args.concurrency, args.queries)
    sockets: list[socket.socket] = []
    try:
        family = dns.inet.af_for_address(args.server)
        for _ in range(worker_count):
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sockets.append(sock)

        warmup_failures = 0
        for index in range(args.warmup):
            sample = _request(args.server, args.port, query_name(index, warmup=True), query_type, "udp", args.timeout, sockets[index % worker_count], edns=args.edns)
            warmup_failures += sample[2] is not None

        started = time.perf_counter()

        def run_worker(worker_index: int) -> list[tuple[float, str | None, str | None]]:
            sock = sockets[worker_index]
            return [
                _request(args.server, args.port, query_name(index), query_type, "udp", args.timeout, sock, edns=args.edns)
                for index in range(worker_index, args.queries, worker_count)
            ]

        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            worker_samples = list(pool.map(run_worker, range(worker_count)))
        duration = time.perf_counter() - started
        samples = [sample for group in worker_samples for sample in group]
        return samples, warmup_failures, duration
    except (OSError, ValueError) as exc:
        failed = (0.0, None, type(exc).__name__)
        return [failed] * args.queries, args.warmup, 0.0
    finally:
        for sock in sockets:
            sock.close()


class _AsyncUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.pending: dict[int, asyncio.Future[tuple[bytes, float]]] = {}
        self.next_id = secrets.randbelow(1 << 16)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, _address) -> None:
        if len(data) < 2:
            return
        future = self.pending.get(int.from_bytes(data[:2], "big"))
        if future is not None and not future.done():
            future.set_result((data, time.perf_counter()))

    def allocate_id(self) -> int:
        for _ in range(1 << 16):
            query_id = self.next_id
            self.next_id = (self.next_id + 1) & 0xFFFF
            if query_id not in self.pending:
                return query_id
        raise RuntimeError("all DNS transaction IDs are in use")


async def _async_udp_request(
    protocol: _AsyncUDPProtocol,
    remote_addr: tuple,
    query_name: str,
    query_type: int,
    timeout: float,
    *,
    edns: bool = False,
) -> tuple[float, str | None, str | None]:
    loop = asyncio.get_running_loop()
    started = time.perf_counter()
    query_id = protocol.allocate_id()
    query = dns.message.make_query(query_name, query_type)
    query.id = query_id
    if edns:
        query.use_edns(edns=0, payload=1232)
    future = loop.create_future()
    protocol.pending[query_id] = future
    try:
        if protocol.transport is None:
            raise OSError("UDP transport is not ready")
        protocol.transport.sendto(query.to_wire(), remote_addr)
        data, completed_at = await asyncio.wait_for(future, timeout=timeout)
        response = dns.message.from_wire(data)
        if (
            response.id != query_id
            or not response.flags & dns.flags.QR
            or response.question != query.question
        ):
            raise ValueError("invalid DNS response")
        return (completed_at - started) * 1000, dns.rcode.to_text(response.rcode()), None
    except Exception as exc:
        return (time.perf_counter() - started) * 1000, None, type(exc).__name__
    finally:
        protocol.pending.pop(query_id, None)


async def _run_async_udp(
    args: argparse.Namespace,
    query_name,
    query_type: int,
) -> tuple[list[tuple[float, str | None, str | None]], int, float]:
    worker_count = min(args.concurrency, args.queries)
    family = dns.inet.af_for_address(args.server)
    local_host = "::" if family == socket.AF_INET6 else "0.0.0.0"
    loop = asyncio.get_running_loop()
    protocol = _AsyncUDPProtocol()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(local_host, 0),
            family=family,
        )
    except OSError as exc:
        return [(0.0, None, type(exc).__name__)] * args.queries, args.warmup, 0.0

    remote_addr = (args.server, args.port)
    try:
        warmup_failures = 0
        for index in range(args.warmup):
            sample = await _async_udp_request(
                protocol,
                remote_addr,
                query_name(index, warmup=True),
                query_type,
                args.timeout,
                edns=args.edns,
            )
            warmup_failures += sample[2] is not None

        started = time.perf_counter()

        async def run_worker(worker_index: int) -> list[tuple[float, str | None, str | None]]:
            return [
                await _async_udp_request(
                    protocol,
                    remote_addr,
                    query_name(index),
                    query_type,
                    args.timeout,
                    edns=args.edns,
                )
                for index in range(worker_index, args.queries, worker_count)
            ]

        worker_results = await asyncio.gather(*(run_worker(index) for index in range(worker_count)))
        duration = time.perf_counter() - started
        samples = [sample for group in worker_results for sample in group]
        return samples, warmup_failures, duration
    finally:
        transport.close()


def _run_protocol(args: argparse.Namespace, protocol: str) -> dict:
    metrics_before = _read_metrics(args.metrics_url, args.metrics_ca, args.metrics_insecure) if args.metrics_url else None
    query_type = dns.rdatatype.from_text(args.type)
    run_id = secrets.token_hex(4)

    def query_name(index: int, *, warmup: bool = False) -> str:
        unique = args.unique_names or (
            not warmup
            and args.unique_ratio_percent
            and _is_unique_ratio_query(index, args.queries, args.unique_ratio_percent)
        )
        if not unique:
            return args.name
        suffix = args.name.rstrip(".")
        label = f"bench-{run_id}-{'w' if warmup else 'q'}{index}"
        return f"{label}.{suffix}"

    client_cpu_started = time.process_time()
    client_wall_started = time.perf_counter()
    if protocol == "tcp" and args.tcp_connection == "reuse":
        samples, warmup_failures, duration = _run_reused_tcp(args, query_name, query_type)
    elif protocol == "udp" and args.udp_engine == "asyncio":
        samples, warmup_failures, duration = asyncio.run(_run_async_udp(args, query_name, query_type))
    elif protocol == "udp" and args.udp_socket == "reuse":
        samples, warmup_failures, duration = _run_reused_udp(args, query_name, query_type)
    else:
        warmup_failures = sum(
            _request(args.server, args.port, query_name(index, warmup=True), query_type, protocol, args.timeout, edns=args.edns)[2] is not None
            for index in range(args.warmup)
        )
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            samples = list(pool.map(
                lambda index: _request(args.server, args.port, query_name(index), query_type, protocol, args.timeout, edns=args.edns),
                range(args.queries),
            ))
        duration = time.perf_counter() - started
    client_cpu_seconds = time.process_time() - client_cpu_started
    client_wall_seconds = time.perf_counter() - client_wall_started
    latencies = sorted(sample[0] for sample in samples)
    rcodes = Counter(sample[1] for sample in samples if sample[1] is not None)
    errors = Counter(sample[2] for sample in samples if sample[2] is not None)

    def percentile(fraction: float) -> float:
        index = max(0, math.ceil(fraction * len(latencies)) - 1)
        return round(latencies[index], 2)

    result = {
        "server": args.server,
        "port": args.port,
        "protocol": protocol.upper(),
        "tcp_connection_mode": args.tcp_connection if protocol == "tcp" else "not-applicable",
        "tcp_connection_setup_included": protocol == "tcp" and args.tcp_connection == "new",
        "udp_engine": args.udp_engine if protocol == "udp" else "not-applicable",
        "udp_socket_mode": "async-shared" if protocol == "udp" and args.udp_engine == "asyncio" else args.udp_socket if protocol == "udp" else "not-applicable",
        "udp_socket_setup_included": protocol == "udp" and args.udp_engine == "threaded" and args.udp_socket == "new",
        "query": f"{args.name} {args.type.upper()}",
        "edns": args.edns,
        "queries": args.queries,
        "concurrency": args.concurrency,
        "unique_names": args.unique_names,
        "unique_ratio_percent": 100 if args.unique_names else args.unique_ratio_percent or 0,
        "unique_query_count": args.queries if args.unique_names else _target_unique_query_count(args.queries, args.unique_ratio_percent or 0),
        "warmup_failures": warmup_failures,
        "success": sum(sample[2] is None for sample in samples),
        "errors": dict(errors),
        "rcode_counts": dict(rcodes),
        "duration_seconds": round(duration, 3),
        "qps": round(args.queries / duration, 2) if duration else 0,
        "client_cpu": {
            "cpu_seconds": round(client_cpu_seconds, 3),
            "wall_seconds": round(client_wall_seconds, 3),
            "average_cores": round(client_cpu_seconds / client_wall_seconds, 2) if client_wall_seconds else 0,
            "scope": "includes_warmup_and_connection_setup; excludes_metrics_scrapes",
        },
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
        "max_ms": round(latencies[-1], 2),
    }
    if metrics_before is not None:
        result["server_metrics"] = _server_metrics_delta(
            metrics_before,
            _read_metrics(args.metrics_url, args.metrics_ca, args.metrics_insecure),
            protocol,
        )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="127.0.0.1", help="DNS server address")
    parser.add_argument("--port", type=int, default=53, help="DNS UDP/TCP port")
    parser.add_argument("--protocol", choices=("udp", "tcp", "both"), default="both")
    parser.add_argument("--tcp-connection", choices=("new", "reuse"), default="new", help="open one connection per query or reuse one per worker")
    parser.add_argument("--udp-socket", choices=("new", "reuse"), default="new", help="open one socket per query or reuse one socket per worker")
    parser.add_argument(
        "--udp-engine",
        choices=("auto", "threaded", "asyncio"),
        default="auto",
        help="auto selects asyncio for all concurrency levels; explicit values override",
    )
    parser.add_argument("--queries", type=_positive_int, default=1000)
    parser.add_argument("--concurrency", type=_positive_int, default=16)
    parser.add_argument("--warmup", type=int, default=12)
    parser.add_argument("--name", default="example.com", help="DNS name to query")
    parser.add_argument("--unique-names", action="store_true", help="use a unique subdomain for every query to reduce cache hits")
    parser.add_argument("--unique-ratio-percent", type=_unique_ratio_percent, help="use unique names for this percentage of measurement queries; warmup uses the base name")
    parser.add_argument("--edns", action="store_true", help="include an empty EDNS0 OPT record with a 1232-byte payload")
    parser.add_argument("--type", default="A", help="DNS record type")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--metrics-url", type=_parse_metrics_url, help="optionally capture server-side Prometheus metric deltas (fetched directly, without proxy settings)")
    parser.add_argument("--metrics-ca", type=_parse_metrics_ca, help="CA certificate file to trust only for HTTPS metrics scraping")
    parser.add_argument("--metrics-insecure", action="store_true", help="skip certificate and hostname verification only for HTTPS metrics scraping")
    args = parser.parse_args()
    if args.unique_names and args.unique_ratio_percent:
        parser.error("--unique-names and --unique-ratio-percent cannot be used together")
    if args.udp_engine == "auto":
        args.udp_engine = "asyncio"
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    if args.udp_engine == "asyncio" and args.concurrency > (1 << 16) - 1:
        parser.error("--concurrency must not exceed 65535 with --udp-engine asyncio")
    if args.warmup < 0 or args.timeout <= 0:
        parser.error("--warmup must be non-negative and --timeout must be positive")
    if args.metrics_ca and not args.metrics_url:
        parser.error("--metrics-ca requires --metrics-url")
    if args.metrics_ca and urlsplit(args.metrics_url).scheme != "https":
        parser.error("--metrics-ca can only be used with an HTTPS metrics URL")
    if args.metrics_insecure and not args.metrics_url:
        parser.error("--metrics-insecure requires --metrics-url")
    if args.metrics_insecure and urlsplit(args.metrics_url).scheme != "https":
        parser.error("--metrics-insecure can only be used with an HTTPS metrics URL")
    if args.metrics_ca and args.metrics_insecure:
        parser.error("--metrics-ca and --metrics-insecure cannot be used together")
    protocols = ("udp", "tcp") if args.protocol == "both" else (args.protocol,)
    try:
        results = [_run_protocol(args, protocol) for protocol in protocols]
    except RuntimeError as exc:
        parser.error(str(exc))
    for result in results:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return int(any(result["errors"] for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
