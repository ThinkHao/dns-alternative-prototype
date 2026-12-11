#!/usr/bin/env python3
"""Measure concurrent UDP/TCP DNS response throughput and latency."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import math
import secrets
import socket
import time

import dns.inet
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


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


def _run_reused_tcp(args: argparse.Namespace, query_name, query_type: int) -> tuple[list[tuple[float, str | None, str | None]], int, float]:
    worker_count = min(args.concurrency, args.queries)
    sockets: list[socket.socket] = []
    try:
        for _ in range(worker_count):
            sock = socket.create_connection((args.server, args.port), timeout=args.timeout)
            sock.setblocking(False)
            sockets.append(sock)

        warmup_failures = 0
        for index in range(args.warmup):
            sample = _request(args.server, args.port, query_name(index, warmup=True), query_type, "tcp", args.timeout, sockets[index % worker_count], edns=args.edns)
            warmup_failures += sample[2] is not None

        started = time.perf_counter()

        def run_worker(worker_index: int) -> list[tuple[float, str | None, str | None]]:
            sock = sockets[worker_index]
            try:
                return [
                    _request(args.server, args.port, query_name(index), query_type, "tcp", args.timeout, sock, edns=args.edns)
                    for index in range(worker_index, args.queries, worker_count)
                ]
            finally:
                sock.close()

        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            worker_samples = list(pool.map(run_worker, range(worker_count)))
        duration = time.perf_counter() - started
        samples = [sample for group in worker_samples for sample in group]
        return samples, warmup_failures, duration
    except OSError as exc:
        failed = (0.0, None, type(exc).__name__)
        return [failed] * args.queries, args.warmup, 0.0
    finally:
        for sock in sockets:
            sock.close()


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


def _run_protocol(args: argparse.Namespace, protocol: str) -> dict:
    query_type = dns.rdatatype.from_text(args.type)
    run_id = secrets.token_hex(4)

    def query_name(index: int, *, warmup: bool = False) -> str:
        if not args.unique_names:
            return args.name
        suffix = args.name.rstrip(".")
        label = f"bench-{run_id}-{'w' if warmup else 'q'}{index}"
        return f"{label}.{suffix}"

    if protocol == "tcp" and args.tcp_connection == "reuse":
        samples, warmup_failures, duration = _run_reused_tcp(args, query_name, query_type)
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
    latencies = sorted(sample[0] for sample in samples)
    rcodes = Counter(sample[1] for sample in samples if sample[1] is not None)
    errors = Counter(sample[2] for sample in samples if sample[2] is not None)

    def percentile(fraction: float) -> float:
        index = max(0, math.ceil(fraction * len(latencies)) - 1)
        return round(latencies[index], 2)

    return {
        "server": args.server,
        "port": args.port,
        "protocol": protocol.upper(),
        "tcp_connection_mode": args.tcp_connection if protocol == "tcp" else "not-applicable",
        "tcp_connection_setup_included": protocol == "tcp" and args.tcp_connection == "new",
        "udp_socket_mode": args.udp_socket if protocol == "udp" else "not-applicable",
        "udp_socket_setup_included": protocol == "udp" and args.udp_socket == "new",
        "query": f"{args.name} {args.type.upper()}",
        "edns": args.edns,
        "queries": args.queries,
        "concurrency": args.concurrency,
        "unique_names": args.unique_names,
        "warmup_failures": warmup_failures,
        "success": sum(sample[2] is None for sample in samples),
        "errors": dict(errors),
        "rcode_counts": dict(rcodes),
        "duration_seconds": round(duration, 3),
        "qps": round(args.queries / duration, 2) if duration else 0,
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
        "max_ms": round(latencies[-1], 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="127.0.0.1", help="DNS server address")
    parser.add_argument("--port", type=int, default=53, help="DNS UDP/TCP port")
    parser.add_argument("--protocol", choices=("udp", "tcp", "both"), default="both")
    parser.add_argument("--tcp-connection", choices=("new", "reuse"), default="new", help="open one connection per query or reuse one per worker")
    parser.add_argument("--udp-socket", choices=("new", "reuse"), default="new", help="open one socket per query or reuse one socket per worker")
    parser.add_argument("--queries", type=_positive_int, default=1000)
    parser.add_argument("--concurrency", type=_positive_int, default=16)
    parser.add_argument("--warmup", type=int, default=12)
    parser.add_argument("--name", default="example.com", help="DNS name to query")
    parser.add_argument("--unique-names", action="store_true", help="use a unique subdomain for every query to reduce cache hits")
    parser.add_argument("--edns", action="store_true", help="include an empty EDNS0 OPT record with a 1232-byte payload")
    parser.add_argument("--type", default="A", help="DNS record type")
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    if args.warmup < 0 or args.timeout <= 0:
        parser.error("--warmup must be non-negative and --timeout must be positive")
    protocols = ("udp", "tcp") if args.protocol == "both" else (args.protocol,)
    results = [_run_protocol(args, protocol) for protocol in protocols]
    for result in results:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return int(any(result["errors"] for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
