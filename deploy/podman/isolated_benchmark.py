#!/usr/bin/env python3
"""Run repeatable DNS benchmarks against an isolated database clone."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Optional
from urllib.request import ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dnsdist"))
from render_frontend_config import render_config as render_dnsdist_config


OFFICIAL_IMAGE = re.compile(
    r"ghcr\.io/thinkhao/dns-alternative-prototype(?::v\d+\.\d+\.\d+|@sha256:[0-9a-f]{64})\Z"
)
DEFAULT_DB_PATH = Path("/var/lib/dns-alternative/dns-alternative-prototype.sqlite3")
TEMP_ROOT = Path("/var/tmp")
CONTAINER_UID = 10001


class BenchmarkError(RuntimeError):
    pass


class MockDnsUpstream:
    """Local UDP responder used only by isolated performance runs."""

    def __init__(self, delay_ms: float):
        self.delay_seconds = delay_ms / 1000
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.address, self.port = self.socket.getsockname()
        self.socket.settimeout(0.2)
        self._stopping = threading.Event()
        self._counts_lock = threading.Lock()
        self._requests = 0
        self._responses = 0
        self._workers = ThreadPoolExecutor(max_workers=128, thread_name_prefix="dns-alt-mock-upstream")
        self._thread = threading.Thread(target=self._serve, name="dns-alt-mock-upstream", daemon=True)
        self._thread.start()

    @staticmethod
    def response_wire(query: bytes) -> bytes | None:
        if len(query) < 17:
            return None
        query_id, query_flags, question_count = struct.unpack_from("!HHH", query)
        if question_count != 1:
            return None
        offset = 12
        labels = []
        while offset < len(query):
            label_length = query[offset]
            offset += 1
            if label_length == 0:
                break
            if label_length & 0xC0 or label_length > 63 or offset + label_length > len(query):
                return None
            labels.append(query[offset:offset + label_length])
            offset += label_length
        if offset + 4 > len(query):
            return None
        question_end = offset + 4
        query_type, query_class = struct.unpack_from("!HH", query, offset)
        if query_class != 1:
            return None

        answer = b""
        if query_type == 1:
            address = b"\xc0\x00\x02\x35"
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0 if labels and labels[0].lower().startswith(b"bench-") else 30, len(address)) + address
        elif query_type == 28:
            address = bytes.fromhex("20010db8000000000000000000000001")
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 0 if labels and labels[0].lower().startswith(b"bench-") else 30, len(address)) + address

        response_flags = 0x8080 | (query_flags & 0x0100)
        header = struct.pack("!HHHHHH", query_id, response_flags, 1, int(bool(answer)), 0, 0)
        return header + query[12:question_end] + answer

    def _respond(self, query: bytes, client: tuple[str, int]) -> None:
        try:
            if self.delay_seconds:
                time.sleep(self.delay_seconds)
            response = self.response_wire(query)
            if response is not None:
                self.socket.sendto(response, client)
                with self._counts_lock:
                    self._responses += 1
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stopping.is_set():
            try:
                query, client = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._counts_lock:
                self._requests += 1
            if self.delay_seconds:
                try:
                    self._workers.submit(self._respond, query, client)
                except RuntimeError:
                    break
            else:
                self._respond(query, client)

    def stats(self) -> dict[str, int]:
        with self._counts_lock:
            return {"requests": self._requests, "responses": self._responses}

    def close(self) -> None:
        self._stopping.set()
        self.socket.close()
        self._thread.join(timeout=2)
        self._workers.shutdown(wait=True, cancel_futures=True)


def run(command: list[str], *, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise BenchmarkError(detail or "Podman 命令失败。")
    return result


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("必须是正整数。") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("必须是正整数。")
    return number


def nonnegative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("必须是非负整数。") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("必须是非负整数。")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("必须是正数。") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("必须是正数。")
    return number


def worker_count(value: str) -> int:
    number = positive_int(value)
    if number > 512:
        raise argparse.ArgumentTypeError("worker 数必须为 1 至 512。")
    return number


def mixed_unique_percent(value: str) -> int:
    number = positive_int(value)
    if number > 99:
        raise argparse.ArgumentTypeError("唯一名称比例必须为 1 至 99。")
    return number


def mock_upstream_delay_ms(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("mock 上游延迟必须为 0 至 1000 毫秒。") from exc
    if not math.isfinite(number) or not 0 <= number <= 1000:
        raise argparse.ArgumentTypeError("mock 上游延迟必须为 0 至 1000 毫秒。")
    return number


def validate_ports(dns_host: str, dns_port: int, api_port: int, backend_port: Optional[int] = None) -> None:
    ports = [dns_port, api_port] + ([backend_port] if backend_port is not None else [])
    if any(not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise BenchmarkError("隔离 DNS、后端和 API 端口必须互不相同，并位于 1024–65535。")
    probes = [
        (socket.SOCK_STREAM, dns_host, dns_port),
        (socket.SOCK_DGRAM, dns_host, dns_port),
        (socket.SOCK_STREAM, "127.0.0.1", api_port),
    ]
    if backend_port is not None:
        probes.extend((protocol, "127.0.0.1", backend_port) for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM))
    for protocol, host, port in probes:
        with socket.socket(socket.AF_INET, protocol) as probe:
            try:
                probe.bind((host, port))
            except OSError as exc:
                raise BenchmarkError(f"隔离端口 {host}:{port} 已被占用。") from exc


def validate_dns_host(host: str) -> str:
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as exc:
        raise BenchmarkError("DNS 监听地址必须是本机 IPv4 地址。") from exc
    if address.is_unspecified:
        raise BenchmarkError("DNS 监听地址不能使用通配地址。")
    private_networks = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    loopback_address = ipaddress.IPv4Address("127.0.0.1")
    if address != loopback_address and not any(address in network for network in private_networks):
        raise BenchmarkError("DNS 监听地址只允许使用 127.0.0.1 或 RFC1918 私有地址。")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((str(address), 0))
    except OSError as exc:
        raise BenchmarkError(f"DNS 监听地址 {address} 不属于本机。") from exc
    return str(address)


def validate_client_cidrs(values: list[str], dns_host: str) -> list[str]:
    if not values:
        if dns_host != "127.0.0.1":
            raise BenchmarkError("完整链路的非回环监听必须通过 --client-cidr 指定测试客户端网段。")
        values = ["127.0.0.1/32"]
    networks = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise BenchmarkError(f"无效的测试客户端网段：{value}") from exc
        if network.prefixlen == 0 or not (network.is_private or network.is_loopback):
            raise BenchmarkError(f"测试客户端网段必须是具体的内网或回环网段：{value}")
        if str(network) not in networks:
            networks.append(str(network))
    return networks


def reserve_loopback_port(exclude: set[int] | None = None) -> int:
    excluded = exclude or set()
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        if port not in excluded:
            return port
    raise BenchmarkError("无法为隔离 dnsdist metrics 选择可用端口。")


def render_dnsdist_metrics_config(metrics_port: int) -> str:
    if not 1024 <= metrics_port <= 65535:
        raise BenchmarkError("dnsdist metrics 端口必须在 1024–65535 范围内。")
    return "\n".join((
        f'webserver("127.0.0.1:{metrics_port}")',
        'setWebserverConfig({acl={"127.0.0.1/32"}, statsRequireAuthentication=false, dashboardRequiresAuthentication=true, apiRequiresAuthentication=true})',
        "",
    ))


def parse_dnsdist_metrics(payload: str) -> dict:
    counters: dict[str, float] = {}
    latency_buckets: dict[str, float] = {}
    latency_count: float | None = None
    latency_sum: float | None = None
    server_metrics: dict[str, dict[str, float]] = {}
    counter_names = {
        "dnsdist_queries": "queries",
        "dnsdist_responses": "responses",
        "dnsdist_downstream_timeouts": "downstream_timeouts",
        "dnsdist_downstream_send_errors": "downstream_send_errors",
        "dnsdist_acl_drops": "acl_drops",
        "dnsdist_no_policy": "no_policy",
    }
    server_metric_names = {
        "dnsdist_server_queries": "queries",
        "dnsdist_server_responses": "responses",
        "dnsdist_server_drops": "drops",
        "dnsdist_server_latency": "latency_ms",
        "dnsdist_server_outstanding": "outstanding",
        "dnsdist_server_status": "up",
    }
    for line in payload.splitlines():
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+0-9.eEinfINF]+)", line)
        if not match:
            continue
        name, raw_labels, raw_value = match.groups()
        try:
            value = float(raw_value)
        except ValueError:
            continue
        labels = {
            key: json.loads(f'"{escaped_value}"')
            for key, escaped_value in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"', raw_labels or "")
        }
        if name in counter_names and not labels:
            counters[counter_names[name]] = value
        elif name == "dnsdist_latency_bucket" and "le" in labels:
            latency_buckets[labels["le"]] = value
        elif name == "dnsdist_latency_count" and not labels:
            latency_count = value
        elif name == "dnsdist_latency_sum" and not labels:
            latency_sum = value
        elif name in server_metric_names and labels:
            server = labels.get("server") or labels.get("address") or labels.get("name")
            if server:
                server_metrics.setdefault(server, {})[server_metric_names[name]] = value
    if "queries" not in counters:
        raise BenchmarkError("dnsdist metrics 未返回 dnsdist_queries。")
    return {
        "counters": counters,
        "latency": {"buckets": latency_buckets, "count": latency_count, "sum_ms": latency_sum},
        "servers": server_metrics,
    }


def summarize_dnsdist_metrics(before: dict, after: dict) -> dict:
    before_counters = before.get("counters", {})
    after_counters = after.get("counters", {})
    counter_deltas = {
        name: round(after_counters.get(name, 0.0) - before_counters.get(name, 0.0), 3)
        for name in sorted(set(before_counters) | set(after_counters))
    }
    before_latency = before.get("latency", {})
    after_latency = after.get("latency", {})
    count_before = before_latency.get("count")
    count_after = after_latency.get("count")
    latency_count = max(0.0, (count_after or 0.0) - (count_before or 0.0))
    sum_before = before_latency.get("sum_ms")
    sum_after = after_latency.get("sum_ms")
    latency_sum = None if sum_before is None or sum_after is None else max(0.0, sum_after - sum_before)
    bucket_before = before_latency.get("buckets", {})
    bucket_after = after_latency.get("buckets", {})
    bucket_deltas = {
        bound: max(0.0, bucket_after.get(bound, 0.0) - bucket_before.get(bound, 0.0))
        for bound in set(bucket_before) | set(bucket_after)
    }
    p95_upper_bound_ms = None
    if latency_count > 0:
        target = latency_count * 0.95
        for bound in sorted(bucket_deltas, key=lambda value: float("inf") if value == "+Inf" else float(value)):
            if bucket_deltas[bound] >= target:
                p95_upper_bound_ms = None if bound == "+Inf" else float(bound)
                break
    before_servers = before.get("servers", {})
    after_servers = after.get("servers", {})
    servers = {}
    for server in sorted(set(before_servers) | set(after_servers)):
        old = before_servers.get(server, {})
        new = after_servers.get(server, {})
        servers[server] = {
            "queries": round(new.get("queries", 0.0) - old.get("queries", 0.0), 3),
            "responses": round(new.get("responses", 0.0) - old.get("responses", 0.0), 3),
            "drops": round(new.get("drops", 0.0) - old.get("drops", 0.0), 3),
            "status_at_end": new.get("up"),
            "latency_ms_at_end": new.get("latency_ms"),
            "outstanding_at_end": new.get("outstanding"),
        }
    return {
        "scope": "dnsdist front-end window; includes periodic backend health checks",
        "counters": counter_deltas,
        "latency": {
            "count": int(latency_count),
            "mean_ms": None if not latency_count or latency_sum is None else round(latency_sum / latency_count, 3),
            "p95_upper_bound_ms": p95_upper_bound_ms,
        },
        "servers": servers,
    }


def measure_dnsdist_window(metrics_port: int, operation) -> tuple[list[dict], dict]:
    before = fetch_dnsdist_metrics(metrics_port)
    started = time.monotonic()
    results = operation()
    elapsed = time.monotonic() - started
    after = fetch_dnsdist_metrics(metrics_port)
    summary = summarize_dnsdist_metrics(before, after)
    summary["window_seconds"] = round(elapsed, 3)
    return results, summary


def fetch_dnsdist_metrics(metrics_port: int) -> dict:
    opener = build_opener(ProxyHandler({}))
    request = Request(f"http://127.0.0.1:{metrics_port}/metrics", headers={"Cache-Control": "no-store"})
    try:
        with opener.open(request, timeout=2) as response:
            payload = response.read().decode("utf-8")
    except Exception as exc:
        raise BenchmarkError(f"无法读取隔离 dnsdist metrics：{exc}") from exc
    return parse_dnsdist_metrics(payload)


def wait_for_dnsdist_metrics(metrics_port: int, timeout: float = 20) -> dict:
    deadline = time.monotonic() + timeout
    last_error = "隔离 dnsdist metrics 尚未就绪。"
    while time.monotonic() < deadline:
        try:
            return fetch_dnsdist_metrics(metrics_port)
        except Exception as exc:
            last_error = str(exc) or exc.__class__.__name__
            time.sleep(0.1)
    raise BenchmarkError(f"隔离 dnsdist metrics 在 {timeout:g} 秒内未就绪：{last_error}")


def start_dnsdist(binary: str, listen_host: str, listen_port: int, backend_port: int, client_cidrs: list[str], metrics_port: int) -> tuple[subprocess.Popen[bytes], Path, Path]:
    config_fd, config_name = tempfile.mkstemp(prefix="dns-alternative-perf-dnsdist-", suffix=".conf", dir=str(TEMP_ROOT))
    config_path = Path(config_name)
    log_fd = None
    log_path = None
    try:
        log_fd, log_name = tempfile.mkstemp(prefix="dns-alternative-perf-dnsdist-", suffix=".log", dir=str(TEMP_ROOT))
        log_path = Path(log_name)
        with os.fdopen(config_fd, "w", encoding="utf-8", newline="\n") as config_file:
            config_file.write(render_dnsdist_config(
                listen_host,
                client_cidrs,
                listen_port,
                f"127.0.0.1:{backend_port}",
            ))
            config_file.write(render_dnsdist_metrics_config(metrics_port))
        os.chmod(config_path, 0o644)
        os.close(log_fd)
        os.chmod(log_path, 0o644)
        run([binary, "--check-config", "--config", str(config_path)])
        runuser = shutil.which("runuser")
        if not runuser:
            raise BenchmarkError("找不到 runuser；请安装 dnsdist 系统服务用户工具。")
        command = [runuser, "-u", "dnsdist", "--", binary, "--supervised", "--disable-syslog", "--config", str(config_path)]
        with log_path.open("wb") as log_file:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        return process, config_path, log_path
    except Exception:
        if log_fd is not None:
            try:
                os.close(log_fd)
            except OSError:
                pass
        config_path.unlink(missing_ok=True)
        if log_path is not None:
            log_path.unlink(missing_ok=True)
        raise


def wait_for_dnsdist(process: subprocess.Popen[bytes], host: str, port: int, log_path: Path, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = log_path.read_text(encoding="utf-8", errors="replace")
            raise BenchmarkError(f"隔离 dnsdist 未能启动：{detail[-2000:]}")
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise BenchmarkError(f"隔离 dnsdist 在 {timeout:g} 秒内未监听 {host}:{port}。")


def stop_dnsdist(process: Optional[subprocess.Popen[bytes]]) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def source_image(container: str) -> str:
    running = run(["podman", "inspect", "--format", "{{.State.Running}}", container]).stdout.strip()
    if running.lower() != "true":
        raise BenchmarkError(f"源容器 {container} 当前没有运行。")
    image = run(["podman", "inspect", "--format", "{{.ImageName}}", container]).stdout.strip()
    if not OFFICIAL_IMAGE.fullmatch(image):
        raise BenchmarkError("源容器镜像不是可识别的官方 DNS Alternative 版本。")
    return image


def backup_database(source_path: Path, target_path: Path) -> None:
    if not source_path.is_file():
        raise BenchmarkError(f"找不到源数据库：{source_path}")
    source_uri = source_path.resolve().as_uri() + "?mode=ro"
    source = sqlite3.connect(source_uri, uri=True, timeout=30)
    target = sqlite3.connect(str(target_path), timeout=30)
    try:
        source.backup(target)
        integrity = target.execute("PRAGMA quick_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise BenchmarkError("数据库副本完整性检查失败。")
    finally:
        target.close()
        source.close()
    os.chmod(target_path, 0o600)
    os.chown(target_path, CONTAINER_UID, CONTAINER_UID)


def rewrite_snapshot_upstreams(database_path: Path, mock_port: int) -> int:
    """Point only the isolated SQLite snapshot at the local synthetic upstream."""
    if not 1024 <= mock_port <= 65535:
        raise BenchmarkError("mock 上游端口必须在 1024–65535 范围内。")
    database = sqlite3.connect(str(database_path), timeout=30)
    try:
        columns = {row[1] for row in database.execute("PRAGMA table_info(upstream_groups)")}
        required = {
            "name", "servers_json", "transport", "tls_server_name", "source_address",
            "egress_line", "trust_dnssec_ad", "selection_mode",
        }
        if not required.issubset(columns):
            raise BenchmarkError("隔离数据库的上游组结构不完整，拒绝改写。")
        cursor = database.execute(
            "UPDATE upstream_groups SET servers_json=?, transport='udp', tls_server_name='', "
            "source_address='', egress_line='', trust_dnssec_ad=0, selection_mode='priority'",
            (json.dumps([{"address": "127.0.0.1", "port": mock_port}], separators=(",", ":")),),
        )
        if cursor.rowcount < 1:
            raise BenchmarkError("隔离数据库中没有上游组，无法配置受控 mock 上游。")
        integrity = database.execute("PRAGMA quick_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise BenchmarkError("改写后的隔离数据库完整性检查失败。")
        database.commit()
        return cursor.rowcount
    finally:
        database.close()


def replace_snapshot_blocklists_with_synthetic(database_path: Path, domain_count: int) -> int:
    """Replace only the isolated snapshot's threat lists with bounded synthetic data."""
    if not 0 <= domain_count <= 50_000:
        raise BenchmarkError("合成威胁域名数必须在 0–50000 范围内。")
    database = sqlite3.connect(str(database_path), timeout=30)
    try:
        columns = {row[1] for row in database.execute("PRAGMA table_info(domain_blocklists)")}
        required = {
            "id", "name", "match_mode", "client_networks_json", "priority",
            "domains_json", "status", "created_at", "updated_at",
        }
        if not required.issubset(columns):
            raise BenchmarkError("隔离数据库的威胁域名库结构不完整，拒绝写入。")

        database.execute("DELETE FROM domain_blocklists")
        stamp = "2000-01-01T00:00:00+00:00"
        for source_index, start in enumerate(range(0, domain_count, 20_000)):
            end = min(start + 20_000, domain_count)
            domains = [f"rule-{index:05d}.capacity.invalid" for index in range(start, end)]
            database.execute(
                "INSERT INTO domain_blocklists(name,match_mode,client_networks_json,priority,domains_json,status,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    f"capacity-benchmark-{source_index + 1}", "suffix", '["0.0.0.0/0","::/0"]',
                    500, json.dumps(domains, separators=(",", ":")), "启用", stamp, stamp,
                ),
            )
        integrity = database.execute("PRAGMA quick_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise BenchmarkError("写入合成威胁域名后，隔离数据库完整性检查失败。")
        database.commit()
        return domain_count
    finally:
        database.close()


def prime_dns_query(host: str, port: int, name: str) -> float:
    """Send one isolated UDP query and return its wall time in milliseconds."""
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("ascii")) > 63 for label in labels):
        raise BenchmarkError("初始化 DNS 查询名称无效。")
    query_id = int.from_bytes(os.urandom(2), "big")
    question = b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\0\0\1\0\1"
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + question
    started = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(packet, (host, port))
        response, _address = client.recvfrom(65535)
    if len(response) < 12 or struct.unpack_from("!H", response)[0] != query_id:
        raise BenchmarkError("隔离 DNS 初始化查询未收到有效响应。")
    return round((time.perf_counter() - started) * 1000, 3)


def container_memory_usage(container: str) -> Optional[str]:
    result = run(["podman", "stats", "--no-stream", "--format", "{{.MemUsage}}", container], check=False, timeout=30)
    return result.stdout.strip() if result.returncode == 0 else None


def wait_for_api(port: int, dns_host: str, dns_port: int, expected_version: Optional[str], timeout: float = 30) -> dict:
    opener = build_opener(ProxyHandler({}))
    url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.monotonic() + timeout
    last_error = "隔离 API 尚未就绪。"
    while time.monotonic() < deadline:
        try:
            request = Request(url, headers={"Cache-Control": "no-store"})
            with opener.open(request, timeout=2) as response:
                health = json.loads(response.read().decode("utf-8"))
            runtime = health.get("dns_runtime") if isinstance(health, dict) else None
            if not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
                raise BenchmarkError("隔离 DNS runtime 未运行。")
            if runtime.get("host") != dns_host or runtime.get("port") != dns_port:
                raise BenchmarkError("隔离 DNS listener 未绑定预期地址和端口。")
            if expected_version and health.get("version") != expected_version:
                raise BenchmarkError(f"隔离副本版本 {health.get('version')} 与源镜像版本不一致。")
            return runtime
        except Exception as exc:
            last_error = str(exc) or exc.__class__.__name__
        time.sleep(0.25)
    raise BenchmarkError(f"隔离 API 在 {timeout:g} 秒内未就绪：{last_error}")


def version_from_image(image: str) -> Optional[str]:
    match = re.search(r":v(\d+\.\d+\.\d+)\Z", image)
    return match.group(1) if match else None


def run_benchmark(
    image: str,
    benchmark_script: Path,
    dns_host: str,
    dns_port: int,
    api_port: int,
    concurrency: int,
    queries: int,
    warmup: int,
    client_cpus: float,
    name: str,
    timeout: float,
    *,
    unique_names: bool = False,
    unique_ratio_percent: Optional[int] = None,
) -> list[dict]:
    client_name = f"dns-alt-bench-client-{os.getpid()}-{os.urandom(3).hex()}"
    command = [
        "podman", "run", "--name", client_name, "--network", "host", "--cpus", str(client_cpus),
        "--volume", f"{benchmark_script}:/benchmark_dns.py:ro,Z",
        "--entrypoint", "python", image, "/benchmark_dns.py",
        "--server", dns_host, "--port", str(dns_port), "--protocol", "both",
        "--udp-engine", "asyncio", "--tcp-connection", "reuse",
        "--queries", str(queries), "--concurrency", str(concurrency), "--warmup", str(warmup),
        "--name", name, "--timeout", str(timeout),
        "--metrics-url", f"http://127.0.0.1:{api_port}/metrics",
    ]
    if unique_names:
        command.append("--unique-names")
    if unique_ratio_percent is not None:
        command.extend(("--unique-ratio-percent", str(unique_ratio_percent)))
    run_timeout = max(120, min(3600, int(queries / max(1, concurrency) * timeout + 60)))
    try:
        result = run(command, timeout=run_timeout)
    finally:
        run(["podman", "rm", "--force", client_name], check=False, timeout=30)
    measurements = []
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item.get("success") != queries or item.get("errors"):
            raise BenchmarkError(f"基准请求未全部成功：{line}")
        measurements.append(item)
    if len(measurements) != 2:
        raise BenchmarkError(f"预期获取 UDP/TCP 两组结果，实际为 {len(measurements)} 组。")
    return measurements


def cleanup(
    container_name: Optional[str],
    container_created: bool,
    work_dir: Optional[Path],
    dnsdist_process: Optional[subprocess.Popen[bytes]],
    dnsdist_config: Optional[Path],
    dnsdist_log: Optional[Path],
) -> None:
    stop_dnsdist(dnsdist_process)
    if container_created and container_name:
        run(["podman", "rm", "--force", container_name], check=False, timeout=30)
    for path, suffix in ((dnsdist_config, ".conf"), (dnsdist_log, ".log")):
        if path is None:
            continue
        resolved_path = path.resolve()
        if resolved_path.parent != TEMP_ROOT.resolve() or not resolved_path.name.startswith("dns-alternative-perf-dnsdist-") or resolved_path.suffix != suffix:
            raise BenchmarkError("拒绝删除压测目录以外的 dnsdist 临时文件。")
        resolved_path.unlink(missing_ok=True)
    if work_dir is not None:
        resolved_root = TEMP_ROOT.resolve()
        resolved_dir = work_dir.resolve()
        if resolved_dir.parent != resolved_root or not resolved_dir.name.startswith("dns-alternative-perf-"):
            raise BenchmarkError("拒绝删除隔离目录以外的路径。")
        shutil.rmtree(resolved_dir)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-container", default="dns-alternative", help="正在运行的正式容器名称")
    parser.add_argument("--source-db", type=Path, default=DEFAULT_DB_PATH, help="在线 SQLite 数据库路径")
    parser.add_argument("--benchmark-script", type=Path, help="benchmark_dns.py 路径；默认从仓库根目录读取")
    parser.add_argument("--dns-host", default="127.0.0.1", help="本机 DNS 监听 IPv4；默认仅回环，可指定测试网卡地址供外部客户端访问")
    parser.add_argument("--dns-port", type=int, default=15354, help="隔离 DNS 端口")
    parser.add_argument("--api-port", type=int, default=18765, help="回环隔离 API 端口")
    parser.add_argument("--full-path", action="store_true", help="启动隔离 dnsdist 前端并经 PROXY v2 转发到 DNS runtime")
    parser.add_argument("--backend-port", type=int, default=15355, help="完整链路模式的回环 PROXY v2 后端端口")
    parser.add_argument("--dnsdist", default="dnsdist", help="dnsdist 可执行文件路径")
    parser.add_argument("--client-cidr", action="append", default=[], help="完整链路 dnsdist ACL 和后端递归白名单；可重复，建议指定压测客户端 /32")
    parser.add_argument("--queries", type=positive_int, default=20000)
    parser.add_argument("--warmup", type=int, default=128)
    parser.add_argument("--concurrency", type=positive_int, action="append", help="可重复；默认比较 8 和 32")
    parser.add_argument("--client-cpus", type=positive_float, default=1.5)
    parser.add_argument("--server-cpus", type=positive_float, default=1.5)
    parser.add_argument("--udp-workers", type=worker_count, default=64, help="隔离 runtime 的 UDP worker 数；范围 1–512")
    parser.add_argument("--stream-workers", type=worker_count, default=128, help="隔离 runtime 的 TCP/DoT worker 数；范围 1–512")
    parser.add_argument("--name", default="example.com")
    parser.add_argument("--timeout", type=positive_float, default=3.0)
    parser.add_argument("--cold-queries", type=int, default=0, help="可选的唯一名称冷查询数；0 表示不访问上游")
    parser.add_argument("--cold-concurrency", type=positive_int, default=8)
    parser.add_argument("--mock-upstream-delay-ms", type=mock_upstream_delay_ms, help="仅改写隔离数据库的本地 UDP mock 上游响应延迟；设置后不访问真实上游")
    parser.add_argument("--mixed-unique-percent", type=mixed_unique_percent, help="在 mock 上游下使用该比例的唯一名称，其余请求复用预热名称")
    parser.add_argument("--synthetic-blocklist-domains", type=nonnegative_int, help="仅在隔离 SQLite 副本中替换威胁域名库；0–50000 条，每源最多 20000 条")
    parser.add_argument("--wait-for-external-client", action="store_true", help="启动隔离 DNS 副本后等待外部客户端；回车后清理")
    args = parser.parse_args()

    if args.warmup < 0 or args.cold_queries < 0:
        parser.error("--warmup 和 --cold-queries 不能为负数。")
    if args.mixed_unique_percent is not None and args.mock_upstream_delay_ms is None:
        parser.error("--mixed-unique-percent 需要同时指定 --mock-upstream-delay-ms。")
    if args.mixed_unique_percent is not None and args.cold_queries:
        parser.error("--mixed-unique-percent 与 --cold-queries 请分开运行，以便区分负载结果。")
    if args.synthetic_blocklist_domains is not None and args.mock_upstream_delay_ms is None:
        parser.error("--synthetic-blocklist-domains 需要同时指定 --mock-upstream-delay-ms，以隔离真实上游影响。")
    if args.client_cidr and not args.full_path:
        parser.error("--client-cidr 只能与 --full-path 一起使用。")
    try:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise BenchmarkError("请以 root 运行，以便安全读取 SQLite 并启动隔离 Podman 容器。")
        dns_host = validate_dns_host(args.dns_host)
        backend_port = args.backend_port if args.full_path else None
        validate_ports(dns_host, args.dns_port, args.api_port, backend_port)
        client_cidrs = validate_client_cidrs(args.client_cidr, dns_host) if args.full_path else []
        dnsdist_binary = shutil.which(args.dnsdist) if args.full_path else None
        if args.full_path and not dnsdist_binary:
            raise BenchmarkError(f"找不到 dnsdist 可执行文件：{args.dnsdist}")
        image = source_image(args.source_container)
        benchmark_script = args.benchmark_script or Path(__file__).resolve().parents[2] / "benchmark_dns.py"
        benchmark_script = benchmark_script.resolve()
        if not benchmark_script.is_file():
            raise BenchmarkError(f"找不到基准脚本：{benchmark_script}")

        work_dir = Path(tempfile.mkdtemp(prefix="dns-alternative-perf-", dir=str(TEMP_ROOT))).resolve()
        container_name = f"dns-alt-perf-{os.getpid()}-{os.urandom(3).hex()}"
        container_created = False
        dnsdist_process = None
        dnsdist_config = None
        dnsdist_log = None
        mock_upstream = None
        try:
            snapshot_path = work_dir / "benchmark.sqlite3"
            backup_database(args.source_db, snapshot_path)
            synthetic_blocklist_count = None
            if args.synthetic_blocklist_domains is not None:
                synthetic_blocklist_count = replace_snapshot_blocklists_with_synthetic(
                    snapshot_path, args.synthetic_blocklist_domains,
                )
            if args.mock_upstream_delay_ms is not None:
                mock_upstream = MockDnsUpstream(args.mock_upstream_delay_ms)
                mock_group_count = rewrite_snapshot_upstreams(snapshot_path, mock_upstream.port)
            else:
                mock_group_count = 0
            staged_script = work_dir / "benchmark_dns.py"
            shutil.copyfile(benchmark_script, staged_script)
            os.chmod(staged_script, 0o644)
            os.chown(staged_script, CONTAINER_UID, CONTAINER_UID)
            os.chown(work_dir, CONTAINER_UID, CONTAINER_UID)
            os.chmod(work_dir, 0o700)

            podman_run = [
                "podman", "run", "--detach", "--name", container_name,
                "--network", "host", "--cpus", str(args.server_cpus), "--pull=never",
                "--volume", f"{work_dir}:/data:Z",
                "--env", "DNS_ALT_API_HOST=127.0.0.1",
                "--env", f"DNS_ALT_API_PORT={args.api_port}",
                "--env", f"DNS_ALT_DNS_HOST={'127.0.0.1' if args.full_path else dns_host}",
                "--env", f"DNS_ALT_DNS_PORT={backend_port if args.full_path else args.dns_port}",
                "--env", "DNS_ALT_DB_PATH=/data/benchmark.sqlite3",
                "--env", "DNS_ALT_QUERY_LOG_LIMIT=2000",
                "--env", f"DNS_ALT_STREAM_WORKERS={args.stream_workers}",
                "--env", f"DNS_ALT_UDP_WORKERS={args.udp_workers}",
                "--env", "DNS_ALT_UDP_RCVBUF=4194304",
            ]
            if args.full_path:
                recursion_cidrs = ["127.0.0.0/8", "::1/128", *client_cidrs]
                podman_run.extend(("--env", "DNS_ALT_DNS_PROXY_PROTOCOL=true"))
                podman_run.extend(("--env", f"DNS_ALT_RECURSION_ALLOW_CIDRS={','.join(recursion_cidrs)}"))
            podman_run.extend((image, "python", "server.py"))
            if run(["podman", "container", "exists", container_name], check=False).returncode == 0:
                raise BenchmarkError("隔离容器名称冲突，请重试。")
            container_created = True
            runtime_start = time.monotonic()
            run(podman_run)
            runtime_host = "127.0.0.1" if args.full_path else dns_host
            runtime_port = backend_port if args.full_path else args.dns_port
            runtime_info = wait_for_api(args.api_port, runtime_host, runtime_port, version_from_image(image))
            if args.full_path:
                metrics_port = reserve_loopback_port({args.dns_port, args.api_port, backend_port})
                dnsdist_process, dnsdist_config, dnsdist_log = start_dnsdist(
                    dnsdist_binary,
                    dns_host,
                    args.dns_port,
                    backend_port,
                    client_cidrs,
                    metrics_port,
                )
                wait_for_dnsdist(dnsdist_process, dns_host, args.dns_port, dnsdist_log)
                wait_for_dnsdist_metrics(metrics_port)
            else:
                metrics_port = None
            runtime_ready_seconds = round(time.monotonic() - runtime_start, 3)
            first_query_name = "rule-00000.capacity.invalid" if synthetic_blocklist_count else "example.com"
            first_query_ms = None if args.full_path else prime_dns_query(dns_host, args.dns_port, first_query_name)
            metadata = {
                "kind": "isolated-dns-benchmark",
                "image": image,
                "dns_listener": f"{dns_host}:{args.dns_port}",
                "backend_listener": f"127.0.0.1:{backend_port}" if args.full_path else None,
                "path_mode": "dnsdist+PROXYv2" if args.full_path else "direct DNS runtime",
                "api_listener": f"127.0.0.1:{args.api_port}",
                "client_mode": "external" if args.wait_for_external_client else "same-host container",
                "client_cpus": None if args.wait_for_external_client else args.client_cpus,
                "server_cpus": args.server_cpus,
                "udp_workers": runtime_info.get("udp_workers"),
                "stream_workers": runtime_info.get("tcp_workers"),
                "runtime_ready_seconds": runtime_ready_seconds,
                "first_query_name": None if args.full_path else first_query_name,
                "first_query_ms": first_query_ms,
                "container_memory_usage_before_benchmark": container_memory_usage(container_name),
                "dnsdist_cpu_quota": "host default" if args.full_path else None,
                "dnsdist_metrics_listener": f"127.0.0.1:{metrics_port}" if metrics_port else None,
                "mock_upstream": None if mock_upstream is None else {
                    "address": f"{mock_upstream.address}:{mock_upstream.port}",
                    "delay_ms": args.mock_upstream_delay_ms,
                    "database_groups_rewritten": mock_group_count,
                },
                "mixed_unique_percent": args.mixed_unique_percent,
                "synthetic_blocklist_domains": synthetic_blocklist_count,
                "unique_names": args.synthetic_blocklist_domains is not None,
                "source_database_modified": False,
                "formal_port_53_used": False,
            }
            print(json.dumps(metadata, ensure_ascii=False), flush=True)

            def print_measurement(workload: str, concurrency: int, item: dict) -> None:
                report = {"workload": workload, "concurrency": concurrency, **item}
                client_cpu = report.get("client_cpu")
                if client_cpu and args.client_cpus:
                    report["client_cpu_quota_cores"] = args.client_cpus
                    report["client_cpu_quota_fraction"] = round(
                        client_cpu["average_cores"] / args.client_cpus,
                        3,
                    )
                print(json.dumps(report, ensure_ascii=False), flush=True)

            if args.wait_for_external_client:
                print("隔离 DNS 链路已就绪；外部客户端完成后按回车清理副本。", flush=True)
                metrics_before = fetch_dnsdist_metrics(metrics_port) if metrics_port else None
                metrics_started = time.monotonic()
                sys.stdin.readline()
                if metrics_port and metrics_before is not None:
                    metrics_after = fetch_dnsdist_metrics(metrics_port)
                    dnsdist_window = summarize_dnsdist_metrics(metrics_before, metrics_after)
                    dnsdist_window["window_seconds"] = round(time.monotonic() - metrics_started, 3)
                    print(json.dumps({"workload": "external-client-window", "dnsdist_window": dnsdist_window}, ensure_ascii=False), flush=True)
            else:
                concurrency_values = args.concurrency or [8, 32]
                for concurrency in concurrency_values:
                    operation = lambda: run_benchmark(
                        image, staged_script, dns_host, args.dns_port, args.api_port, concurrency,
                        args.queries, args.warmup, args.client_cpus, args.name, args.timeout,
                        unique_names=args.synthetic_blocklist_domains is not None,
                    )
                    if metrics_port:
                        items, dnsdist_window = measure_dnsdist_window(metrics_port, operation)
                    else:
                        items, dnsdist_window = operation(), None
                    for item in items:
                        print_measurement("hot", concurrency, item)
                    if dnsdist_window is not None:
                        print(json.dumps({"workload": "dnsdist-hot-window", "concurrency": concurrency, "protocols": ["UDP", "TCP"], "dnsdist_window": dnsdist_window}, ensure_ascii=False), flush=True)
                if args.mixed_unique_percent is not None:
                    for concurrency in concurrency_values:
                        operation = lambda: run_benchmark(
                            image, staged_script, dns_host, args.dns_port, args.api_port, concurrency,
                            args.queries, args.warmup, args.client_cpus, args.name, args.timeout,
                            unique_ratio_percent=args.mixed_unique_percent,
                        )
                        if metrics_port:
                            items, dnsdist_window = measure_dnsdist_window(metrics_port, operation)
                        else:
                            items, dnsdist_window = operation(), None
                        for item in items:
                            print_measurement("mixed", concurrency, item)
                        if dnsdist_window is not None:
                            print(json.dumps({"workload": "dnsdist-mixed-window", "concurrency": concurrency, "protocols": ["UDP", "TCP"], "dnsdist_window": dnsdist_window}, ensure_ascii=False), flush=True)
                if args.cold_queries:
                    operation = lambda: run_benchmark(
                        image, staged_script, dns_host, args.dns_port, args.api_port, args.cold_concurrency,
                        args.cold_queries, 0, args.client_cpus, args.name, args.timeout, unique_names=True,
                    )
                    if metrics_port:
                        items, dnsdist_window = measure_dnsdist_window(metrics_port, operation)
                    else:
                        items, dnsdist_window = operation(), None
                    for item in items:
                        print_measurement("cold", args.cold_concurrency, item)
                    if dnsdist_window is not None:
                        print(json.dumps({"workload": "dnsdist-cold-window", "concurrency": args.cold_concurrency, "protocols": ["UDP", "TCP"], "dnsdist_window": dnsdist_window}, ensure_ascii=False), flush=True)
        finally:
            try:
                cleanup(container_name, container_created, work_dir, dnsdist_process, dnsdist_config, dnsdist_log)
            finally:
                if mock_upstream is not None:
                    mock_stats = mock_upstream.stats()
                    mock_upstream.close()
                    print(json.dumps({"mock_upstream_stats": mock_stats}, ensure_ascii=False), flush=True)
        print(json.dumps({"cleanup": "isolated container and temporary database removed"}, ensure_ascii=False), flush=True)
    except (BenchmarkError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"隔离 DNS 基准失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
