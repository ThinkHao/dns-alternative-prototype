#!/usr/bin/env python3
"""Run a repeatable DNS benchmark against a loopback-only database clone."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Optional
from urllib.request import ProxyHandler, Request, build_opener


OFFICIAL_IMAGE = re.compile(
    r"ghcr\.io/thinkhao/dns-alternative-prototype(?::v\d+\.\d+\.\d+|@sha256:[0-9a-f]{64})\Z"
)
DEFAULT_DB_PATH = Path("/var/lib/dns-alternative/dns-alternative-prototype.sqlite3")
TEMP_ROOT = Path("/var/tmp")
CONTAINER_UID = 10001


class BenchmarkError(RuntimeError):
    pass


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


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("必须是正数。") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("必须是正数。")
    return number


def validate_ports(dns_port: int, api_port: int) -> None:
    if not 1024 <= dns_port <= 65535 or not 1024 <= api_port <= 65535 or dns_port == api_port:
        raise BenchmarkError("DNS/API 隔离端口必须互不相同，并位于 1024–65535。")
    for protocol, port in ((socket.SOCK_STREAM, dns_port), (socket.SOCK_DGRAM, dns_port), (socket.SOCK_STREAM, api_port)):
        with socket.socket(socket.AF_INET, protocol) as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as exc:
                raise BenchmarkError(f"隔离端口 127.0.0.1:{port} 已被占用。") from exc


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


def wait_for_api(port: int, dns_port: int, expected_version: Optional[str], timeout: float = 30) -> None:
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
            if runtime.get("host") != "127.0.0.1" or runtime.get("port") != dns_port:
                raise BenchmarkError("隔离 DNS listener 未绑定预期的回环端口。")
            if expected_version and health.get("version") != expected_version:
                raise BenchmarkError(f"隔离副本版本 {health.get('version')} 与源镜像版本不一致。")
            return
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
) -> list[dict]:
    client_name = f"dns-alt-bench-client-{os.getpid()}-{os.urandom(3).hex()}"
    command = [
        "podman", "run", "--name", client_name, "--network", "host", "--cpus", str(client_cpus),
        "--volume", f"{benchmark_script}:/benchmark_dns.py:ro,Z",
        "--entrypoint", "python", image, "/benchmark_dns.py",
        "--server", "127.0.0.1", "--port", str(dns_port), "--protocol", "both",
        "--udp-engine", "asyncio", "--tcp-connection", "reuse",
        "--queries", str(queries), "--concurrency", str(concurrency), "--warmup", str(warmup),
        "--name", name, "--timeout", str(timeout),
        "--metrics-url", f"http://127.0.0.1:{api_port}/metrics",
    ]
    if unique_names:
        command.append("--unique-names")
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


def cleanup(container_name: Optional[str], container_created: bool, work_dir: Optional[Path]) -> None:
    if container_created and container_name:
        run(["podman", "rm", "--force", container_name], check=False, timeout=30)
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
    parser.add_argument("--dns-port", type=int, default=15354, help="回环隔离 DNS 端口")
    parser.add_argument("--api-port", type=int, default=18765, help="回环隔离 API 端口")
    parser.add_argument("--queries", type=positive_int, default=20000)
    parser.add_argument("--warmup", type=int, default=128)
    parser.add_argument("--concurrency", type=positive_int, action="append", help="可重复；默认比较 8 和 32")
    parser.add_argument("--client-cpus", type=positive_float, default=1.5)
    parser.add_argument("--server-cpus", type=positive_float, default=1.5)
    parser.add_argument("--name", default="example.com")
    parser.add_argument("--timeout", type=positive_float, default=3.0)
    parser.add_argument("--cold-queries", type=int, default=0, help="可选的唯一名称冷查询数；0 表示不访问上游")
    parser.add_argument("--cold-concurrency", type=positive_int, default=8)
    args = parser.parse_args()

    if args.warmup < 0 or args.cold_queries < 0:
        parser.error("--warmup 和 --cold-queries 不能为负数。")
    try:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise BenchmarkError("请以 root 运行，以便安全读取 SQLite 并启动隔离 Podman 容器。")
        validate_ports(args.dns_port, args.api_port)
        image = source_image(args.source_container)
        benchmark_script = args.benchmark_script or Path(__file__).resolve().parents[2] / "benchmark_dns.py"
        benchmark_script = benchmark_script.resolve()
        if not benchmark_script.is_file():
            raise BenchmarkError(f"找不到基准脚本：{benchmark_script}")

        work_dir = Path(tempfile.mkdtemp(prefix="dns-alternative-perf-", dir=str(TEMP_ROOT))).resolve()
        container_name = f"dns-alt-perf-{os.getpid()}-{os.urandom(3).hex()}"
        container_created = False
        try:
            snapshot_path = work_dir / "benchmark.sqlite3"
            backup_database(args.source_db, snapshot_path)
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
                "--env", "DNS_ALT_DNS_HOST=127.0.0.1",
                "--env", f"DNS_ALT_DNS_PORT={args.dns_port}",
                "--env", "DNS_ALT_DB_PATH=/data/benchmark.sqlite3",
                "--env", "DNS_ALT_QUERY_LOG_LIMIT=2000",
                "--env", "DNS_ALT_STREAM_WORKERS=128",
                "--env", "DNS_ALT_UDP_RCVBUF=4194304",
                image, "python", "server.py",
            ]
            if run(["podman", "container", "exists", container_name], check=False).returncode == 0:
                raise BenchmarkError("隔离容器名称冲突，请重试。")
            container_created = True
            run(podman_run)
            wait_for_api(args.api_port, args.dns_port, version_from_image(image))
            metadata = {
                "kind": "isolated-dns-benchmark",
                "image": image,
                "dns_listener": f"127.0.0.1:{args.dns_port}",
                "api_listener": f"127.0.0.1:{args.api_port}",
                "client_cpus": args.client_cpus,
                "server_cpus": args.server_cpus,
                "source_database_modified": False,
                "formal_port_53_used": False,
            }
            print(json.dumps(metadata, ensure_ascii=False), flush=True)

            for concurrency in args.concurrency or [8, 32]:
                for item in run_benchmark(
                    image, staged_script, args.dns_port, args.api_port, concurrency,
                    args.queries, args.warmup, args.client_cpus, args.name, args.timeout,
                ):
                    print(json.dumps({"workload": "hot", "concurrency": concurrency, **item}, ensure_ascii=False), flush=True)
            if args.cold_queries:
                for item in run_benchmark(
                    image, staged_script, args.dns_port, args.api_port, args.cold_concurrency,
                    args.cold_queries, 0, args.client_cpus, args.name, args.timeout, unique_names=True,
                ):
                    print(json.dumps({"workload": "cold", "concurrency": args.cold_concurrency, **item}, ensure_ascii=False), flush=True)
        finally:
            cleanup(container_name, container_created, work_dir)
        print(json.dumps({"cleanup": "isolated container and temporary database removed"}, ensure_ascii=False), flush=True)
    except (BenchmarkError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"隔离 DNS 基准失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
