#!/usr/bin/env python3
"""Verify isolated benchmark dnsdist metrics parsing and loopback config."""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import shutil
import sqlite3
import struct
import subprocess
import tempfile
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "deploy" / "podman"))

from isolated_benchmark import (  # noqa: E402
    parse_dnsdist_metrics,
    render_dnsdist_metrics_config,
    reserve_loopback_port,
    rewrite_snapshot_upstreams,
    replace_snapshot_blocklists_with_synthetic,
    summarize_dnsdist_metrics,
    MockDnsUpstream,
    BenchmarkError,
)


BEFORE = """
dnsdist_queries 10
dnsdist_latency_bucket{le="1"} 5
dnsdist_latency_bucket{le="10"} 9
dnsdist_latency_bucket{le="50"} 10
dnsdist_latency_bucket{le="+Inf"} 10
dnsdist_latency_count 10
dnsdist_latency_sum 40
dnsdist_server_queries{server="isolated",address="127.0.0.1:15355"} 8
dnsdist_server_responses{server="isolated",address="127.0.0.1:15355"} 7
dnsdist_server_drops{server="isolated",address="127.0.0.1:15355"} 1
dnsdist_server_latency{server="isolated",address="127.0.0.1:15355"} 0.5
dnsdist_server_outstanding{server="isolated",address="127.0.0.1:15355"} 0
dnsdist_server_status{server="isolated",address="127.0.0.1:15355"} 1
""".strip()

AFTER = """
dnsdist_queries 110
dnsdist_latency_bucket{le="1"} 85
dnsdist_latency_bucket{le="10"} 108
dnsdist_latency_bucket{le="50"} 110
dnsdist_latency_bucket{le="+Inf"} 110
dnsdist_latency_count 110
dnsdist_latency_sum 140
dnsdist_server_queries{server="isolated",address="127.0.0.1:15355"} 108
dnsdist_server_responses{server="isolated",address="127.0.0.1:15355"} 107
dnsdist_server_drops{server="isolated",address="127.0.0.1:15355"} 1
dnsdist_server_latency{server="isolated",address="127.0.0.1:15355"} 0.8
dnsdist_server_outstanding{server="isolated",address="127.0.0.1:15355"} 0
dnsdist_server_status{server="isolated",address="127.0.0.1:15355"} 1
""".strip()


def dns_query(name: str, record_type: int = 1) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\0"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", record_type, 1)


def verify_mock_upstream() -> None:
    cached = MockDnsUpstream.response_wire(dns_query("example.test"))
    unique = MockDnsUpstream.response_wire(dns_query("bench-1.example.test"))
    ipv6 = MockDnsUpstream.response_wire(dns_query("bench-2.example.test", 28))
    assert cached and unique and ipv6

    def answer_ttl(response: bytes) -> int:
        offset = 12
        while response[offset]:
            offset += response[offset] + 1
        question_end = offset + 1 + 4
        return struct.unpack_from("!I", response, question_end + 6)[0]

    assert answer_ttl(cached) == 30
    assert answer_ttl(unique) == 0
    assert answer_ttl(ipv6) == 0
    assert struct.unpack_from("!H", ipv6, 6)[0] == 1


def verify_snapshot_rewrite() -> None:
    with tempfile.TemporaryDirectory(prefix="dns-alt-isolated-upstream-") as directory:
        source = Path(directory) / "source.sqlite3"
        snapshot = Path(directory) / "snapshot.sqlite3"
        with closing(sqlite3.connect(source)) as database:
            database.execute(
                "CREATE TABLE upstream_groups (name TEXT PRIMARY KEY, servers_json TEXT NOT NULL, "
                "transport TEXT NOT NULL, tls_server_name TEXT NOT NULL, source_address TEXT NOT NULL, "
                "egress_line TEXT NOT NULL, trust_dnssec_ad INTEGER NOT NULL, selection_mode TEXT NOT NULL, "
                "is_default INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            database.execute(
                "INSERT INTO upstream_groups VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("default", '[{"address":"192.0.2.1","port":53}]', "tls", "dns.example", "192.0.2.10", "line", 1, "latency", 1, "now", "now"),
            )
            database.commit()
        shutil.copyfile(source, snapshot)

        assert rewrite_snapshot_upstreams(snapshot, 15353) == 1
        with closing(sqlite3.connect(snapshot)) as database:
            row = database.execute(
                "SELECT servers_json,transport,tls_server_name,source_address,egress_line,trust_dnssec_ad,selection_mode "
                "FROM upstream_groups WHERE name='default'"
            ).fetchone()
            assert json.loads(row[0]) == [{"address": "127.0.0.1", "port": 15353}]
            assert row[1:] == ("udp", "", "", "", 0, "priority")
            assert database.execute("PRAGMA quick_check").fetchone() == ("ok",)
        with closing(sqlite3.connect(source)) as database:
            original = database.execute("SELECT servers_json,transport,source_address FROM upstream_groups").fetchone()
            assert original == ('[{"address":"192.0.2.1","port":53}]', "tls", "192.0.2.10")


def verify_synthetic_blocklists() -> None:
    with tempfile.TemporaryDirectory(prefix="dns-alt-isolated-blocklists-") as directory:
        snapshot = Path(directory) / "snapshot.sqlite3"
        with closing(sqlite3.connect(snapshot)) as database:
            database.execute(
                "CREATE TABLE domain_blocklists (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, "
                "match_mode TEXT NOT NULL, client_networks_json TEXT NOT NULL, priority INTEGER NOT NULL, "
                "domains_json TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            database.execute(
                "INSERT INTO domain_blocklists(name,match_mode,client_networks_json,priority,domains_json,status,created_at,updated_at) "
                "VALUES('existing','suffix','[]',1,'[]','启用','now','now')"
            )
            database.commit()

        assert replace_snapshot_blocklists_with_synthetic(snapshot, 50_000) == 50_000
        with closing(sqlite3.connect(snapshot)) as database:
            rows = database.execute("SELECT name,match_mode,client_networks_json,domains_json,status FROM domain_blocklists ORDER BY id").fetchall()
            assert len(rows) == 3
            domains = [json.loads(row[3]) for row in rows]
            assert [len(value) for value in domains] == [20_000, 20_000, 10_000]
            assert sum(map(len, domains)) == 50_000
            assert rows[0][1] == "suffix"
            assert json.loads(rows[0][2]) == ["0.0.0.0/0", "::/0"]
            assert rows[0][4] == "启用"
            assert domains[0][0] == "rule-00000.capacity.invalid"
            assert domains[-1][-1] == "rule-49999.capacity.invalid"
            assert database.execute("PRAGMA quick_check").fetchone() == ("ok",)

        assert replace_snapshot_blocklists_with_synthetic(snapshot, 0) == 0
        with closing(sqlite3.connect(snapshot)) as database:
            assert database.execute("SELECT COUNT(*) FROM domain_blocklists").fetchone() == (0,)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dnsdist", help="optionally syntax-check the generated isolated config")
    args = parser.parse_args()

    before = parse_dnsdist_metrics(BEFORE)
    after = parse_dnsdist_metrics(AFTER)
    summary = summarize_dnsdist_metrics(before, after)
    assert summary["counters"]["queries"] == 100
    assert summary["latency"] == {"count": 100, "mean_ms": 1.0, "p95_upper_bound_ms": 10.0}
    assert summary["servers"]["isolated"]["queries"] == 100
    assert summary["servers"]["isolated"]["status_at_end"] == 1

    config = render_dnsdist_metrics_config(18083)
    assert 'webserver("127.0.0.1:18083")' in config
    assert 'acl={"127.0.0.1/32"}' in config
    assert "statsRequireAuthentication=false" in config
    assert "dashboardRequiresAuthentication=true" in config
    assert "apiRequiresAuthentication=true" in config
    try:
        render_dnsdist_metrics_config(80)
    except BenchmarkError:
        pass
    else:
        raise AssertionError("privileged metrics port was accepted")

    verify_mock_upstream()
    verify_snapshot_rewrite()
    verify_synthetic_blocklists()

    if args.dnsdist:
        listen_port = reserve_loopback_port()
        backend_port = reserve_loopback_port({listen_port})
        metrics_port = reserve_loopback_port({listen_port, backend_port})
        frontend = (
            f'setLocal("127.0.0.1:{listen_port}")\n'
            'setACL({"127.0.0.0/8"})\n'
            f'newServer({{address="127.0.0.1:{backend_port}", useProxyProtocol=true, healthCheckMode="auto", checkInterval=2, checkTimeout=1}})\n'
            + config.replace("18083", str(metrics_port))
        )
        with tempfile.TemporaryDirectory(prefix="dns-alt-isolated-metrics-") as directory:
            config_path = Path(directory) / "dnsdist.conf"
            config_path.write_text(frontend, encoding="utf-8")
            result = subprocess.run(
                [args.dnsdist, "--check-config", "--config", str(config_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode:
                raise AssertionError(result.stderr or result.stdout or "dnsdist config check failed")

    print("isolated benchmark metrics and mock upstream: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
