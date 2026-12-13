#!/usr/bin/env python3
"""Verify isolated benchmark dnsdist metrics parsing and loopback config."""

from __future__ import annotations

import argparse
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
    summarize_dnsdist_metrics,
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

    print("isolated benchmark dnsdist metrics: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
