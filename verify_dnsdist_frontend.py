#!/usr/bin/env python3
"""Check safe dnsdist frontend config rendering for IPv4/IPv6 and ACLs."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path


SCRIPT = Path(__file__).parent / "deploy" / "dnsdist" / "render_frontend_config.py"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "dnsdist.conf"
        result = run(
            "--listen-address", "172.20.19.113",
            "--client-cidr", "172.20.19.1/32",
            "--client-cidr", "172.20.19.0/24",
            "--output", str(output),
        )
        assert result.returncode == 0, result.stderr
        config = output.read_text(encoding="utf-8")
        assert 'setLocal("172.20.19.113:53")' in config
        assert '"172.20.19.1/32"' in config
        assert '"172.20.19.0/24"' in config
        assert 'useProxyProtocol=true' in config and '127.0.0.1:15300' in config

    ipv6 = run("--listen-address", "2001:db8::53", "--client-cidr", "2001:db8:10::/64")
    assert ipv6.returncode == 0, ipv6.stderr
    assert 'setLocal("[2001:db8::53]:53")' in ipv6.stdout
    assert '"2001:db8::53/128"' in ipv6.stdout

    for address, cidr in (("0.0.0.0", "192.0.2.1/32"), ("172.20.19.113", "0.0.0.0/0")):
        rejected = run("--listen-address", address, "--client-cidr", cidr)
        assert rejected.returncode != 0, (address, cidr)

    print("dnsdist production frontend config renderer: PASS")


if __name__ == "__main__":
    main()
