#!/usr/bin/env python3
"""Render a dnsdist port-53 frontend for the local DNS Alternative backend."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path


def render_config(listen_address: str, client_cidrs: list[str]) -> str:
    if "%" in listen_address:
        raise ValueError("监听地址不能包含 IPv6 接口范围标识。")
    try:
        listener = ipaddress.ip_address(listen_address)
    except ValueError as exc:
        raise ValueError("监听地址必须是有效的 IPv4 或 IPv6 地址。") from exc
    if listener.is_unspecified or listener.is_multicast:
        raise ValueError("监听地址不能是未指定地址或多播地址。")

    networks = [
        ipaddress.ip_network(value, strict=False)
        for value in ("127.0.0.0/8", "::1/128", f"{listener}/{listener.max_prefixlen}", *client_cidrs)
    ]
    if any(network.prefixlen == 0 for network in networks[3:]):
        raise ValueError("客户端 ACL 不能开放给整个 IPv4 或 IPv6 网络。")
    unique_networks = list(dict.fromkeys(networks))

    listen_host = f"[{listener}]" if listener.version == 6 else str(listener)
    acl = ", ".join(json.dumps(str(network)) for network in unique_networks)
    return "\n".join((
        f"setLocal({json.dumps(f'{listen_host}:53')})",
        f"setACL({{{acl}}})",
        'newServer({address="127.0.0.1:15300", useProxyProtocol=true, healthCheckMode="auto", checkInterval=2, checkTimeout=1})',
        "",
    ))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-address", required=True, help="explicit server interface IPv4/IPv6 address")
    parser.add_argument("--client-cidr", action="append", required=True, help="permitted client CIDR; repeat for multiple networks")
    parser.add_argument("--output", type=Path, help="write the config to a file instead of stdout")
    args = parser.parse_args()
    try:
        config = render_config(args.listen_address, args.client_cidr)
    except ValueError as exc:
        parser.error(str(exc))
    if args.output:
        args.output.write_text(config, encoding="utf-8", newline="\n")
    else:
        print(config, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
