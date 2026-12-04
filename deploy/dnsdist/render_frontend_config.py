#!/usr/bin/env python3
"""Render a dnsdist port-53 frontend for the local DNS Alternative backend."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path


def render_config(
    listen_address: str,
    client_cidrs: list[str],
    listen_port: int = 53,
    backend_address: str = "127.0.0.1:15300",
) -> str:
    if "%" in listen_address:
        raise ValueError("监听地址不能包含 IPv6 接口范围标识。")
    try:
        listener = ipaddress.ip_address(listen_address)
    except ValueError as exc:
        raise ValueError("监听地址必须是有效的 IPv4 或 IPv6 地址。") from exc
    if listener.is_unspecified or listener.is_multicast:
        raise ValueError("监听地址不能是未指定地址或多播地址。")
    if not 1 <= listen_port <= 65535:
        raise ValueError("监听端口必须在 1–65535 范围内。")

    try:
        backend_host, backend_port_text = backend_address.rsplit(":", 1)
        if backend_host.startswith("[") and backend_host.endswith("]"):
            backend_host = backend_host[1:-1]
        backend_ip = ipaddress.ip_address(backend_host)
        backend_port = int(backend_port_text)
    except (ValueError, TypeError) as exc:
        raise ValueError("后端必须使用 loopback IP 和有效端口。") from exc
    if not backend_ip.is_loopback or not 1024 <= backend_port <= 65535:
        raise ValueError("PROXY 后端必须是回环地址，端口范围为 1024–65535。")
    backend_host_display = f"[{backend_ip}]" if backend_ip.version == 6 else str(backend_ip)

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
        f"setLocal({json.dumps(f'{listen_host}:{listen_port}')})",
        f"setACL({{{acl}}})",
        f'newServer({{address={json.dumps(f"{backend_host_display}:{backend_port}")}, useProxyProtocol=true, healthCheckMode="auto", checkInterval=2, checkTimeout=1}})',
        "",
    ))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-address", required=True, help="explicit server interface IPv4/IPv6 address")
    parser.add_argument("--listen-port", type=int, default=53, help="DNS listener port (default: 53)")
    parser.add_argument("--client-cidr", action="append", required=True, help="permitted client CIDR; repeat for multiple networks")
    parser.add_argument("--backend-address", default="127.0.0.1:15300", help="loopback PROXY v2 backend address")
    parser.add_argument("--output", type=Path, help="write the config to a file instead of stdout")
    args = parser.parse_args()
    try:
        config = render_config(args.listen_address, args.client_cidr, args.listen_port, args.backend_address)
    except ValueError as exc:
        parser.error(str(exc))
    if args.output:
        with args.output.open("w", encoding="utf-8", newline="\n") as output:
            output.write(config)
    else:
        print(config, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
