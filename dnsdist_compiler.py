"""Compile dns-policy/v1 into a review-only dnsdist Lua rule fragment."""

from __future__ import annotations

import json
import ipaddress
import re
from urllib.parse import urlsplit


ACTIVE_STATUSES = {"启用", "待发布", "模拟发布"}


def lua_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def compile_fragment(artifact: dict) -> dict:
    if artifact.get("schema_version") != "dns-policy/v1":
        raise ValueError("不支持的策略配置版本。")
    rules = []
    skipped = []
    pools = set()
    health_checked_pools = False
    scheduled_policies = []
    expiring_policies = []
    for policy in artifact.get("policies", []):
        status = policy.get("status")
        if status not in ACTIVE_STATUSES:
            skipped.append(policy.get("name", "未命名策略"))
            continue
        match = policy.get("match") or {}
        decision = policy.get("decision") or {}
        health_check = policy.get("health_check") or {}
        if policy.get("expires_on"):
            expiring_policies.append(str(policy.get("name", "未命名策略")))
            continue
        if policy.get("schedule"):
            scheduled_policies.append(str(policy.get("name", "未命名策略")))
            continue
        health_checked_pools = health_checked_pools or bool(health_check.get("port"))
        raw_cidrs = match.get("client_cidrs")
        if raw_cidrs is None:
            raw_cidrs = [match.get("client_cidr", "")]
        if not isinstance(raw_cidrs, list) or not raw_cidrs or len(raw_cidrs) > 32:
            raise ValueError(f"策略「{policy.get('name', '')}」的客户端网段无效。")
        domain = str(match.get("domain", ""))
        domain_mode = match.get("domain_mode")
        try:
            networks = [ipaddress.ip_network(str(cidr), strict=False) for cidr in raw_cidrs]
        except ValueError:
            raise ValueError(f"策略「{policy.get('name', '')}」的客户端网段无效。")
        if not domain or domain_mode not in {"exact", "suffix", "suffix_inclusive"}:
            raise ValueError(f"策略「{policy.get('name', '')}」的域名匹配条件无效。")
        try:
            priority = int(policy.get("priority", 100))
            ttl = int(policy.get("ttl_seconds", 0))
        except (TypeError, ValueError):
            raise ValueError(f"策略「{policy.get('name', '')}」的优先级或 TTL 无效。")
        if priority < 0 or priority > 10000 or ttl < 1 or ttl > 86400:
            raise ValueError(f"策略「{policy.get('name', '')}」的优先级或 TTL 超出范围。")

        qname = domain.removeprefix("*.").rstrip(".") + "."
        network_rules = [f"NetmaskGroupRule({lua_string(str(network))})" for network in networks]
        selectors = [network_rules[0] if len(network_rules) == 1 else f"OrRule({{{', '.join(network_rules)}}})"]
        if domain_mode == "exact":
            selectors.append(f"QNameRule({lua_string(qname)})")
        else:
            selectors.append(f"QNameSuffixRule({lua_string(qname)})")
            if domain_mode == "suffix":
                # Wildcard-style suffix policies exclude the suffix apex itself.
                selectors.append(f"NotRule(QNameRule({lua_string(qname)}))")

        action_type = decision.get("type")
        if action_type == "forward_group":
            group = str(decision.get("group", ""))
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", group):
                raise ValueError(f"策略「{policy.get('name', '')}」引用了无效的上游组名称。")
            pools.add(group)
            action = f"PoolAction({lua_string(group)})"
        elif action_type == "return_a":
            address = str(decision.get("address", ""))
            try:
                address = str(ipaddress.IPv4Address(address))
            except ValueError:
                raise ValueError(f"策略「{policy.get('name', '')}」的 A 记录地址无效。")
            selectors.append("QTypeRule(DNSQType.A)")
            action = f"SpoofAction({lua_string(address)}, {{ttl={ttl}}})"
        elif action_type == "return_aaaa":
            address = str(decision.get("address", ""))
            try:
                parsed_address = ipaddress.IPv6Address(address)
            except ValueError:
                raise ValueError(f"策略「{policy.get('name', '')}」的 AAAA 记录地址无效。")
            if parsed_address.scope_id is not None:
                raise ValueError(f"策略「{policy.get('name', '')}」的 AAAA 记录不能使用带接口范围的 IPv6 地址。")
            selectors.append("QTypeRule(DNSQType.AAAA)")
            action = f"SpoofAction({lua_string(str(parsed_address))}, {{ttl={ttl}}})"
        elif action_type == "return_a_pool":
            raw_addresses = decision.get("addresses", [])
            if not isinstance(raw_addresses, list) or len(raw_addresses) < 2 or len(raw_addresses) > 16:
                raise ValueError(f"策略「{policy.get('name', '')}」的 A 轮询地址数量无效。")
            try:
                addresses = [str(ipaddress.IPv4Address(address)) for address in raw_addresses]
            except (ValueError, TypeError):
                raise ValueError(f"策略「{policy.get('name', '')}」包含无效的 A 轮询地址。")
            if len(set(addresses)) != len(addresses):
                raise ValueError(f"策略「{policy.get('name', '')}」的 A 轮询地址不能重复。")
            selectors.append("QTypeRule(DNSQType.A)")
            lua_addresses = "{" + ", ".join(lua_string(address) for address in addresses) + "}"
            action = f"SpoofAction({lua_addresses}, {{ttl={ttl}}})"
        elif action_type == "return_aaaa_pool":
            raw_addresses = decision.get("addresses", [])
            if not isinstance(raw_addresses, list) or len(raw_addresses) < 2 or len(raw_addresses) > 16:
                raise ValueError(f"策略「{policy.get('name', '')}」的 AAAA 轮询地址数量无效。")
            try:
                addresses = [ipaddress.IPv6Address(address) for address in raw_addresses]
            except (ValueError, TypeError):
                raise ValueError(f"策略「{policy.get('name', '')}」包含无效的 AAAA 轮询地址。")
            if any(address.scope_id is not None for address in addresses):
                raise ValueError(f"策略「{policy.get('name', '')}」的 AAAA 轮询地址不能使用带接口范围的 IPv6 地址。")
            normalized_addresses = [str(address) for address in addresses]
            if len(set(normalized_addresses)) != len(normalized_addresses):
                raise ValueError(f"策略「{policy.get('name', '')}」的 AAAA 轮询地址不能重复。")
            selectors.append("QTypeRule(DNSQType.AAAA)")
            lua_addresses = "{" + ", ".join(lua_string(address) for address in normalized_addresses) + "}"
            action = f"SpoofAction({lua_addresses}, {{ttl={ttl}}})"
        elif action_type == "block_nxdomain":
            action = "RCodeAction(DNSRCode.NXDOMAIN)"
        elif action_type == "block_refused":
            action = "RCodeAction(DNSRCode.REFUSED)"
        else:
            raise ValueError(f"策略「{policy.get('name', '')}」包含当前编译器不支持的动作。")

        rules.append({
            "priority": priority,
            "network_prefix": max(network.prefixlen for network in networks),
            "domain_specificity": (1 if domain_mode == "exact" else 0, len(qname)),
            "id": int(policy.get("id", 0) or 0),
            "name": str(policy.get("name", "")),
            "line": str(policy.get("egress_line", "")),
            "statement": f"addAction(AndRule({{{', '.join(selectors)}}}), {action})",
        })

    rules.sort(key=lambda rule: (-rule["priority"], -rule["network_prefix"], -rule["domain_specificity"][0], -rule["domain_specificity"][1], rule["id"], rule["name"]))
    lines = [
        "-- Generated policy fragment for dnsdist; review before loading.",
        "-- This is not a complete dnsdist.conf and does not configure listeners or servers.",
        "-- Define every referenced backend pool with newServer(..., pool=...) separately.",
        "-- Rules run by priority descending; equal priorities use deterministic name/id order.",
    ]
    if pools:
        lines.append("-- Required pools: " + ", ".join(lua_string(pool) for pool in sorted(pools)))
    for rule in rules:
        lines.append(f"-- Policy {rule['id']} priority={rule['priority']}; egress_line={rule['line']}")
        lines.append(rule["statement"])

    warnings = [
        "当前输出仅为规则片段，未通过目标 dnsdist 版本的配置语法检查，不可直接加载。",
        "上游组必须先在完整 dnsdist 配置中定义并绑定后端服务器。",
        "egress_line 当前只保留为策略元数据；本片段不会配置物理出口或路由。",
        "固定 A、固定 AAAA 与多地址轮询动作分别只匹配各自地址类型；其他类型继续走后续默认规则。",
    ]
    if skipped:
        warnings.append("已排除未启用/待复核策略：" + "、".join(skipped))
    if health_checked_pools:
        warnings.append("A/AAAA 轮询健康检查仅由本机 Python DNS 运行时执行；生成的 dnsdist 规则片段不会检测或摘除故障目标。")
    if scheduled_policies:
        warnings.append("dnsdist 规则片段不支持时间调度，以下策略已排除；它们仅由本机 Python DNS 运行时执行：" + "、".join(scheduled_policies))
    if expiring_policies:
        warnings.append("dnsdist 规则片段不支持策略到期时间，以下策略已排除；它们仅由本机 Python DNS 运行时执行：" + "、".join(expiring_policies))
    return {
        "target": "dnsdist Lua rules",
        "complete_config": False,
        "runnable": False,
        "rule_count": len(rules),
        "required_pools": sorted(pools),
        "warnings": warnings,
        "config": "\n".join(lines) + "\n",
    }


def _backend_address(address: str, port: int) -> str:
    try:
        parsed = ipaddress.ip_address(str(address))
    except ValueError:
        raise ValueError("dnsdist 后端地址必须是 IPv4 或 IPv6 地址。")
    try:
        parsed_port = int(port)
    except (TypeError, ValueError):
        raise ValueError("dnsdist 后端端口必须是整数。")
    if parsed_port < 1 or parsed_port > 65535:
        raise ValueError("dnsdist 后端端口必须为 1 至 65535。")
    host = f"[{parsed}]" if parsed.version == 6 else str(parsed)
    return f"{host}:{parsed_port}"


def _backend_statement(group: dict, server: dict, default: bool) -> str:
    transport = str(group.get("transport", "udp")).lower()
    address = str(server.get("address", ""))
    port = server.get("port", 53)
    backend_address = address
    fields = [f"address={lua_string(_backend_address(address, port))}"] if transport != "doh" else []
    if not default:
        fields.append(f"pool={lua_string(str(group['name']))}")
    if transport == "tls":
        server_name = str(group.get("tls_server_name", "")).strip()
        if not server_name:
            raise ValueError(f"DoT 上游组「{group['name']}」必须设置 TLS 证书主机名，才能安全导出。")
        fields.extend(["tls=\"openssl\"", f"subjectName={lua_string(server_name)}", "validateCertificates=true"])
    elif transport == "doh":
        endpoint = urlsplit(address)
        host = endpoint.hostname or ""
        if endpoint.scheme.lower() != "https" or not host:
            raise ValueError(f"DoH 上游组「{group['name']}」包含无效 HTTPS 端点。")
        bootstrap = str(server.get("bootstrap_address", "")).strip() or host
        doh_port = endpoint.port or 443
        fields[0] = f"address={lua_string(_backend_address(bootstrap, doh_port))}"
        backend_address = bootstrap
        fields.extend([
            "tls=\"openssl\"",
            f"subjectName={lua_string(host)}",
            f"dohPath={lua_string(endpoint.path or '/dns-query')}",
            "validateCertificates=true",
        ])
    elif transport != "udp":
        raise ValueError(f"上游组「{group.get('name', '')}」使用了不支持的传输方式。")
    source_address = str(group.get("source_address", "")).strip()
    if source_address:
        try:
            source_ip = ipaddress.ip_address(source_address)
            backend_ip = ipaddress.ip_address(backend_address)
        except ValueError:
            raise ValueError(f"dnsdist 上游组「{group.get('name', '')}」的源地址或后端地址无效。")
        if source_ip.version != backend_ip.version:
            raise ValueError(f"dnsdist 上游组「{group.get('name', '')}」的源地址与后端地址必须使用相同 IP 地址族。")
        fields.append(f"source={lua_string(str(source_ip))}")
    return "newServer({" + ", ".join(fields) + "})"


def compile_lab_config(artifact: dict, upstream_groups: list[dict] | None = None, zones: list[dict] | None = None) -> dict:
    """Build a loopback-only dnsdist config with real configured backend definitions."""
    fragment = compile_fragment(artifact)
    warnings = [
        warning for warning in fragment["warnings"]
        if warning not in {
            "当前输出仅为规则片段，未通过目标 dnsdist 版本的配置语法检查，不可直接加载。",
            "上游组必须先在完整 dnsdist 配置中定义并绑定后端服务器。",
        }
    ]
    lines = [
        "-- Local-only dnsdist candidate config; do not use as a production listener.",
        "-- Check this file with the exact dnsdist release before deployment.",
        'setLocal("127.0.0.1:5300")',
        'setACL({"127.0.0.0/8", "::1/128"})',
    ]
    backend_endpoints: dict[str, list[str]] = {}
    if not upstream_groups:
        default_backend_port = 5399
        first_pool_port = 5301
        if first_pool_port + len(fragment["required_pools"]) > default_backend_port:
            raise ValueError("PoC 上游组数量超过本机测试端口范围。")
        lines.append(f'newServer({{address="127.0.0.1:{default_backend_port}"}}) -- default pool placeholder')
        backend_endpoints["default"] = [f"127.0.0.1:{default_backend_port}"]
        for index, pool in enumerate(fragment["required_pools"]):
            endpoint = f"127.0.0.1:{first_pool_port + index}"
            lines.append(f'newServer({{address={lua_string(endpoint)}, pool={lua_string(pool)}}})')
            backend_endpoints[pool] = [endpoint]
        warnings.append("未提供已配置的上游组，后端使用本机占位端口，仅供配置语法测试。")
    else:
        groups: dict[str, dict] = {}
        default_names = []
        for group in upstream_groups:
            name = str(group.get("name", ""))
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name) or name in groups:
                raise ValueError("dnsdist 上游组名称无效或重复。")
            groups[name] = group
            if group.get("is_default"):
                default_names.append(name)
        if len(default_names) != 1:
            raise ValueError("dnsdist 配置需要且只能有一个默认上游组。")
        default_name = default_names[0]
        missing = sorted(set(fragment["required_pools"]) - groups.keys())
        if missing:
            raise ValueError("dnsdist 规则引用了未配置的上游组：" + "、".join(missing))
        backend_index = 0
        for name, group in sorted(groups.items()):
            servers = group.get("servers")
            if not isinstance(servers, list) or not servers:
                raise ValueError(f"dnsdist 上游组「{name}」没有服务器。")
            endpoints = []
            for server in servers:
                if not isinstance(server, dict):
                    raise ValueError(f"dnsdist 上游组「{name}」的服务器格式无效。")
                statement = _backend_statement(group, server, name == default_name)
                backend_index += 1
                if name == default_name:
                    variable = f"dns_alternative_default_backend_{backend_index}"
                    lines.extend([f"local {variable} = {statement}", f"{variable}:addPool({lua_string(name)})"])
                else:
                    lines.append(statement)
                if str(group.get("transport", "udp")).lower() == "doh":
                    endpoint = urlsplit(str(server.get("address", "")))
                    bootstrap = str(server.get("bootstrap_address", "")).strip() or endpoint.hostname or ""
                    endpoints.append(_backend_address(bootstrap, endpoint.port or 443))
                else:
                    endpoints.append(_backend_address(server.get("address", ""), server.get("port", 53)))
            backend_endpoints[name] = endpoints
        backend_endpoints["default"] = backend_endpoints.pop(default_name)

    lines.extend(["", fragment["config"].rstrip(), ""])
    active_zones = [zone for zone in (zones or []) if zone.get("status") == "启用"]
    if active_zones:
        warnings.append(f"当前 dnsdist 配置不会提供本机管理的 {len(active_zones)} 个启用权威区域。")
    if any(policy.get("status") == "启用" and (policy.get("schedule") or policy.get("expires_on")) for policy in artifact.get("policies", [])):
        warnings.append("启用的时间计划或到期策略不会加载到 dnsdist 配置。")
    if any(policy.get("status") == "启用" and (policy.get("health_check") or {}).get("port") for policy in artifact.get("policies", [])):
        warnings.append("启用的轮询地址健康检查不会加载到 dnsdist 配置。")
    warnings.extend([
        "listener 固定为 127.0.0.1:5300，ACL 仅允许本机回环；这是隔离验证配置。",
        "上游服务器使用当前控制台已配置地址；生成文件不会热加载到运行中的服务。",
        "dnsdist 规则与后端配置仍需在目标版本执行 --check-config 并进行端到端验证。",
        "egress_line 仍是策略元数据；本配置不会选择物理网卡或配置操作系统路由。",
    ])
    return {
        "target": "loopback dnsdist candidate config",
        "complete_config": True,
        "runnable": False,
        "deployable": False,
        "listener": "127.0.0.1:5300",
        "backend_endpoints": backend_endpoints,
        "warnings": warnings,
        "config": "\n".join(lines),
    }
