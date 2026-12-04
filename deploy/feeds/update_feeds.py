#!/usr/bin/env python3
"""Fetch, validate, and optionally publish plain-text DNS threat feeds."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import ssl
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "deploy" / "cluster"))

import server
from sync_nodes import MAX_IMPORT_BYTES, NodeClient, SyncError, _core_config, _same_config


MAX_FEED_BYTES = 1_000_000
MAX_MANIFEST_BYTES = 65_536
FEED_FIELDS = {"name", "url", "match_mode", "client_networks", "priority", "status"}
BLOCKLIST_FIELDS = ("name", "match_mode", "client_networks", "priority", "domains", "status")


class FeedError(RuntimeError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_url(url: object, label: str, *, allow_loopback_http: bool, allow_path: bool = False) -> str:
    if not isinstance(url, str) or not url or len(url) > 2048 or any(character.isspace() or ord(character) < 32 for character in url):
        raise FeedError(f"{label} URL 无效。")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise FeedError(f"{label} URL 主机或端口无效。") from exc
    if parsed.scheme != "https" and not (
        allow_loopback_http and parsed.scheme == "http" and _is_loopback(parsed.hostname)
    ):
        raise FeedError(f"{label} 必须使用 HTTPS；HTTP 仅允许显式开启的 loopback 测试。")
    if (
        not parsed.hostname
        or any(character.isspace() or ord(character) < 32 for character in parsed.hostname)
        or "@" in parsed.netloc
        or parsed.username
        or parsed.password
        or (not allow_path and parsed.path not in {"", "/"})
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise FeedError(f"{label} URL 不得含凭据、查询参数或片段，且端口必须有效。")
    return url


def load_manifest(path: Path, *, allow_loopback_http: bool = False) -> list[dict]:
    try:
        with path.open("rb") as manifest_file:
            raw = manifest_file.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise FeedError("威胁情报清单超过 64 KiB 上限。")
        document = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FeedError(f"无法读取威胁情报清单：{exc}") from exc
    if not isinstance(document, dict) or document.get("schema_version") != "dns-threat-feeds/v1":
        raise FeedError("清单必须使用 dns-threat-feeds/v1。")
    feeds = document.get("feeds")
    if not isinstance(feeds, list) or not feeds or len(feeds) > 32:
        raise FeedError("清单必须包含 1–32 个威胁情报源。")

    result = []
    names: set[str] = set()
    urls: set[str] = set()
    for item in feeds:
        if not isinstance(item, dict) or set(item) - FEED_FIELDS or not {"name", "url"} <= set(item):
            raise FeedError("每个情报源必须包含 name、url，可选 match_mode、client_networks、priority、status。")
        name = item["name"]
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 64 or any(ord(char) < 32 for char in name):
            raise FeedError("情报源名称不能为空、不能含控制字符且最多 64 个字符。")
        name = name.strip()
        if name in names:
            raise FeedError(f"情报源名称重复：{name}。")
        full_url = _validate_url(item["url"], f"情报源 {name}", allow_loopback_http=allow_loopback_http, allow_path=True)
        parsed = urlsplit(full_url)
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise FeedError(f"情报源 {name} URL 主机名无效。") from exc
        host_for_url = f"[{host}]" if ":" in host else host
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        normalized_url = f"{parsed.scheme.lower()}://{host_for_url}:{port}{parsed.path or '/'}"
        if normalized_url in urls:
            raise FeedError(f"情报源 {name} 与其他情报源使用了相同 URL。")

        match_mode = item.get("match_mode", "suffix")
        if not isinstance(match_mode, str) or match_mode not in {"exact", "suffix"}:
            raise FeedError(f"情报源 {name} 的 match_mode 只能是 exact 或 suffix。")
        networks = item.get("client_networks", ["0.0.0.0/0", "::/0"])
        if isinstance(networks, str):
            networks = networks.split(",")
        if not isinstance(networks, list) or not networks or len(networks) > 32:
            raise FeedError(f"情报源 {name} 的 client_networks 须为 1–32 个 CIDR。")
        raw_priority = item.get("priority", 500)
        if isinstance(raw_priority, bool) or not isinstance(raw_priority, int):
            raise FeedError(f"情报源 {name} 的 priority 必须为整数。")
        try:
            networks = list(dict.fromkeys(str(ipaddress.ip_network(str(value).strip(), strict=False)) for value in networks))
        except ValueError as exc:
            raise FeedError(f"情报源 {name} 的 client_networks 含无效 CIDR。") from exc
        priority = raw_priority
        if priority < 0 or priority > 10000:
            raise FeedError(f"情报源 {name} 的 priority 须为 0–10000。")
        status = item.get("status", "启用")
        if not isinstance(status, str) or status not in {"启用", "停用"}:
            raise FeedError(f"情报源 {name} 的 status 只能为启用或停用。")
        result.append({
            "name": name,
            "url": full_url,
            "match_mode": match_mode,
            "client_networks": networks,
            "priority": priority,
            "status": status,
        })
        names.add(name)
        urls.add(normalized_url)
    return result


def fetch_text(url: str, name: str, *, timeout: float, ssl_context: ssl.SSLContext, use_env_proxy: bool = False) -> str:
    opener = build_opener(
        ProxyHandler() if use_env_proxy else ProxyHandler({}),
        _NoRedirect(),
        HTTPSHandler(context=ssl_context),
    )
    request = Request(url, headers={"Accept": "text/plain, text/*;q=0.9", "User-Agent": "dns-alternative-threat-feed/1.0"})
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.headers.get("Content-Encoding", "identity").lower() not in {"", "identity"}:
                raise FeedError(f"情报源 {name} 使用了不支持的压缩编码。")
            if response.headers.get_content_type() in {"text/html", "application/json"}:
                raise FeedError(f"情报源 {name} 返回的不是纯文本域名清单。")
            body = response.read(MAX_FEED_BYTES + 1)
    except HTTPError as exc:
        raise FeedError(f"情报源 {name} 返回 HTTP {exc.code}；重定向不会自动跟随。") from exc
    except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise FeedError(f"情报源 {name} 下载失败：{getattr(exc, 'reason', exc)}") from exc
    if len(body) > MAX_FEED_BYTES:
        raise FeedError(f"情报源 {name} 超过 1 MB 上限。")
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FeedError(f"情报源 {name} 不是有效 UTF-8 文本。") from exc
    if not text.strip():
        raise FeedError(f"情报源 {name} 内容为空。")
    return text


def _blocklist_view(value: dict) -> dict:
    return {key: value[key] for key in BLOCKLIST_FIELDS}


def update_feeds(client: NodeClient, feeds: list[dict], *, apply: bool) -> dict:
    health = client.health()
    runtime = health.get("dns_runtime") if isinstance(health, dict) else None
    if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
        raise FeedError("目标 DNS 节点不健康；没有配置被修改。")
    client.login()
    current_export = client.export_config()
    version = health.get("version")
    if current_export.get("application_version") != version:
        raise FeedError("目标 DNS 节点健康接口与配置导出的版本不一致；没有配置被修改。")
    current = _core_config(current_export)
    rollback_body = {"config": current}
    if len(json.dumps(rollback_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_IMPORT_BYTES:
        raise FeedError("现有配置快照超过 API 导入上限，无法保证失败回滚；没有配置被修改。")
    existing = {item["name"]: item for item in current["domain_blocklists"]}

    plans = []
    for feed in feeds:
        text = fetch_text(
            feed["url"], feed["name"], timeout=feed["timeout"],
            ssl_context=feed["ssl_context"], use_env_proxy=feed["use_env_proxy"],
        )
        try:
            domains, invalid, duplicates = server.normalize_blocklist_domains(text)
        except ValueError as exc:
            raise FeedError(f"情报源 {feed['name']} 无法解析：{exc}") from exc
        if invalid:
            raise FeedError(f"情报源 {feed['name']} 含 {len(invalid)} 行无效数据（示例行号：{', '.join(invalid[:10])}）。")
        if not domains:
            raise FeedError(f"情报源 {feed['name']} 没有有效域名。")
        expected = server.normalize_blocklist({
            **{key: feed[key] for key in ("name", "match_mode", "client_networks", "priority", "status")},
            "domains": domains,
        })
        payload = {
            **{key: feed[key] for key in ("name", "match_mode", "client_networks", "priority", "status")},
            "domains": text,
        }
        if len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_IMPORT_BYTES:
            raise FeedError(f"情报源 {feed['name']} 的导入请求超过节点 API 的 1 MiB 上限。")
        preview = client._request("POST", "/api/blocklists/preview", {"domains": text})
        if preview.get("invalid_count") != 0 or preview.get("domain_count") != len(domains):
            raise FeedError(f"情报源 {feed['name']} 的本机解析结果与目标节点预览不一致。")
        old = existing.get(feed["name"])
        changed = old is None or _blocklist_view(old) != _blocklist_view(expected)
        plans.append({"name": feed["name"], "payload": payload, "expected": expected, "changed": changed,
                      "count": len(domains), "duplicates": duplicates})

    replacing = {plan["name"] for plan in plans}
    total = sum(len(item["domains"]) for item in current["domain_blocklists"] if item["name"] not in replacing)
    total += sum(plan["count"] for plan in plans)
    if total > 50_000:
        raise FeedError("全部威胁域名库发布后将超过 50000 个域名限制；没有配置被修改。")

    report = {
        "mode": "apply" if apply else "preflight",
        "node": client.name,
        "application_version": version,
        "ok": True,
        "feeds": [
            {"name": plan["name"], "status": ("unchanged" if not plan["changed"] else ("ready" if not apply else "pending")),
             "domain_count": plan["count"], "duplicate_count": plan["duplicates"]}
            for plan in plans
        ],
        "rollback_failed": False,
    }
    if not apply:
        return report

    touched = []
    try:
        for plan in plans:
            if not plan["changed"]:
                continue
            touched.append(plan)
            result = client._request("POST", "/api/blocklists", plan["payload"])
            if result.get("domain_count") != plan["count"]:
                raise FeedError(f"情报源 {plan['name']} 发布后数量回执不一致。")

        exported = client.export_config()
        if exported.get("application_version") != version:
            raise FeedError("发布后目标节点版本发生变化。")
        after = _core_config(exported)
        after_by_name = {item["name"]: item for item in after["domain_blocklists"]}
        for plan in plans:
            if plan["name"] not in after_by_name or _blocklist_view(after_by_name[plan["name"]]) != _blocklist_view(plan["expected"]):
                raise FeedError(f"情报源 {plan['name']} 发布后回读不一致。")
        health = client.health()
        runtime = health.get("dns_runtime") if isinstance(health, dict) else None
        if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
            raise FeedError("威胁情报发布后 DNS 运行时不健康。")
    except Exception as exc:
        report["ok"] = False
        report["error"] = str(exc)
        report["failed_feed"] = touched[-1]["name"] if touched else "preflight"
        if touched:
            try:
                client.import_config(current)
                restored = client.export_config()
                if not _same_config(restored, current):
                    raise FeedError("配置回读与发布前快照不一致。")
                health = client.health()
                runtime = health.get("dns_runtime") if isinstance(health, dict) else None
                if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
                    raise FeedError("恢复配置后 DNS 运行时不健康。")
                report["rollback"] = "success"
            except Exception as rollback_error:
                report["rollback"] = "failed"
                report["rollback_failed"] = True
                report["rollback_error"] = str(rollback_error)
        report["feeds"] = [
            {"name": plan["name"], "status": "rolled_back" if plan in touched else ("unchanged" if not plan["changed"] else "not_applied"),
             "domain_count": plan["count"], "duplicate_count": plan["duplicates"]}
            for plan in plans
        ]
        return report

    report["feeds"] = [
        {"name": plan["name"], "status": "applied" if plan in touched else "unchanged",
         "domain_count": plan["count"], "duplicate_count": plan["duplicates"]}
        for plan in plans
    ]
    return report


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="JSON plain-text threat feed manifest")
    parser.add_argument("--node-url", required=True, help="target node HTTPS management URL")
    parser.add_argument("--password-env", required=True, help="environment variable containing target node password")
    parser.add_argument("--ca-bundle", type=Path, help="internal CA bundle; TLS verification remains enabled")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--allow-loopback-http", action="store_true", help="permit HTTP only for loopback tests")
    parser.add_argument("--use-env-proxy", action="store_true", help="use standard HTTP(S)_PROXY environment variables")
    parser.add_argument("--apply", action="store_true", help="publish after all feeds pass preflight; default is dry-run")
    args = parser.parse_args()
    try:
        if not math.isfinite(args.timeout) or not 1 <= args.timeout <= 120:
            raise FeedError("请求超时须为 1–120 秒。")
        feeds = load_manifest(args.manifest, allow_loopback_http=args.allow_loopback_http)
        password = os.environ.get(args.password_env)
        if not password:
            raise FeedError(f"密码环境变量 {args.password_env} 未设置。")
        if len(password) < 12:
            raise FeedError("节点管理员密码不足 12 个字符。")
        node_url = _validate_url(args.node_url, "目标节点", allow_loopback_http=args.allow_loopback_http)
        context = ssl.create_default_context(cafile=str(args.ca_bundle) if args.ca_bundle else None)
        for feed in feeds:
            feed["url"] = _validate_url(feed["url"], f"情报源 {feed['name']}", allow_loopback_http=args.allow_loopback_http, allow_path=True)
            feed["timeout"] = args.timeout
            feed["ssl_context"] = context
            feed["use_env_proxy"] = args.use_env_proxy
        node = {"name": "target", "url": node_url, "password_env": args.password_env}
        client = NodeClient(node, password, timeout=args.timeout, ssl_context=context, use_env_proxy=args.use_env_proxy)
        report = update_feeds(client, feeds, apply=args.apply)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("ok") else 1
    except (OSError, ssl.SSLError, FeedError, SyncError) as exc:
        print(f"威胁情报更新失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
