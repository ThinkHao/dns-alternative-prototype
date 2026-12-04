#!/usr/bin/env python3
"""Preflight and publish one DNS configuration to independent DNS nodes."""

from __future__ import annotations

import argparse
import http.cookiejar
import ipaddress
import json
import math
import os
import re
import shutil
import ssl
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPCookieProcessor,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)


MAX_IMPORT_BYTES = 1_048_576
MAX_RESPONSE_BYTES = 8_388_608
CONFIG_KEYS = ("schema_version", "policies", "upstream_groups", "zones", "domain_blocklists")


class SyncError(RuntimeError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def config_body(payload: object) -> dict:
    if not isinstance(payload, dict):
        raise SyncError("配置文件必须是 JSON 对象。")
    config = payload.get("config", payload)
    if not isinstance(config, dict) or config.get("schema_version") != "dns-local-config/v1":
        raise SyncError("配置文件必须使用 dns-local-config/v1。")
    if any(not isinstance(config.get(key), list) for key in CONFIG_KEYS[1:]):
        raise SyncError("配置文件缺少策略、上游组、权威区或威胁域名库清单。")
    result = {key: config[key] for key in CONFIG_KEYS}
    encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_IMPORT_BYTES:
        raise SyncError("配置超过节点 API 的 1 MiB 导入上限。")
    return result


def load_nodes(path: Path, *, allow_loopback_http: bool = False) -> list[dict[str, str]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(f"无法读取节点清单：{exc}") from exc
    if not isinstance(payload, list) or not payload or len(payload) > 64:
        raise SyncError("节点清单必须是 1–64 个节点的 JSON 数组。")

    nodes: list[dict[str, str]] = []
    names: set[str] = set()
    urls: set[str] = set()
    for item in payload:
        if not isinstance(item, dict) or set(item) != {"name", "url", "password_env"}:
            raise SyncError("每个节点必须且只能包含 name、url、password_env；密码只从环境变量读取。")
        name = item["name"]
        url = item["url"]
        password_env = item["password_env"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) or name in names:
            raise SyncError("节点名称无效或重复。")
        if not isinstance(password_env, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", password_env):
            raise SyncError(f"节点 {name} 的 password_env 必须是环境变量名称。")
        if not isinstance(url, str):
            raise SyncError(f"节点 {name} 的 URL 无效。")
        if any(character.isspace() or ord(character) < 32 for character in url):
            raise SyncError(f"节点 {name} 的 URL 含有空白或控制字符。")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError as exc:
            raise SyncError(f"节点 {name} 的 URL 主机或端口无效。") from exc
        if (
            parsed.scheme != "https"
            and not (allow_loopback_http and parsed.scheme == "http" and _is_loopback(parsed.hostname))
        ):
            raise SyncError(f"节点 {name} 必须使用 HTTPS；HTTP 仅允许显式开启的 loopback 测试。")
        if (
            not parsed.hostname
            or any(character.isspace() or ord(character) < 32 for character in parsed.hostname)
            or "@" in parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise SyncError(f"节点 {name} 的 URL 不得含凭据、路径、查询参数或片段。")
        password = os.environ.get(password_env)
        if not password:
            raise SyncError(f"节点 {name} 所需环境变量 {password_env} 未设置。")
        if len(password) < 12:
            raise SyncError(f"节点 {name} 的管理员密码不足 12 个字符。")
        hostname = parsed.hostname.lower()
        host_for_url = f"[{hostname}]" if ":" in hostname else hostname
        default_port = 443 if parsed.scheme == "https" else 80
        normalized_port = None if port == default_port else port
        normalized_url = f"{parsed.scheme.lower()}://{host_for_url}"
        if normalized_port is not None:
            normalized_url += f":{normalized_port}"
        if normalized_url in urls:
            raise SyncError(f"节点 {name} 与节点清单中的其他节点使用了相同 URL。")
        names.add(name)
        urls.add(normalized_url)
        nodes.append({"name": name, "url": f"{parsed.scheme}://{parsed.netloc}", "password_env": password_env})
    return nodes


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class NodeClient:
    def __init__(
        self,
        node: dict[str, str],
        password: str,
        *,
        timeout: float = 10,
        ssl_context: ssl.SSLContext | None = None,
        use_env_proxy: bool = False,
    ):
        self.name = node["name"]
        self.base_url = node["url"].rstrip("/")
        parsed = urlsplit(self.base_url)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.password = password
        self.timeout = timeout
        handlers = [
            ProxyHandler() if use_env_proxy else ProxyHandler({}),
            HTTPCookieProcessor(http.cookiejar.CookieJar()),
            _NoRedirect(),
        ]
        if parsed.scheme == "https":
            handlers.append(HTTPSHandler(context=ssl_context or ssl.create_default_context()))
        self.opener = build_opener(*handlers)

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Accept": "application/json", "User-Agent": "dns-alternative-config-sync/1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
            headers["Origin"] = self.origin
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            try:
                body = exc.read(MAX_RESPONSE_BYTES + 1)
                error = json.loads(body.decode("utf-8")).get("error", "")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                error = ""
            detail = f": {error}" if isinstance(error, str) and error else ""
            raise SyncError(f"节点 {self.name} 的 {path} 返回 HTTP {exc.code}{detail}。") from exc
        except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            raise SyncError(f"节点 {self.name} 的 {path} 请求失败：{exc}") from exc
        if len(body) > MAX_RESPONSE_BYTES:
            raise SyncError(f"节点 {self.name} 的 {path} 响应超过 8 MiB。")
        try:
            result = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SyncError(f"节点 {self.name} 的 {path} 未返回有效 JSON。") from exc
        if not isinstance(result, dict):
            raise SyncError(f"节点 {self.name} 的 {path} 响应格式无效。")
        return result

    def health(self) -> dict:
        return self._request("GET", "/api/health")

    def login(self) -> None:
        response = self._request("POST", "/api/login", {"password": self.password})
        if response.get("authenticated") is not True:
            raise SyncError(f"节点 {self.name} 登录未成功。")

    def export_config(self) -> dict:
        return self._request("GET", "/api/config/export")

    def import_config(self, config: dict) -> None:
        payload = {"config": config}
        if len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_IMPORT_BYTES:
            raise SyncError("配置导入请求超过节点 API 的 1 MiB 上限。")
        self._request("POST", "/api/config/import", payload)


def _core_config(payload: object) -> dict:
    if not isinstance(payload, dict) or payload.get("schema_version") != "dns-local-config/v1":
        raise SyncError("节点导出的配置格式不受支持。")
    try:
        config = {key: payload[key] for key in CONFIG_KEYS}
    except KeyError as exc:
        raise SyncError("节点导出的配置缺少必需清单。") from exc
    if any(not isinstance(config[key], list) for key in CONFIG_KEYS[1:]):
        raise SyncError("节点导出的配置清单格式无效。")
    return config


def _same_config(left: object, right: object) -> bool:
    return json.dumps(_core_config(left), sort_keys=True, ensure_ascii=False, separators=(",", ":")) == json.dumps(
        _core_config(right), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


def synchronize(
    desired: dict,
    source_version: str,
    nodes: list[dict[str, str]],
    client_factory,
    *,
    apply: bool,
) -> dict:
    """Preflight every node before mutation; roll changed nodes back on any failure."""
    prepared = []
    for node in nodes:
        client = client_factory(node)
        health = client.health()
        runtime = health.get("dns_runtime") if isinstance(health, dict) else None
        if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
            raise SyncError(f"节点 {node['name']} 的 DNS 运行时不健康；没有节点被修改。")
        if health.get("version") != source_version:
            raise SyncError(
                f"节点 {node['name']} 版本为 {health.get('version')}，源配置版本为 {source_version}；没有节点被修改。"
            )
        client.login()
        current_export = client.export_config()
        if current_export.get("application_version") != source_version:
            raise SyncError(f"节点 {node['name']} 的配置导出版本不匹配；没有节点被修改。")
        current = _core_config(current_export)
        rollback_body = {"config": current}
        if len(json.dumps(rollback_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_IMPORT_BYTES:
            raise SyncError(f"节点 {node['name']} 的回滚快照超过 API 导入上限；没有节点被修改。")
        prepared.append({"name": node["name"], "client": client, "previous": current, "changed": not _same_config(current, desired)})

    report = {
        "mode": "apply" if apply else "preflight",
        "source_version": source_version,
        "ok": True,
        "nodes": [
            {"name": item["name"], "status": "unchanged" if not item["changed"] else ("ready" if not apply else "pending")}
            for item in prepared
        ],
        "rollback_failed": [],
    }
    if not apply:
        return report

    touched = []
    for item in prepared:
        if not item["changed"]:
            continue
        item["status"] = "applying"
        touched.append(item)
        try:
            item["client"].import_config(desired)
            exported = item["client"].export_config()
            if exported.get("application_version") != source_version or not _same_config(exported, desired):
                raise SyncError(f"节点 {item['name']} 回读配置与目标不一致。")
            health = item["client"].health()
            runtime = health.get("dns_runtime") if isinstance(health, dict) else None
            if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
                raise SyncError(f"节点 {item['name']} 配置导入后 DNS 运行时不健康。")
            item["status"] = "applied"
        except Exception as exc:
            report["failed_node"] = item["name"]
            report["error"] = str(exc)
            for changed in reversed(touched):
                try:
                    changed["client"].import_config(changed["previous"])
                    exported = changed["client"].export_config()
                    if not _same_config(exported, changed["previous"]):
                        raise SyncError("回读配置与发布前备份不一致。")
                    health = changed["client"].health()
                    runtime = health.get("dns_runtime") if isinstance(health, dict) else None
                    if not isinstance(health, dict) or not health.get("ok") or not isinstance(runtime, dict) or not runtime.get("running"):
                        raise SyncError("回滚后 DNS 运行时不健康。")
                    changed["status"] = "rolled_back"
                except Exception as rollback_error:
                    changed["status"] = "rollback_failed"
                    report["rollback_failed"].append({"name": changed["name"], "error": str(rollback_error)})
            report["nodes"] = [
                {"name": node["name"], "status": node.get("status", "unchanged")}
                for node in prepared
            ]
            report["ok"] = False
            return report

    report["nodes"] = [
        {"name": item["name"], "status": item.get("status", "unchanged")}
        for item in prepared
    ]
    report["ok"] = True
    return report


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="primary node's /api/config/export JSON")
    parser.add_argument("--nodes", type=Path, required=True, help="JSON node list; passwords come from environment variables")
    parser.add_argument("--apply", action="store_true", help="publish after all-node preflight; default is dry-run")
    parser.add_argument("--ca-bundle", type=Path, help="internal CA bundle; TLS verification remains enabled")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--allow-loopback-http", action="store_true", help="permit HTTP only for loopback test nodes")
    parser.add_argument("--use-env-proxy", action="store_true", help="use standard HTTP(S)_PROXY environment variables")
    args = parser.parse_args()
    try:
        source = json.loads(args.config.read_text(encoding="utf-8"))
        desired = config_body(source)
        source_version = str(source.get("application_version") or (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip())
        nodes = load_nodes(args.nodes, allow_loopback_http=args.allow_loopback_http)
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise SyncError("请求超时必须大于 0。")
        context = ssl.create_default_context(cafile=str(args.ca_bundle) if args.ca_bundle else None)

        def client_factory(node: dict[str, str]) -> NodeClient:
            return NodeClient(
                node,
                os.environ[node["password_env"]],
                timeout=args.timeout,
                ssl_context=context,
                use_env_proxy=args.use_env_proxy,
            )

        report = synchronize(desired, source_version, nodes, client_factory, apply=args.apply)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("ok", True) else 1
    except (OSError, json.JSONDecodeError, SyncError, ssl.SSLError) as exc:
        print(f"节点配置发布失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
