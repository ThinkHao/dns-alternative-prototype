#!/usr/bin/env python3
"""Verify safe multi-node DNS configuration preflight, sync, and rollback."""

from __future__ import annotations

import copy
import argparse
import json
import os
import socket
import ssl
import sys
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype


sys.path.insert(0, str(Path(__file__).parent / "deploy" / "cluster"))

from sync_nodes import NodeClient, SyncError, config_body, load_nodes, synchronize


VERSION = "0.8.0"


def config(address: str) -> dict:
    return {
        "schema_version": "dns-local-config/v1",
        "policies": [{"id": "example", "address": address}],
        "upstream_groups": [],
        "zones": [],
        "domain_blocklists": [],
    }


class FakeNode:
    def __init__(self, name: str, state: dict, events: list[str], *, version: str = VERSION, fail_once: bool = False):
        self.name = name
        self.state = copy.deepcopy(state)
        self.events = events
        self.version = version
        self.fail_once = fail_once
        self.failed = False

    def health(self) -> dict:
        self.events.append(f"{self.name}:health")
        return {"ok": True, "version": self.version, "dns_runtime": {"running": True}}

    def login(self) -> None:
        self.events.append(f"{self.name}:login")

    def export_config(self) -> dict:
        self.events.append(f"{self.name}:export")
        return {**copy.deepcopy(self.state), "application_version": self.version}

    def import_config(self, value: dict) -> None:
        self.events.append(f"{self.name}:import")
        self.state = copy.deepcopy(value)
        if self.fail_once and not self.failed:
            self.failed = True
            raise SyncError("simulated response loss after write")


def verify_preflight_and_version_gate() -> None:
    events: list[str] = []
    instances = {
        "a": FakeNode("a", config("192.0.2.1"), events),
        "b": FakeNode("b", config("192.0.2.2"), events),
    }
    nodes = [{"name": name} for name in instances]
    report = synchronize(config("192.0.2.10"), VERSION, nodes, lambda node: instances[node["name"]], apply=False)
    assert report["ok"] is True and report["mode"] == "preflight"
    assert [node["status"] for node in report["nodes"]] == ["ready", "ready"]
    assert not any(event.endswith(":import") for event in events)
    assert events.index("a:export") < events.index("b:health")

    old_version = FakeNode("old", config("192.0.2.3"), [], version="0.7.1")
    try:
        synchronize(config("192.0.2.10"), VERSION, [{"name": "old"}], lambda _node: old_version, apply=True)
    except SyncError as exc:
        assert "没有节点被修改" in str(exc)
    else:
        raise AssertionError("version mismatch was not rejected")
    assert old_version.state == config("192.0.2.3")


def verify_rollback_snapshot_size_gate() -> None:
    events: list[str] = []
    large = config("192.0.2.4")
    large["domain_blocklists"] = [{
        "name": "large-snapshot",
        "match_mode": "exact",
        "client_networks": ["127.0.0.0/8"],
        "priority": 500,
        "domains": ["x" * 253 for _ in range(5000)],
        "status": "启用",
    }]
    node = FakeNode("large", large, events)
    try:
        synchronize(config("192.0.2.10"), VERSION, [{"name": "large"}], lambda _item: node, apply=True)
    except SyncError as exc:
        assert "回滚快照超过 API 导入上限" in str(exc)
    else:
        raise AssertionError("oversized rollback snapshot was accepted")
    assert not any(event.endswith(":import") for event in events)


def verify_apply_and_rollback() -> None:
    desired = config("192.0.2.10")
    events: list[str] = []
    instances = {
        "a": FakeNode("a", config("192.0.2.1"), events),
        "b": FakeNode("b", config("192.0.2.2"), events, fail_once=True),
    }
    report = synchronize(
        desired,
        VERSION,
        [{"name": name} for name in instances],
        lambda node: instances[node["name"]],
        apply=True,
    )
    assert report["ok"] is False and report["failed_node"] == "b"
    assert report["rollback_failed"] == []
    assert [node["status"] for node in report["nodes"]] == ["rolled_back", "rolled_back"]
    assert instances["a"].state == config("192.0.2.1")
    assert instances["b"].state == config("192.0.2.2")
    imports = [event for event in events if event.endswith(":import")]
    assert imports == ["a:import", "b:import", "b:import", "a:import"]
    first_import = events.index("a:import")
    assert all(events.index(f"{name}:export") < first_import for name in instances)


def verify_node_manifest_safety() -> None:
    env_name = "DNS_ALT_SYNC_TEST_PASSWORD"
    previous = os.environ.get(env_name)
    os.environ[env_name] = "test-password-long-enough"
    try:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nodes.json"
            path.write_text(json.dumps([{
                "name": "edge-a",
                "url": "https://dns-a.example.test",
                "password_env": env_name,
            }]), encoding="utf-8")
            loaded = load_nodes(path)
            assert loaded == [{"name": "edge-a", "url": "https://dns-a.example.test", "password_env": env_name}]
            assert "test-password-long-enough" not in json.dumps(loaded)

            path.write_text(json.dumps([{
                "name": "loopback",
                "url": "http://127.0.0.1:8765",
                "password_env": env_name,
            }]), encoding="utf-8")
            try:
                load_nodes(path)
            except SyncError:
                pass
            else:
                raise AssertionError("loopback HTTP was accepted without explicit opt-in")
            assert load_nodes(path, allow_loopback_http=True)[0]["name"] == "loopback"

            path.write_text(json.dumps([
                {"name": "a", "url": "https://dns-a.example.test", "password_env": env_name},
                {"name": "b", "url": "https://DNS-A.example.test", "password_env": env_name},
            ]), encoding="utf-8")
            try:
                load_nodes(path)
            except SyncError as exc:
                assert "相同 URL" in str(exc)
            else:
                raise AssertionError("duplicate node URL was accepted")
    finally:
        if previous is None:
            os.environ.pop(env_name, None)
        else:
            os.environ[env_name] = previous


def verify_http_cookie_and_origin() -> None:
    desired = config("198.51.100.20")
    old = config("198.51.100.10")
    observed: dict[str, object] = {"state": old, "origin": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: object) -> None:
            pass

        def respond(self, status: int, value: dict, headers: dict[str, str] | None = None) -> None:
            body = json.dumps(value).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for key, item in (headers or {}).items():
                self.send_header(key, item)
            self.end_headers()
            self.wfile.write(body)

        def authorized(self) -> bool:
            return self.headers.get("Cookie") == "session=ok"

        def do_GET(self) -> None:
            if self.path == "/api/health":
                return self.respond(200, {"ok": True, "version": VERSION, "dns_runtime": {"running": True}})
            if self.path == "/api/config/export" and self.authorized():
                return self.respond(200, {**observed["state"], "application_version": VERSION})
            return self.respond(401, {"error": "unauthorized"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length))
            if self.path == "/api/login":
                observed["origin"] = self.headers.get("Origin")
                return self.respond(200, {"authenticated": payload.get("password") == "correct-test-password"}, {"Set-Cookie": "session=ok; Path=/; HttpOnly"})
            if self.path == "/api/config/import" and self.authorized():
                observed["origin"] = self.headers.get("Origin")
                observed["state"] = payload["config"]
                return self.respond(200, {"ok": True})
            return self.respond(401, {"error": "unauthorized"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"
        node = {"name": "loopback", "url": base_url, "password_env": "TEST_ONLY"}
        report = synchronize(
            desired,
            VERSION,
            [node],
            lambda item: NodeClient(item, "correct-test-password", timeout=2),
            apply=True,
        )
        assert report["ok"] is True
        assert observed["state"] == desired
        assert observed["origin"] == base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _free_port(used: set[int], *, udp: bool = False) -> int:
    for _ in range(128):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = int(tcp.getsockname()[1])
        if port in used:
            continue
        if udp:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                    datagram.bind(("127.0.0.1", port))
            except OSError:
                continue
        used.add(port)
        return port
    raise OSError("could not reserve isolated loopback ports")


def verify_live_nodes_end_to_end() -> None:
    root = Path(__file__).resolve().parent
    password = "cluster-sync-integration-password"
    used_ports: set[int] = set()
    processes: list[subprocess.Popen] = []
    clients: dict[str, NodeClient] = {}
    dns_ports: dict[str, int] = {}
    feed_server: ThreadingHTTPServer | None = None
    feed_thread: threading.Thread | None = None
    with tempfile.TemporaryDirectory() as directory:
        try:
            for name in ("source", "target"):
                api_port = _free_port(used_ports)
                dns_port = _free_port(used_ports, udp=True)
                env = os.environ.copy()
                env.update({
                    "DNS_ALT_API_HOST": "127.0.0.1",
                    "DNS_ALT_API_PORT": str(api_port),
                    "DNS_ALT_DNS_HOST": "127.0.0.1",
                    "DNS_ALT_DNS_PORT": str(dns_port),
                    "DNS_ALT_DB_PATH": str(Path(directory) / f"{name}.sqlite3"),
                    "DNS_ALT_ADMIN_PASSWORD": password,
                    "DNS_ALT_VERSION": VERSION,
                })
                env.pop("DNS_ALT_ALLOWED_HOSTS", None)
                env.pop("DNS_ALT_DNS_PROXY_PROTOCOL", None)
                env.pop("DNS_ALT_DOT_CERT_FILE", None)
                env.pop("DNS_ALT_DOT_KEY_FILE", None)
                process = subprocess.Popen(
                    [sys.executable, str(root / "server.py")],
                    cwd=root,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                )
                processes.append(process)
                dns_ports[name] = dns_port
                node = {"name": name, "url": f"http://127.0.0.1:{api_port}", "password_env": "TEST_ONLY"}
                clients[name] = NodeClient(node, password, timeout=1)

            for index, (name, client) in enumerate(clients.items()):
                deadline = time.monotonic() + 30
                last_health_error = "no response"
                while time.monotonic() < deadline:
                    if processes[index].poll() is not None:
                        child_output, _ = processes[index].communicate(timeout=2)
                        child_log = (child_output or b"").decode("utf-8", errors="replace")[-4000:]
                        raise AssertionError(
                            f"{name} DNS Alternative process exited during startup with code "
                            f"{processes[index].returncode}: {child_log}"
                        )
                    try:
                        health = client.health()
                        if health.get("ok") and health.get("dns_runtime", {}).get("running"):
                            break
                        last_health_error = json.dumps(health, ensure_ascii=False)
                    except SyncError as exc:
                        last_health_error = str(exc)
                    time.sleep(0.1)
                else:
                    raise AssertionError(
                        f"{name} DNS Alternative process did not become healthy; "
                        f"last result: {last_health_error}"
                    )

            source = clients["source"]
            source.login()
            source.import_config({
                "schema_version": "dns-local-config/v1",
                "policies": [{
                    "name": "cluster-sync-integration",
                    "domain": "cluster-sync.example.test",
                    "network": "127.0.0.0/8",
                    "line": "内网",
                    "priority": 100,
                    "action_type": "answer",
                    "target": "192.0.2.53",
                    "ttl": 60,
                    "status": "启用",
                }],
                "upstream_groups": [],
                "zones": [],
                "domain_blocklists": [],
            })
            desired = config_body(source.export_config())
            report = synchronize(
                desired,
                VERSION,
                [{"name": "target"}],
                lambda _node: clients["target"],
                apply=True,
            )
            assert report["ok"] is True
            target_state = clients["target"]._request("GET", "/api/state")
            assert any(policy["name"] == "cluster-sync-integration" for policy in target_state["policies"])
            assert config_body(clients["target"].export_config()) == desired
            query = dns.message.make_query("cluster-sync.example.test", dns.rdatatype.A)
            answer = dns.query.udp(query, "127.0.0.1", port=dns_ports["target"], timeout=3)
            addresses = [record.address for rrset in answer.answer for record in rrset]
            assert addresses == ["192.0.2.53"], addresses

            class FeedHandler(BaseHTTPRequestHandler):
                def log_message(self, _format: str, *_args: object) -> None:
                    pass

                def do_GET(self) -> None:
                    body = b"threat-feed.example.test\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            feed_server = ThreadingHTTPServer(("127.0.0.1", 0), FeedHandler)
            feed_thread = threading.Thread(target=feed_server.serve_forever, daemon=True)
            feed_thread.start()
            sys.path.insert(0, str(root / "deploy" / "feeds"))
            from update_feeds import update_feeds

            feed_result = update_feeds(clients["target"], [{
                "name": "integration-threat-feed",
                "url": f"http://127.0.0.1:{feed_server.server_port}/feed.txt",
                "match_mode": "suffix",
                "client_networks": ["127.0.0.0/8"],
                "priority": 600,
                "status": "启用",
                "timeout": 2,
                "ssl_context": ssl.create_default_context(),
                "use_env_proxy": False,
            }], apply=True)
            assert feed_result["ok"] is True
            time.sleep(0.6)
            blocked_query = dns.message.make_query("test.threat-feed.example.test", dns.rdatatype.A)
            blocked_answer = dns.query.udp(blocked_query, "127.0.0.1", port=dns_ports["target"], timeout=3)
            assert blocked_answer.rcode() == dns.rcode.NXDOMAIN, blocked_answer
        finally:
            if feed_server:
                feed_server.shutdown()
                feed_server.server_close()
            if feed_thread:
                feed_thread.join(timeout=2)
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                if process.stdout:
                    process.communicate(timeout=2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also sync between two isolated local DNS Alternative processes")
    args = parser.parse_args()
    verify_node_manifest_safety()
    verify_preflight_and_version_gate()
    verify_rollback_snapshot_size_gate()
    verify_apply_and_rollback()
    verify_http_cookie_and_origin()
    if args.live:
        verify_live_nodes_end_to_end()
    suffix = ", live-node sync and DNS data plane" if args.live else ""
    print(f"cluster config sync manifest, session/origin, preflight, and rollback{suffix}: PASS")


if __name__ == "__main__":
    main()
