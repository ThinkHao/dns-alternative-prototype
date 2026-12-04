#!/usr/bin/env python3
"""Verify safe online threat feed fetch, preflight, publish, and rollback."""

from __future__ import annotations

import copy
import json
import ssl
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "deploy" / "feeds"))

import server
from update_feeds import FeedError, load_manifest, update_feeds


VERSION = "0.8.0"


class FakeNode:
    name = "test-node"

    def __init__(self):
        self.state = {
            "schema_version": "dns-local-config/v1",
            "policies": [],
            "upstream_groups": [],
            "zones": [],
            "domain_blocklists": [],
        }
        self.save_count = 0
        self.fail_on_save: int | None = None
        self.rollback_count = 0

    def health(self) -> dict:
        return {"ok": True, "version": VERSION, "dns_runtime": {"running": True}}

    def login(self) -> None:
        return None

    def export_config(self) -> dict:
        return {**copy.deepcopy(self.state), "application_version": VERSION}

    def import_config(self, value: dict) -> None:
        self.state = copy.deepcopy(value)
        self.rollback_count += 1

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        if method == "POST" and path == "/api/blocklists/preview":
            domains, invalid, duplicates = server.normalize_blocklist_domains(payload.get("domains", ""))
            return {"domain_count": len(domains), "invalid_count": len(invalid), "duplicate_count": duplicates}
        if method == "POST" and path == "/api/blocklists":
            item = server.normalize_blocklist(payload)
            existing = next((old for old in self.state["domain_blocklists"] if old["name"] == item["name"]), None)
            if existing:
                self.state["domain_blocklists"].remove(existing)
            self.state["domain_blocklists"].append(item)
            self.save_count += 1
            if self.fail_on_save == self.save_count:
                raise FeedError("simulated connection loss after feed import")
            return {"domain_count": len(item["domains"])}
        raise AssertionError(f"unexpected API request: {method} {path}")


def main() -> None:
    bodies = {
        "/feed-one": "0.0.0.0 ads.example.test\nmalware.example.test\nads.example.test\n",
        "/feed-two": "phishing.example.test\n",
        "/feed-invalid": "good.example.test\nnot-a-domain\n",
        "/feed-too-many": "".join(f"host-{index}.example.test\n" for index in range(20_001)),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            body = bodies.get(self.path)
            if body is None:
                self.send_error(404)
                return
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{httpd.server_port}"
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / "feeds.json"
            manifest_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [{"name": "public-feed", "url": base_url + "/feed-one", "match_mode": "suffix"}],
            }), encoding="utf-8")
            try:
                load_manifest(manifest_path)
            except FeedError as exc:
                assert "HTTPS" in str(exc)
            else:
                raise AssertionError("loopback HTTP feed was accepted without explicit opt-in")
            feeds = load_manifest(manifest_path, allow_loopback_http=True)
            for feed in feeds:
                feed.update({"timeout": 2, "ssl_context": ssl.create_default_context(), "use_env_proxy": False})

            duplicate_path = Path(directory) / "duplicate.json"
            duplicate_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [
                    {"name": "one", "url": "http://127.0.0.1/feed-one"},
                    {"name": "two", "url": "http://127.0.0.1:80/feed-one"},
                ],
            }), encoding="utf-8")
            try:
                load_manifest(duplicate_path, allow_loopback_http=True)
            except FeedError as exc:
                assert "相同 URL" in str(exc)
            else:
                raise AssertionError("duplicate URL using the default port was accepted")

            for bad_field in ({"priority": 1.5}, {"match_mode": []}, {"status": []}):
                duplicate_path.write_text(json.dumps({
                    "schema_version": "dns-threat-feeds/v1",
                    "feeds": [{"name": "bad-type", "url": base_url + "/feed-one", **bad_field}],
                }), encoding="utf-8")
                try:
                    load_manifest(duplicate_path, allow_loopback_http=True)
                except FeedError:
                    pass
                else:
                    raise AssertionError(f"invalid feed field was accepted: {bad_field}")

            duplicate_path.write_bytes(b"\xff")
            try:
                load_manifest(duplicate_path, allow_loopback_http=True)
            except FeedError:
                pass
            else:
                raise AssertionError("invalid UTF-8 feed manifest was accepted")

            node = FakeNode()
            before = copy.deepcopy(node.state)
            preview = update_feeds(node, feeds, apply=False)
            assert preview["ok"] is True and preview["feeds"][0]["status"] == "ready"
            assert preview["feeds"][0]["domain_count"] == 2
            assert preview["feeds"][0]["duplicate_count"] == 1
            assert node.state == before and node.save_count == 0

            applied = update_feeds(node, feeds, apply=True)
            assert applied["ok"] is True and applied["feeds"][0]["status"] == "applied"
            assert node.state["domain_blocklists"][0]["domains"] == ["ads.example.test", "malware.example.test"]
            unchanged = update_feeds(node, feeds, apply=True)
            assert unchanged["ok"] is True and unchanged["feeds"][0]["status"] == "unchanged"
            assert node.save_count == 1

            invalid_path = Path(directory) / "invalid.json"
            invalid_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [{"name": "invalid-feed", "url": base_url + "/feed-invalid"}],
            }), encoding="utf-8")
            invalid_feeds = load_manifest(invalid_path, allow_loopback_http=True)
            for feed in invalid_feeds:
                feed.update({"timeout": 2, "ssl_context": ssl.create_default_context(), "use_env_proxy": False})
            try:
                update_feeds(node, invalid_feeds, apply=True)
            except FeedError as exc:
                assert "无效数据" in str(exc)
            else:
                raise AssertionError("invalid feed data was accepted")
            assert node.save_count == 1

            large_path = Path(directory) / "large.json"
            large_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [{"name": "too-many-domains", "url": base_url + "/feed-too-many"}],
            }), encoding="utf-8")
            large_feeds = load_manifest(large_path, allow_loopback_http=True)
            for feed in large_feeds:
                feed.update({"timeout": 2, "ssl_context": ssl.create_default_context(), "use_env_proxy": False})
            try:
                update_feeds(node, large_feeds, apply=False)
            except FeedError as exc:
                assert "20000" in str(exc)
            else:
                raise AssertionError("feed exceeding the node domain limit was accepted")
            assert node.save_count == 1

            rollback_path = Path(directory) / "rollback.json"
            rollback_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [
                    {"name": "public-feed", "url": base_url + "/feed-two", "match_mode": "suffix"},
                    {"name": "second-feed", "url": base_url + "/feed-two", "match_mode": "exact"},
                ],
            }), encoding="utf-8")
            try:
                load_manifest(rollback_path, allow_loopback_http=True)
            except FeedError as exc:
                assert "相同 URL" in str(exc)
            else:
                raise AssertionError("duplicate feed URL was accepted")
            rollback_path.write_text(json.dumps({
                "schema_version": "dns-threat-feeds/v1",
                "feeds": [
                    {"name": "public-feed", "url": base_url + "/feed-two", "match_mode": "suffix"},
                    {"name": "second-feed", "url": base_url + "/feed-one", "match_mode": "exact"},
                ],
            }), encoding="utf-8")
            rollback_feeds = load_manifest(rollback_path, allow_loopback_http=True)
            for feed in rollback_feeds:
                feed.update({"timeout": 2, "ssl_context": ssl.create_default_context(), "use_env_proxy": False})
            rollback_before = copy.deepcopy(node.state)
            node.fail_on_save = node.save_count + 2
            failed = update_feeds(node, rollback_feeds, apply=True)
            assert failed["ok"] is False and failed["rollback"] == "success"
            assert node.state == rollback_before
            assert node.rollback_count == 1
        print("threat feed HTTPS policy, preview, idempotency, validation, and rollback: PASS")
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    main()
