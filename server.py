#!/usr/bin/env python3
"""Local-only control API and local DNS MVP. No production DNS services are changed."""

from __future__ import annotations

import base64
import binascii
from collections import Counter
import csv
import hmac
import ipaddress
import io
import json
import os
import re
import secrets
import signal
import sqlite3
import threading
import time
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from datetime import date, datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from urllib.parse import parse_qs, urlsplit, urlunsplit

import dns.flags
import dns.exception
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.zone

from dnsdist_compiler import compile_fragment, compile_lab_config
from dns_runtime import (
    DNS_QUERY_DURATION_BUCKETS,
    DNS_QUERY_DURATION_TRANSPORTS,
    DNS_UPSTREAM_QUERY_TRANSPORTS,
    TCP_WORKER_COUNT,
    UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES,
    UDP_WORKER_COUNT,
)


APP_DIR = Path(__file__).resolve().parent
VERSION = os.environ.get("DNS_ALT_VERSION", (APP_DIR / "VERSION").read_text(encoding="utf-8").strip())
DEFAULT_DB_PATH = APP_DIR.parent.parent / "work" / "dns-alternative-prototype.sqlite3"
DB_PATH = Path(os.environ.get("DNS_ALT_DB_PATH", str(DEFAULT_DB_PATH))).expanduser().resolve()
PORT = int(os.environ.get("DNS_ALT_API_PORT", "8765"))
API_HOST = os.environ.get("DNS_ALT_API_HOST", "127.0.0.1")
DNS_HOST = os.environ.get("DNS_ALT_DNS_HOST", "127.0.0.1")
DNS_PORT = int(os.environ.get("DNS_ALT_DNS_PORT", "15300"))
DNS_PROXY_PROTOCOL = os.environ.get("DNS_ALT_DNS_PROXY_PROTOCOL", "").strip().lower() in {"1", "true", "yes", "on"}
DOT_HOST = os.environ.get("DNS_ALT_DOT_HOST", DNS_HOST)
DOT_PORT = int(os.environ.get("DNS_ALT_DOT_PORT", "8853"))
DOT_CERT_FILE = os.environ.get("DNS_ALT_DOT_CERT_FILE", "")
DOT_KEY_FILE = os.environ.get("DNS_ALT_DOT_KEY_FILE", "")
DNS_MAX_MESSAGE_BYTES = 65_535


def _configured_dns_stream_workers(value: str | None) -> int:
    try:
        workers = int(value) if value and value.strip() else TCP_WORKER_COUNT
    except ValueError as exc:
        raise ValueError("DNS_ALT_STREAM_WORKERS 必须为 1 至 512 的整数。") from exc
    if not 1 <= workers <= 512:
        raise ValueError("DNS_ALT_STREAM_WORKERS 必须为 1 至 512 的整数。")
    return workers


DNS_STREAM_WORKERS = _configured_dns_stream_workers(os.environ.get("DNS_ALT_STREAM_WORKERS"))


def _configured_dns_udp_workers(value: str | None) -> int:
    try:
        workers = int(value) if value and value.strip() else UDP_WORKER_COUNT
    except ValueError as exc:
        raise ValueError("DNS_ALT_UDP_WORKERS 必须为 1 至 512 的整数。") from exc
    if not 1 <= workers <= 512:
        raise ValueError("DNS_ALT_UDP_WORKERS 必须为 1 至 512 的整数。")
    return workers


DNS_UDP_WORKERS = _configured_dns_udp_workers(os.environ.get("DNS_ALT_UDP_WORKERS"))


def _configured_dns_udp_receive_buffer(value: str | None) -> int:
    try:
        size = int(value) if value and value.strip() else UDP_SOCKET_RECEIVE_BUFFER_DEFAULT_BYTES
    except ValueError as exc:
        raise ValueError("DNS_ALT_UDP_RCVBUF 必须为 0 至 67108864 字节的整数。") from exc
    if not 0 <= size <= 64 * 1024 * 1024:
        raise ValueError("DNS_ALT_UDP_RCVBUF 必须为 0 至 67108864 字节的整数。")
    return size


DNS_UDP_RECEIVE_BUFFER_BYTES = _configured_dns_udp_receive_buffer(os.environ.get("DNS_ALT_UDP_RCVBUF"))
try:
    QUERY_LOG_RETENTION_LIMIT = int(os.environ.get("DNS_ALT_QUERY_LOG_LIMIT", "2000"))
except ValueError as exc:
    raise ValueError("DNS_ALT_QUERY_LOG_LIMIT 必须为非负整数；0 表示不自动删除查询日志。") from exc
if QUERY_LOG_RETENTION_LIMIT < 0:
    raise ValueError("DNS_ALT_QUERY_LOG_LIMIT 必须为非负整数；0 表示不自动删除查询日志。")
if PORT < 1 or PORT > 65535:
    raise ValueError("DNS_ALT_API_PORT 必须为 1 至 65535。")
if DNS_PORT != 53 and not 1024 <= DNS_PORT <= 65535:
    raise ValueError("DNS_ALT_DNS_PORT 必须为标准端口 53 或 1024 至 65535。绑定 53 需要操作系统授予低端口权限。")
if DNS_PROXY_PROTOCOL:
    try:
        proxy_backend_address = ipaddress.ip_address(DNS_HOST)
    except ValueError as exc:
        raise ValueError("启用 DNS_ALT_DNS_PROXY_PROTOCOL 时 DNS_ALT_DNS_HOST 必须是回环 IP。") from exc
    if not proxy_backend_address.is_loopback:
        raise ValueError("启用 DNS_ALT_DNS_PROXY_PROTOCOL 时 DNS_ALT_DNS_HOST 必须是回环 IP。")
if DOT_PORT < 1024 or DOT_PORT > 65535:
    raise ValueError("DNS_ALT_DOT_PORT 必须为 1024 至 65535 的高位端口。")
if bool(DOT_CERT_FILE) != bool(DOT_KEY_FILE):
    raise ValueError("启用 DNS-over-TLS 时必须同时配置 DNS_ALT_DOT_CERT_FILE 和 DNS_ALT_DOT_KEY_FILE。")
ALLOWED_LINES = {"教育网", "中国电信", "中国联通", "中国移动", "备用线路", "内网"}
ZONE_RECORD_TYPES = {"A", "AAAA", "CAA", "CNAME", "DNAME", "HTTPS", "MX", "NS", "PTR", "SRV", "SVCB", "TXT"}
RUNTIME = None
ADMIN_PASSWORD = os.environ.get("DNS_ALT_ADMIN_PASSWORD") or None
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
ALLOWED_HOSTS = LOOPBACK_HOSTS | {
    value.strip().lower().rstrip(".")
    for value in os.environ.get("DNS_ALT_ALLOWED_HOSTS", "").split(",")
    if value.strip()
}
REMOTE_ALLOWED_HOSTS = ALLOWED_HOSTS - LOOPBACK_HOSTS
if ADMIN_PASSWORD and len(ADMIN_PASSWORD) < 12:
    raise ValueError("DNS_ALT_ADMIN_PASSWORD 至少需要 12 个字符。")
if REMOTE_ALLOWED_HOSTS and not ADMIN_PASSWORD:
    raise ValueError("配置 DNS_ALT_ALLOWED_HOSTS 时必须同时设置 DNS_ALT_ADMIN_PASSWORD。")
SESSION_COOKIE = "dns_alt_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
COOKIE_SECURE = bool(REMOTE_ALLOWED_HOSTS)
SESSIONS: dict[str, float] = {}
SESSION_LOCK = threading.Lock()


def now_text() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def query_log_timestamp(row: sqlite3.Row) -> str:
    try:
        epoch = row["created_at_epoch"]
    except (IndexError, KeyError):
        epoch = None
    if epoch is not None:
        try:
            epoch_value = float(epoch)
            if epoch_value > 0:
                return datetime.fromtimestamp(epoch_value, timezone.utc).astimezone().isoformat(timespec="seconds")
        except (OverflowError, OSError, TypeError, ValueError):
            pass
    text = str(row["created_at"] or "")
    try:
        created_at = datetime.fromisoformat(text)
    except ValueError:
        return text
    if created_at.tzinfo is None:
        created_at = created_at.astimezone()
    return created_at.isoformat(timespec="seconds")


def csv_safe_cell(value: object) -> str:
    text = str(value if value is not None else "").replace("\x00", "")
    if text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text


def dns_endpoint() -> str:
    host = f"[{DNS_HOST}]" if ":" in DNS_HOST and not DNS_HOST.startswith("[") else DNS_HOST
    return f"{host}:{DNS_PORT}"


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        yield db
        config_changed = db.total_changes > 0
        db.commit()
        if config_changed and RUNTIME is not None:
            RUNTIME.invalidate_query_config()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    with connect() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                domain TEXT NOT NULL,
                network TEXT NOT NULL,
                line TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 100,
                action_type TEXT NOT NULL DEFAULT 'answer',
                target TEXT NOT NULL,
                ttl INTEGER NOT NULL,
                probe_port INTEGER NOT NULL DEFAULT 0,
                probe_interval INTEGER NOT NULL DEFAULT 15,
                probe_type TEXT NOT NULL DEFAULT 'tcp',
                probe_path TEXT NOT NULL DEFAULT '/',
                schedule_json TEXT NOT NULL DEFAULT '',
                expires_on TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS domain_blocklists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                match_mode TEXT NOT NULL DEFAULT 'suffix',
                client_networks_json TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 500,
                domains_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT '启用',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                config_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                kind TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS upstream_groups (
                name TEXT PRIMARY KEY,
                servers_json TEXT NOT NULL,
                transport TEXT NOT NULL DEFAULT 'udp',
                tls_server_name TEXT NOT NULL DEFAULT '',
                source_address TEXT NOT NULL DEFAULT '',
                egress_line TEXT NOT NULL DEFAULT '',
                trust_dnssec_ad INTEGER NOT NULL DEFAULT 0,
                selection_mode TEXT NOT NULL DEFAULT 'latency',
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS zones (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                serial INTEGER NOT NULL,
                mname TEXT NOT NULL DEFAULT '',
                rname TEXT NOT NULL DEFAULT '',
                default_ttl INTEGER NOT NULL DEFAULT 300,
                soa_refresh INTEGER NOT NULL DEFAULT 3600,
                soa_retry INTEGER NOT NULL DEFAULT 600,
                soa_expire INTEGER NOT NULL DEFAULT 1209600,
                transfer_allow_cidrs TEXT NOT NULL DEFAULT '',
                transfer_tsig_key_name TEXT NOT NULL DEFAULT '',
                transfer_tsig_secret TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT '启用',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS zone_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                zone_id INTEGER NOT NULL,
                owner TEXT NOT NULL,
                type TEXT NOT NULL,
                value TEXT NOT NULL,
                ttl INTEGER NOT NULL,
                UNIQUE(zone_id, owner, type, value)
            );
            CREATE TABLE IF NOT EXISTS zone_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                zone_id INTEGER NOT NULL,
                serial INTEGER NOT NULL,
                records_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(zone_id, serial)
            );
            CREATE TABLE IF NOT EXISTS query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                qname TEXT NOT NULL,
                qtype TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                rcode TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                created_at TEXT NOT NULL,
                created_at_epoch REAL NOT NULL DEFAULT 0
            );
            """
        )
        query_log_columns = {row[1] for row in db.execute("PRAGMA table_info(query_logs)")}
        if "created_at_epoch" not in query_log_columns:
            db.execute("ALTER TABLE query_logs ADD COLUMN created_at_epoch REAL NOT NULL DEFAULT 0")
        local_timezone = datetime.now().astimezone().tzinfo
        last_query_log_id = 0
        while rows := db.execute(
            "SELECT id,created_at FROM query_logs WHERE id>? AND created_at_epoch=0 ORDER BY id LIMIT 1000",
            (last_query_log_id,),
        ).fetchall():
            last_query_log_id = rows[-1]["id"]
            migrated_epochs = []
            for row in rows:
                try:
                    created_at = datetime.fromisoformat(row["created_at"])
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=local_timezone)
                    epoch = created_at.timestamp()
                except (TypeError, ValueError, OverflowError, OSError):
                    continue
                if epoch:
                    migrated_epochs.append((epoch, row["id"]))
            if migrated_epochs:
                db.executemany("UPDATE query_logs SET created_at_epoch=? WHERE id=?", migrated_epochs)
        upstream_columns = {row[1] for row in db.execute("PRAGMA table_info(upstream_groups)")}
        if "transport" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN transport TEXT NOT NULL DEFAULT 'udp'")
        if "tls_server_name" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN tls_server_name TEXT NOT NULL DEFAULT ''")
        if "source_address" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN source_address TEXT NOT NULL DEFAULT ''")
        if "egress_line" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN egress_line TEXT NOT NULL DEFAULT ''")
        if "trust_dnssec_ad" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN trust_dnssec_ad INTEGER NOT NULL DEFAULT 0")
        if "selection_mode" not in upstream_columns:
            db.execute("ALTER TABLE upstream_groups ADD COLUMN selection_mode TEXT NOT NULL DEFAULT 'latency'")
        columns = {row[1] for row in db.execute("PRAGMA table_info(policies)")}
        if "priority" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN priority INTEGER NOT NULL DEFAULT 100")
        if "action_type" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN action_type TEXT NOT NULL DEFAULT 'answer'")
            db.execute("UPDATE policies SET action_type='forward', target=substr(target, 5) WHERE target LIKE '上游组 %'")
        if "probe_port" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN probe_port INTEGER NOT NULL DEFAULT 0")
        if "probe_interval" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN probe_interval INTEGER NOT NULL DEFAULT 15")
        if "probe_type" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN probe_type TEXT NOT NULL DEFAULT 'tcp'")
        if "probe_path" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN probe_path TEXT NOT NULL DEFAULT '/'")
        if "schedule_json" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN schedule_json TEXT NOT NULL DEFAULT ''")
        if "expires_on" not in columns:
            db.execute("ALTER TABLE policies ADD COLUMN expires_on TEXT NOT NULL DEFAULT ''")
        if db.execute("SELECT COUNT(*) FROM upstream_groups").fetchone()[0] == 0:
            db.execute("UPDATE policies SET status='待复核' WHERE action_type='forward' AND status='启用'")
        stamp = now_text()
        migrated = db.execute(
            "UPDATE policies SET status='待复核' WHERE status='启用' AND "
            "((name='教学平台优选线路' AND target='10.20.8.15') OR "
            "(name='图书馆内网访问' AND target='172.22.4.10'))"
        ).rowcount
        legacy_pending = db.execute("UPDATE policies SET status='待发布' WHERE status='模拟发布'").rowcount
        if migrated or legacy_pending:
            db.execute(
                "INSERT INTO events(message,actor,created_at) VALUES(?,?,?)",
                (f"升级兼容：{migrated} 条示例固定 A 策略转为待复核，{legacy_pending} 条旧模拟发布策略转为待发布", "系统", stamp),
            )
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_default_upstream ON upstream_groups(is_default) WHERE is_default=1")
        db.execute("CREATE INDEX IF NOT EXISTS query_logs_created_at ON query_logs(id DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS query_logs_created_at_epoch ON query_logs(created_at_epoch)")
        db.execute("CREATE INDEX IF NOT EXISTS zone_records_owner ON zone_records(zone_id, owner, type)")
        db.execute("CREATE INDEX IF NOT EXISTS zone_history_zone ON zone_history(zone_id, id DESC)")
        zone_columns = {row[1] for row in db.execute("PRAGMA table_info(zones)")}
        if "mname" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN mname TEXT NOT NULL DEFAULT ''")
        if "rname" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN rname TEXT NOT NULL DEFAULT ''")
        if "soa_refresh" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN soa_refresh INTEGER NOT NULL DEFAULT 3600")
        if "soa_retry" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN soa_retry INTEGER NOT NULL DEFAULT 600")
        if "soa_expire" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN soa_expire INTEGER NOT NULL DEFAULT 1209600")
        if "transfer_allow_cidrs" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN transfer_allow_cidrs TEXT NOT NULL DEFAULT ''")
        if "transfer_tsig_key_name" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN transfer_tsig_key_name TEXT NOT NULL DEFAULT ''")
        if "transfer_tsig_secret" not in zone_columns:
            db.execute("ALTER TABLE zones ADD COLUMN transfer_tsig_secret TEXT NOT NULL DEFAULT ''")
        db.execute("UPDATE zones SET mname='ns1.' || name || '.' WHERE mname=''")
        db.execute("UPDATE zones SET rname='hostmaster.' || name || '.' WHERE rname=''")


def record_zone_snapshot(db: sqlite3.Connection, zone_id: int) -> None:
    zone = db.execute("SELECT serial FROM zones WHERE id=?", (zone_id,)).fetchone()
    if zone is None:
        return
    records = [
        dict(row)
        for row in db.execute(
            "SELECT owner,type,value,ttl FROM zone_records WHERE zone_id=? ORDER BY owner,type,value",
            (zone_id,),
        )
    ]
    db.execute(
        "INSERT INTO zone_history(zone_id,serial,records_json,created_at) VALUES(?,?,?,?) "
        "ON CONFLICT(zone_id,serial) DO UPDATE SET records_json=excluded.records_json,created_at=excluded.created_at",
        (zone_id, zone["serial"], json.dumps(records, ensure_ascii=False), now_text()),
    )
    db.execute(
        "DELETE FROM zone_history WHERE zone_id=? AND id NOT IN "
        "(SELECT id FROM zone_history WHERE zone_id=? ORDER BY id DESC LIMIT 16)",
        (zone_id, zone_id),
    )


def normalize_blocklist_domains(value: object) -> tuple[list[str], list[str], int]:
    if isinstance(value, str):
        if len(value.encode("utf-8")) > 1_000_000:
            raise ValueError("域名清单文本超过 1 MB。")
        lines = value.splitlines()
    elif isinstance(value, list):
        if len(value) > 20_000:
            raise ValueError("域名清单超过 20000 条。")
        lines = value
    else:
        raise ValueError("域名清单必须是文本或字符串数组。")
    domains = []
    seen = set()
    invalid = []
    duplicates = 0
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    for line_number, raw_line in enumerate(lines, 1):
        if not isinstance(raw_line, str):
            invalid.append(str(line_number))
            continue
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        hosts_record = False
        if len(parts) > 1:
            try:
                ipaddress.ip_address(parts[0])
                parts = parts[1:]
                hosts_record = True
            except ValueError:
                pass
        if not parts or (len(parts) != 1 and not hosts_record):
            invalid.append(str(line_number))
            continue
        line_invalid = False
        for raw_domain in parts:
            raw_domain = raw_domain.rstrip(".")
            try:
                domain = raw_domain.encode("idna").decode("ascii").lower()
            except UnicodeError:
                line_invalid = True
                continue
            labels = domain.split(".")
            if len(domain) > 253 or len(labels) < 2 or any(not label_re.fullmatch(label) for label in labels):
                line_invalid = True
                continue
            if domain in seen:
                duplicates += 1
                continue
            seen.add(domain)
            domains.append(domain)
            if len(domains) > 20_000:
                raise ValueError("域名清单超过 20000 条。")
        if line_invalid:
            invalid.append(str(line_number))
    return domains, invalid, duplicates


def normalize_blocklist(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("威胁域名库配置项必须是 JSON 对象。")
    name = str(payload.get("name", "")).strip()
    if not name or len(name) > 64:
        raise ValueError("域名库名称不能为空，且最多 64 个字符。")
    match_mode = str(payload.get("match_mode", "suffix")).strip()
    if match_mode not in {"exact", "suffix"}:
        raise ValueError("匹配范围必须是 exact 或 suffix。")
    raw_networks = payload.get("client_networks", ["0.0.0.0/0", "::/0"])
    if isinstance(raw_networks, str):
        raw_networks = raw_networks.split(",")
    if not isinstance(raw_networks, list) or not raw_networks or len(raw_networks) > 32:
        raise ValueError("客户端网段须为 1 至 32 个 IPv4/IPv6 CIDR。")
    networks = []
    for raw_network in raw_networks:
        try:
            network = str(ipaddress.ip_network(str(raw_network).strip(), strict=False))
        except ValueError:
            raise ValueError("客户端网段请使用有效的 IPv4 或 IPv6 CIDR。")
        if network not in networks:
            networks.append(network)
    try:
        priority = int(payload.get("priority", 500))
    except (TypeError, ValueError):
        raise ValueError("域名库优先级必须是整数。")
    if priority < 0 or priority > 10000:
        raise ValueError("域名库优先级须在 0 至 10000 之间。")
    status = str(payload.get("status", "启用"))
    if status not in {"启用", "停用"}:
        raise ValueError("域名库状态只能为启用或停用。")
    domains, invalid, _duplicates = normalize_blocklist_domains(payload.get("domains", []))
    if invalid:
        raise ValueError(f"域名清单包含无效行：{', '.join(invalid[:10])}。请先修正预览中的错误。")
    if not domains:
        raise ValueError("域名清单没有有效域名。")
    return {
        "name": name, "match_mode": match_mode, "client_networks": networks,
        "priority": priority, "domains": domains, "status": status,
        "created_at": str(payload.get("created_at") or now_text())[:64],
        "updated_at": str(payload.get("updated_at") or now_text())[:64],
    }


def capture_config(db: sqlite3.Connection) -> dict:
    policies = []
    for row in db.execute("SELECT * FROM policies ORDER BY id"):
        policy = dict(row)
        policy["schedule"] = json.loads(policy.pop("schedule_json") or "null")
        policies.append(policy)
    upstreams = []
    for row in db.execute("SELECT * FROM upstream_groups ORDER BY name"):
        upstreams.append({
            "name": row["name"],
            "servers": json.loads(row["servers_json"]),
            "transport": row["transport"],
            "tls_server_name": row["tls_server_name"],
            "source_address": row["source_address"],
            "egress_line": row["egress_line"],
            "trust_dnssec_ad": bool(row["trust_dnssec_ad"]),
            "selection_mode": row["selection_mode"],
            "is_default": bool(row["is_default"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        })
    zones = []
    for row in db.execute("SELECT * FROM zones ORDER BY name"):
        zones.append({
            "id": row["id"],
            "name": row["name"],
            "serial": row["serial"],
            "mname": row["mname"],
            "rname": row["rname"],
            "default_ttl": row["default_ttl"],
            "soa_refresh": row["soa_refresh"],
            "soa_retry": row["soa_retry"],
            "soa_expire": row["soa_expire"],
            "transfer_allow_cidrs": row["transfer_allow_cidrs"],
            "transfer_tsig_key_name": row["transfer_tsig_key_name"],
            "transfer_tsig_secret": row["transfer_tsig_secret"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "records": [dict(record) for record in db.execute("SELECT id,owner,type,value,ttl FROM zone_records WHERE zone_id=? ORDER BY owner,type,value", (row["id"],))],
        })
    blocklists = [
        {"name": row["name"], "match_mode": row["match_mode"], "client_networks": json.loads(row["client_networks_json"]), "priority": row["priority"], "domains": json.loads(row["domains_json"]), "status": row["status"], "created_at": row["created_at"], "updated_at": row["updated_at"]}
        for row in db.execute("SELECT * FROM domain_blocklists ORDER BY name")
    ]
    upstream_lines = {group["name"]: group["egress_line"] for group in upstreams if group["egress_line"]}
    for policy in policies:
        if policy["action_type"] == "forward" and policy["target"] in upstream_lines:
            policy["line"] = upstream_lines[policy["target"]]
    return {"schema_version": "dns-local-config/v1", "policies": policies, "upstream_groups": upstreams, "zones": zones, "domain_blocklists": blocklists}


def save_revision(db: sqlite3.Connection, kind: str, stamp: str) -> None:
    db.execute(
        "INSERT INTO revisions(config_json,created_at,kind) VALUES(?,?,?)",
        (json.dumps(capture_config(db), ensure_ascii=False), stamp, kind),
    )


def normalize_config(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("配置内容必须是 JSON 对象。")
    if payload.get("schema_version") != "dns-local-config/v1":
        raise ValueError("配置版本不受支持；需要 dns-local-config/v1。")
    raw_policies = payload.get("policies")
    raw_upstreams = payload.get("upstream_groups")
    raw_zones = payload.get("zones", [])
    raw_blocklists = payload.get("domain_blocklists", [])
    if not isinstance(raw_policies, list) or len(raw_policies) > 5000:
        raise ValueError("策略清单格式不正确或超过 5000 条。")
    if not isinstance(raw_upstreams, list) or len(raw_upstreams) > 256:
        raise ValueError("上游组清单格式不正确或超过 256 组。")
    if not isinstance(raw_zones, list) or len(raw_zones) > 1000:
        raise ValueError("权威区域清单格式不正确或超过 1000 个区域。")
    if not isinstance(raw_blocklists, list) or len(raw_blocklists) > 100:
        raise ValueError("威胁域名库清单格式不正确或超过 100 个来源。")
    policies = []
    policy_names = set()
    policy_ids = set()
    allowed_statuses = {"待发布", "启用", "停用", "待复核"}
    for item in raw_policies:
        if not isinstance(item, dict):
            raise ValueError("策略配置项必须是 JSON 对象。")
        policy = normalize_policy(item)
        if policy["name"] in policy_names:
            raise ValueError("配置中存在重复的策略名称。")
        policy_names.add(policy["name"])
        status = str(item.get("status", "待发布"))
        if status not in allowed_statuses:
            raise ValueError(f"策略「{policy['name']}」的状态不受支持。")
        raw_id = item.get("id")
        if raw_id is not None:
            if isinstance(raw_id, bool):
                raise ValueError("策略 ID 必须是正整数。")
            try:
                policy_id = int(raw_id)
            except (TypeError, ValueError):
                raise ValueError("策略 ID 必须是正整数。")
            if policy_id < 1 or policy_id in policy_ids:
                raise ValueError("策略 ID 必须是唯一正整数。")
            policy_ids.add(policy_id)
        else:
            policy_id = None
        policies.append({**policy, "id": policy_id, "status": status, "created_at": str(item.get("created_at") or now_text())[:64]})
    upstreams = []
    upstream_names = set()
    upstream_lines = {}
    defaults = 0
    for item in raw_upstreams:
        if not isinstance(item, dict):
            raise ValueError("上游组配置项必须是 JSON 对象。")
        upstream = normalize_upstream(item)
        if upstream["name"] in upstream_names:
            raise ValueError("配置中存在重复的上游组名称。")
        upstream_names.add(upstream["name"])
        upstream_lines[upstream["name"]] = upstream["egress_line"]
        defaults += int(upstream["is_default"])
        upstreams.append({
            **upstream,
            "created_at": str(item.get("created_at") or now_text())[:64],
            "updated_at": str(item.get("updated_at") or now_text())[:64],
        })
    if defaults > 1:
        raise ValueError("只能有一个默认上游组。")
    for policy in policies:
        if policy["action_type"] == "forward":
            if policy["target"] not in upstream_names:
                raise ValueError(f"策略「{policy['name']}」引用的上游组不存在。")
            if upstream_lines[policy["target"]]:
                policy["line"] = upstream_lines[policy["target"]]
    zones = []
    zone_names = set()
    zone_ids = set()
    zone_record_ids = set()
    record_total = 0
    for item in raw_zones:
        if not isinstance(item, dict):
            raise ValueError("权威区域配置项必须是 JSON 对象。")
        zone = normalize_zone(item)
        if zone["name"] in zone_names:
            raise ValueError("配置中存在重复的权威区域名称。")
        zone_names.add(zone["name"])
        if zone["id"] is not None:
            if zone["id"] in zone_ids:
                raise ValueError("权威区域 ID 必须唯一。")
            zone_ids.add(zone["id"])
        for record in zone["records"]:
            if record["id"] is not None:
                if record["id"] in zone_record_ids:
                    raise ValueError("权威记录 ID 必须唯一。")
                zone_record_ids.add(record["id"])
        record_total += len(zone["records"])
        zones.append(zone)
    tsig_keys = {}
    for zone in zones:
        key_name = zone["transfer_tsig_key_name"]
        secret = zone["transfer_tsig_secret"]
        if key_name and key_name in tsig_keys and tsig_keys[key_name] != secret:
            raise ValueError(f"配置中 TSIG key「{key_name}」重复且共享密钥不一致。")
        if key_name:
            tsig_keys[key_name] = secret
    if record_total > 10000:
        raise ValueError("权威记录总数超过 10000 条。")
    blocklists = []
    blocklist_names = set()
    blocklist_domain_total = 0
    for item in raw_blocklists:
        blocklist = normalize_blocklist(item)
        if blocklist["name"] in blocklist_names:
            raise ValueError("配置中存在重复的威胁域名库名称。")
        blocklist_names.add(blocklist["name"])
        blocklist_domain_total += len(blocklist["domains"])
        if blocklist_domain_total > 50_000:
            raise ValueError("所有威胁域名库合计不得超过 50000 个域名。")
        blocklists.append(blocklist)
    return {"schema_version": "dns-local-config/v1", "policies": policies, "upstream_groups": upstreams, "zones": zones, "domain_blocklists": blocklists}


def restore_config(db: sqlite3.Connection, config: dict) -> None:
    db.execute("DELETE FROM zone_history")
    db.execute("DELETE FROM zone_records")
    db.execute("DELETE FROM zones")
    db.execute("DELETE FROM policies")
    db.execute("DELETE FROM upstream_groups")
    db.execute("DELETE FROM domain_blocklists")
    for group in config["upstream_groups"]:
        db.execute(
            "INSERT INTO upstream_groups(name,servers_json,transport,tls_server_name,source_address,egress_line,trust_dnssec_ad,selection_mode,is_default,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (group["name"], json.dumps(group["servers"]), group["transport"], group["tls_server_name"], group["source_address"], group["egress_line"], int(group["trust_dnssec_ad"]), group["selection_mode"], int(group["is_default"]), group["created_at"], group["updated_at"]),
        )
    for blocklist in config.get("domain_blocklists", []):
        db.execute(
            "INSERT INTO domain_blocklists(name,match_mode,client_networks_json,priority,domains_json,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (blocklist["name"], blocklist["match_mode"], json.dumps(blocklist["client_networks"]), blocklist["priority"], json.dumps(blocklist["domains"]), blocklist["status"], blocklist["created_at"], blocklist["updated_at"]),
        )
    for policy in config["policies"]:
        values = (policy["name"], policy["domain"], policy["network"], policy["line"], policy["priority"], policy["action_type"], policy["target"], policy["ttl"], policy["probe_port"], policy["probe_interval"], policy["probe_type"], policy["probe_path"], json.dumps(policy["schedule"], ensure_ascii=False) if policy["schedule"] else "", policy["expires_on"], policy["status"], policy["created_at"])
        if policy["id"] is None:
            db.execute("INSERT INTO policies(name,domain,network,line,priority,action_type,target,ttl,probe_port,probe_interval,probe_type,probe_path,schedule_json,expires_on,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
        else:
            db.execute("INSERT INTO policies(id,name,domain,network,line,priority,action_type,target,ttl,probe_port,probe_interval,probe_type,probe_path,schedule_json,expires_on,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (policy["id"], *values))
    for zone in config["zones"]:
        values = (zone["name"], zone["serial"], zone["mname"], zone["rname"], zone["default_ttl"], zone["soa_refresh"], zone["soa_retry"], zone["soa_expire"], zone["transfer_allow_cidrs"], zone["transfer_tsig_key_name"], zone["transfer_tsig_secret"], zone["status"], zone["created_at"], zone["updated_at"])
        if zone["id"] is None:
            cursor = db.execute("INSERT INTO zones(name,serial,mname,rname,default_ttl,soa_refresh,soa_retry,soa_expire,transfer_allow_cidrs,transfer_tsig_key_name,transfer_tsig_secret,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
        else:
            cursor = db.execute("INSERT INTO zones(id,name,serial,mname,rname,default_ttl,soa_refresh,soa_retry,soa_expire,transfer_allow_cidrs,transfer_tsig_key_name,transfer_tsig_secret,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (zone["id"], *values))
        for record in zone["records"]:
            record_values = (cursor.lastrowid, record["owner"], record["type"], record["value"], record["ttl"])
            if record["id"] is None:
                db.execute("INSERT INTO zone_records(zone_id,owner,type,value,ttl) VALUES(?,?,?,?,?)", record_values)
            else:
                db.execute("INSERT INTO zone_records(id,zone_id,owner,type,value,ttl) VALUES(?,?,?,?,?,?)", (record["id"], *record_values))
        record_zone_snapshot(db, int(cursor.lastrowid))


def policy_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "domain": row["domain"],
        "match": row["network"],
        "network": row["network"],
        "line": row["line"],
        "priority": row["priority"],
        "action_type": row["action_type"],
        "target": row["target"],
        "ttl": f'{row["ttl"]}s',
        "ttl_seconds": row["ttl"],
        "probe_port": row["probe_port"],
        "probe_interval": row["probe_interval"],
        "probe_type": row["probe_type"],
        "probe_path": row["probe_path"],
        "schedule": json.loads(row["schedule_json"] or "null"),
        "expires_on": row["expires_on"],
        "expired": bool(row["expires_on"] and row["expires_on"] < datetime.now().astimezone().date().isoformat()),
        "status": row["status"],
        "created_at": row["created_at"],
    }


def zone_dict(db: sqlite3.Connection, row: sqlite3.Row) -> dict:
    records = []
    for record in db.execute("SELECT * FROM zone_records WHERE zone_id=? ORDER BY owner,type,value", (row["id"],)):
        owner = record["owner"].rstrip(".")
        owner_label = "@" if owner == row["name"] else owner[:-(len(row["name"]) + 1)].rstrip(".")
        records.append({**dict(record), "owner_label": owner_label})
    return {
        "id": row["id"], "name": row["name"], "serial": row["serial"],
        "mname": row["mname"], "rname": row["rname"],
        "default_ttl": row["default_ttl"], "soa_refresh": row["soa_refresh"],
        "soa_retry": row["soa_retry"], "soa_expire": row["soa_expire"],
        "transfer_allow_cidrs": row["transfer_allow_cidrs"],
        "transfer_tsig_key_name": row["transfer_tsig_key_name"], "transfer_tsig_configured": bool(row["transfer_tsig_secret"]),
        "status": row["status"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
        "record_count": len(records), "records": records,
    }


def read_state() -> dict:
    if RUNTIME:
        RUNTIME.flush_logs()
    with connect() as db:
        policies = [policy_dict(row) for row in db.execute("SELECT * FROM policies ORDER BY id DESC")]
        events = [
            {"text": row["message"], "time": row["created_at"], "actor": row["actor"]}
            for row in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 50")
        ]
        revision = db.execute("SELECT COUNT(*) FROM revisions").fetchone()[0]
        revisions = []
        for row in db.execute("SELECT id,kind,created_at,config_json FROM revisions ORDER BY id DESC"):
            try:
                supported = json.loads(row["config_json"]).get("schema_version") == "dns-local-config/v1"
            except (json.JSONDecodeError, AttributeError):
                supported = False
            if supported:
                revisions.append({"id": row["id"], "kind": row["kind"], "created_at": row["created_at"]})
                if len(revisions) == 20:
                    break
        upstreams = [
            {"name": row["name"], "servers": json.loads(row["servers_json"]), "transport": row["transport"], "tls_server_name": row["tls_server_name"], "source_address": row["source_address"], "egress_line": row["egress_line"], "trust_dnssec_ad": bool(row["trust_dnssec_ad"]), "selection_mode": row["selection_mode"], "is_default": bool(row["is_default"])}
            for row in db.execute("SELECT * FROM upstream_groups ORDER BY is_default DESC, name")
        ]
        upstream_lines = {group["name"]: group["egress_line"] for group in upstreams if group["egress_line"]}
        for policy in policies:
            if policy["action_type"] == "forward" and policy["target"] in upstream_lines:
                policy["line"] = upstream_lines[policy["target"]]
        zones = [zone_dict(db, row) for row in db.execute("SELECT * FROM zones ORDER BY name")]
        blocklists = [
            {"id": row["id"], "name": row["name"], "match_mode": row["match_mode"], "client_networks": json.loads(row["client_networks_json"]), "priority": row["priority"], "domain_count": len(json.loads(row["domains_json"])), "status": row["status"], "updated_at": row["updated_at"]}
            for row in db.execute("SELECT * FROM domain_blocklists ORDER BY name")
        ]
        logs = [
            [query_log_timestamp(row), row["client_ip"], row["qname"], row["qtype"], row["rcode"], row["target"], f'{row["latency_ms"]:.2f} ms', row["action"]]
            for row in db.execute("SELECT * FROM query_logs ORDER BY id DESC LIMIT 200")
        ]
    dns_runtime = RUNTIME.info() if RUNTIME else {"running": False, "host": DNS_HOST, "port": DNS_PORT, "endpoint": dns_endpoint(), "transports": [], "query_count": 0}
    upstream_stats = RUNTIME.upstream_stats(upstreams) if RUNTIME else []
    return {"policies": policies, "upstreams": upstreams, "upstream_stats": upstream_stats, "zones": zones, "blocklists": blocklists, "logs": logs, "events": events, "revision": revision, "revisions": revisions, "version": VERSION, "mode": "local-mvp", "dns_runtime": dns_runtime}


def read_live_state() -> dict:
    with connect() as db:
        logs = [
            [query_log_timestamp(row), row["client_ip"], row["qname"], row["qtype"], row["rcode"], row["target"], f'{row["latency_ms"]:.2f} ms', row["action"]]
            for row in db.execute("SELECT * FROM query_logs ORDER BY id DESC LIMIT 5")
        ]
    dns_runtime = RUNTIME.info() if RUNTIME else {"running": False, "host": DNS_HOST, "port": DNS_PORT, "endpoint": dns_endpoint(), "transports": [], "query_count": 0}
    upstream_stats = RUNTIME.upstream_stats() if RUNTIME else []
    return {"logs": logs, "upstream_stats": upstream_stats, "version": VERSION, "dns_runtime": dns_runtime}


def query_analytics(hours: int) -> dict:
    if RUNTIME:
        RUNTIME.flush_logs()
    now = datetime.now().astimezone()
    cutoff = now - timedelta(hours=hours)
    cutoff_epoch = cutoff.timestamp()
    now_epoch = now.timestamp()
    with connect() as db:
        sql = "SELECT client_ip,qname,rcode,action,created_at,created_at_epoch FROM query_logs ORDER BY id DESC"
        params: tuple[object, ...] = ()
        if QUERY_LOG_RETENTION_LIMIT:
            sql += " LIMIT ?"
            params = (QUERY_LOG_RETENTION_LIMIT,)
        else:
            retained_scanned = db.execute("SELECT COUNT(*) FROM query_logs").fetchone()[0]
            sql = (
                "SELECT client_ip,qname,rcode,action,created_at,created_at_epoch FROM query_logs "
                "WHERE (created_at_epoch BETWEEN ? AND ?) OR created_at_epoch=0"
            )
            params = (cutoff_epoch, now_epoch)
        cursor = db.execute(sql, params)
        if QUERY_LOG_RETENTION_LIMIT:
            retained_scanned = 0
        query_count = 0
        blocked_count = 0
        domain_counts: Counter[str] = Counter()
        client_counts: Counter[str] = Counter()
        response_counts: Counter[str] = Counter()
        while rows := cursor.fetchmany(1000):
            if QUERY_LOG_RETENTION_LIMIT:
                retained_scanned += len(rows)
            for row in rows:
                epoch = row["created_at_epoch"]
                if epoch:
                    if not cutoff_epoch <= epoch <= now_epoch:
                        continue
                else:
                    try:
                        created_at = datetime.fromisoformat(row["created_at"])
                    except (TypeError, ValueError):
                        continue
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=now.tzinfo)
                    if not cutoff <= created_at.astimezone(now.tzinfo) <= now:
                        continue
                query_count += 1
                blocked_count += row["action"] in {"策略拦截", "威胁域名拦截", "递归访问控制拒绝"}
                domain_counts[row["qname"]] += 1
                client_counts[row["client_ip"]] += 1
                response_counts[row["rcode"]] += 1
    return {
        "hours": hours,
        "window_start": cutoff.isoformat(timespec="seconds"),
        "window_end": now.isoformat(timespec="seconds"),
        "retained_limit": QUERY_LOG_RETENTION_LIMIT,
        "retained_scanned": retained_scanned,
        "query_count": query_count,
        "blocked_count": blocked_count,
        "domain_count": len(domain_counts),
        "client_count": len(client_counts),
        "top_domains": [{"name": name, "count": count} for name, count in domain_counts.most_common(8)],
        "top_clients": [{"name": name, "count": count} for name, count in client_counts.most_common(8)],
        "response_codes": [{"name": name, "count": count} for name, count in sorted(response_counts.items(), key=lambda item: (-item[1], item[0]))],
    }


def prometheus_metrics() -> str:
    with connect() as db:
        policy_counts = {row["status"]: row["count"] for row in db.execute("SELECT status,COUNT(*) AS count FROM policies GROUP BY status")}
        zone_counts = {row["status"]: row["count"] for row in db.execute("SELECT status,COUNT(*) AS count FROM zones GROUP BY status")}
        upstream_count = db.execute("SELECT COUNT(*) FROM upstream_groups").fetchone()[0]
    runtime = RUNTIME.info() if RUNTIME else {"running": False, "query_count": 0, "target_health": {}, "transports": []}
    upstream_result_counters = RUNTIME.upstream_result_counters() if RUNTIME else {}
    duration_stats = RUNTIME.query_duration_stats() if RUNTIME else {}
    upstream_duration_stats = RUNTIME.upstream_query_duration_stats() if RUNTIME else {}
    handler_duration_stats = RUNTIME.handler_duration_stats() if RUNTIME else {}
    dispatch_wait_stats = RUNTIME.worker_dispatch_wait_stats() if RUNTIME else {}

    def histogram_lines(metric_name: str, stats_by_transport: dict, transports=DNS_QUERY_DURATION_TRANSPORTS) -> list[str]:
        result = []
        for transport in transports:
            stats = stats_by_transport.get(transport, {"buckets": [], "count": 0, "sum": 0.0})
            for bound, count in zip(DNS_QUERY_DURATION_BUCKETS, stats["buckets"]):
                result.append(f'{metric_name}_bucket{{transport="{transport}",le="{bound:g}"}} {count}')
            result.append(f'{metric_name}_bucket{{transport="{transport}",le="+Inf"}} {stats["count"]}')
            result.append(f'{metric_name}_sum{{transport="{transport}"}} {stats["sum"]:.9g}')
            result.append(f'{metric_name}_count{{transport="{transport}"}} {stats["count"]}')
        return result

    def upstream_result_lines(counter_name: str) -> list[str]:
        return [
            f'dns_alternative_upstream_{counter_name}_total{{transport="{transport}"}} {int(upstream_result_counters.get(transport, {}).get(counter_name, 0))}'
            for transport in DNS_UPSTREAM_QUERY_TRANSPORTS
        ]

    duration_lines = histogram_lines("dns_alternative_dns_query_duration_seconds", duration_stats)
    upstream_duration_lines = histogram_lines("dns_alternative_upstream_query_duration_seconds", upstream_duration_stats, DNS_UPSTREAM_QUERY_TRANSPORTS)
    handler_duration_lines = histogram_lines("dns_alternative_dns_handler_duration_seconds", handler_duration_stats)
    dispatch_wait_lines = histogram_lines("dns_alternative_dns_worker_dispatch_wait_seconds", dispatch_wait_stats)
    health = {"healthy": 0, "unhealthy": 0, "unknown": 0}
    for policy in runtime.get("target_health", {}).values():
        for state in health:
            health[state] += len(policy.get(state, []))
    lines = [
        "# HELP dns_alternative_dns_up Whether the DNS runtime is running.",
        "# TYPE dns_alternative_dns_up gauge",
        f'dns_alternative_dns_up {int(bool(runtime.get("running")))}',
        "# HELP dns_alternative_dns_queries_total DNS queries handled since process start.",
        "# TYPE dns_alternative_dns_queries_total counter",
        f'dns_alternative_dns_queries_total {int(runtime.get("query_count", 0))}',
        "# HELP dns_alternative_dns_udp_socket_receive_buffer_requested_bytes Requested UDP socket receive buffer size.",
        "# TYPE dns_alternative_dns_udp_socket_receive_buffer_requested_bytes gauge",
        f'dns_alternative_dns_udp_socket_receive_buffer_requested_bytes {int(runtime.get("udp_receive_buffer_requested_bytes", 0))}',
        "# HELP dns_alternative_dns_udp_socket_receive_buffer_effective_bytes Effective UDP socket receive buffer size reported by the operating system.",
        "# TYPE dns_alternative_dns_udp_socket_receive_buffer_effective_bytes gauge",
        f'dns_alternative_dns_udp_socket_receive_buffer_effective_bytes {int(runtime.get("udp_receive_buffer_effective_bytes", 0))}',
        "# HELP dns_alternative_dns_query_duration_seconds DNS query processing time inside the server.",
        "# TYPE dns_alternative_dns_query_duration_seconds histogram",
        *duration_lines,
        "# HELP dns_alternative_upstream_query_duration_seconds Time spent waiting for each upstream DNS attempt, including failed attempts.",
        "# TYPE dns_alternative_upstream_query_duration_seconds histogram",
        *upstream_duration_lines,
        "# HELP dns_alternative_upstream_attempts_total Upstream DNS attempts since process start, grouped by transport.",
        "# TYPE dns_alternative_upstream_attempts_total counter",
        *upstream_result_lines("attempts"),
        "# HELP dns_alternative_upstream_responses_total Upstream DNS responses since process start, grouped by transport.",
        "# TYPE dns_alternative_upstream_responses_total counter",
        *upstream_result_lines("responses"),
        "# HELP dns_alternative_upstream_transport_errors_total Upstream transport failures since process start, grouped by transport.",
        "# TYPE dns_alternative_upstream_transport_errors_total counter",
        *upstream_result_lines("transport_errors"),
        "# HELP dns_alternative_upstream_servfails_total Upstream SERVFAIL responses since process start, grouped by transport.",
        "# TYPE dns_alternative_upstream_servfails_total counter",
        *upstream_result_lines("servfails"),
        "# HELP dns_alternative_dns_handler_duration_seconds DNS handler time from message receipt to response write.",
        "# TYPE dns_alternative_dns_handler_duration_seconds histogram",
        *handler_duration_lines,
        "# HELP dns_alternative_dns_worker_dispatch_wait_seconds Time from request admission until a worker begins handling it.",
        "# TYPE dns_alternative_dns_worker_dispatch_wait_seconds histogram",
        *dispatch_wait_lines,
        "# HELP dns_alternative_dns_worker_threads Configured DNS request worker threads.",
        "# TYPE dns_alternative_dns_worker_threads gauge",
        *(f'dns_alternative_dns_worker_threads{{transport="{transport}"}} {int(runtime.get(f"{transport}_workers", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_worker_active DNS requests currently being processed.",
        "# TYPE dns_alternative_dns_worker_active gauge",
        *(f'dns_alternative_dns_worker_active{{transport="{transport}"}} {int(runtime.get(f"{transport}_active", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_worker_queue_depth DNS requests waiting for a worker.",
        "# TYPE dns_alternative_dns_worker_queue_depth gauge",
        *(f'dns_alternative_dns_worker_queue_depth{{transport="{transport}"}} {int(runtime.get(f"{transport}_queued", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_worker_queue_capacity Maximum DNS requests waiting for a worker.",
        "# TYPE dns_alternative_dns_worker_queue_capacity gauge",
        *(f'dns_alternative_dns_worker_queue_capacity{{transport="{transport}"}} {int(runtime.get(f"{transport}_queue_capacity", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_connections Current TCP and DoT client connections.",
        "# TYPE dns_alternative_dns_connections gauge",
        *(f'dns_alternative_dns_connections{{transport="{transport}"}} {int(runtime.get(f"{transport}_connections", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_connection_capacity Maximum TCP and DoT client connections.",
        "# TYPE dns_alternative_dns_connection_capacity gauge",
        *(f'dns_alternative_dns_connection_capacity{{transport="{transport}"}} {int(runtime.get(f"{transport}_connection_capacity", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_connections_rejected_total TCP and DoT client connections rejected at the configured limit.",
        "# TYPE dns_alternative_dns_connections_rejected_total counter",
        *(f'dns_alternative_dns_connections_rejected_total{{transport="{transport}"}} {int(runtime.get(f"{transport}_connections_rejected_total", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_worker_backpressure_events_total Requests that waited for a DNS worker slot.",
        "# TYPE dns_alternative_dns_worker_backpressure_events_total counter",
        *(f'dns_alternative_dns_worker_backpressure_events_total{{transport="{transport}"}} {int(runtime.get(f"{transport}_backpressure_events_total", 0))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_worker_backpressure_wait_seconds_total Time requests spent waiting for a DNS worker slot.",
        "# TYPE dns_alternative_dns_worker_backpressure_wait_seconds_total counter",
        *(f'dns_alternative_dns_worker_backpressure_wait_seconds_total{{transport="{transport}"}} {float(runtime.get(f"{transport}_backpressure_wait_seconds_total", 0)):.6f}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_dns_transport_enabled Whether a client DNS transport is enabled.",
        "# TYPE dns_alternative_dns_transport_enabled gauge",
        *(f'dns_alternative_dns_transport_enabled{{transport="{transport}"}} {int(transport in runtime.get("transports", []))}' for transport in ("udp", "tcp", "dot")),
        "# HELP dns_alternative_query_log_queue_depth Number of query logs waiting to be written.",
        "# TYPE dns_alternative_query_log_queue_depth gauge",
        f'dns_alternative_query_log_queue_depth {int(runtime.get("query_log_queue_depth", 0))}',
        "# HELP dns_alternative_query_log_write_errors_total Query log entries that failed to persist since process start.",
        "# TYPE dns_alternative_query_log_write_errors_total counter",
        f'dns_alternative_query_log_write_errors_total {int(runtime.get("query_log_write_errors", 0))}',
        "# HELP dns_alternative_query_log_dropped_total Query log entries skipped because the bounded writer queue was full.",
        "# TYPE dns_alternative_query_log_dropped_total counter",
        f'dns_alternative_query_log_dropped_total {int(runtime.get("query_log_dropped", 0))}',
        "# HELP dns_alternative_cache_hits_total Upstream response cache hits since process start.",
        "# TYPE dns_alternative_cache_hits_total counter",
        f'dns_alternative_cache_hits_total {int(runtime.get("cache_hits", 0))}',
        "# HELP dns_alternative_cache_misses_total Upstream response cache misses since process start.",
        "# TYPE dns_alternative_cache_misses_total counter",
        f'dns_alternative_cache_misses_total {int(runtime.get("cache_misses", 0))}',
        "# HELP dns_alternative_cache_coalesced_queries_total DNS queries served by an in-flight response for the same cache key.",
        "# TYPE dns_alternative_cache_coalesced_queries_total counter",
        f'dns_alternative_cache_coalesced_queries_total {int(runtime.get("cache_coalesced_queries", 0))}',
        "# HELP dns_alternative_cache_entries Current positive upstream response cache entries.",
        "# TYPE dns_alternative_cache_entries gauge",
        f'dns_alternative_cache_entries {int(runtime.get("cache_entries", 0))}',
        "# HELP dns_alternative_policy_count Policies by lifecycle status.",
        "# TYPE dns_alternative_policy_count gauge",
    ]
    for status, label in (("启用", "enabled"), ("待发布", "pending"), ("停用", "disabled"), ("待复核", "review")):
        lines.append(f'dns_alternative_policy_count{{status="{label}"}} {policy_counts.get(status, 0)}')
    lines.extend([
        "# HELP dns_alternative_authoritative_zone_count Authoritative zones by lifecycle status.",
        "# TYPE dns_alternative_authoritative_zone_count gauge",
        f'dns_alternative_authoritative_zone_count{{status="enabled"}} {zone_counts.get("启用", 0)}',
        f'dns_alternative_authoritative_zone_count{{status="disabled"}} {zone_counts.get("停用", 0)}',
        "# HELP dns_alternative_upstream_group_count Configured upstream groups.",
        "# TYPE dns_alternative_upstream_group_count gauge",
        f"dns_alternative_upstream_group_count {upstream_count}",
        "# HELP dns_alternative_pool_targets Monitored A pool targets by health state.",
        "# TYPE dns_alternative_pool_targets gauge",
    ])
    for status, count in health.items():
        lines.append(f'dns_alternative_pool_targets{{state="{status}"}} {count}')
    return "\n".join(lines) + "\n"


def normalize_upstream(payload: dict) -> dict:
    name = str(payload.get("name", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError("上游组名称只能包含字母、数字、点、下划线和连字符。")
    transport = str(payload.get("transport", "udp")).strip().lower()
    if transport not in {"udp", "tls", "doh"}:
        raise ValueError("上游传输方式只支持 UDP/TCP 回退、DNS-over-TLS 或 DNS-over-HTTPS。")
    tls_server_name = str(payload.get("tls_server_name", "")).strip().rstrip(".")
    if transport == "doh" and tls_server_name:
        raise ValueError("DoH 服务器主机名必须包含在 HTTPS 端点 URL 中。")
    if tls_server_name:
        try:
            tls_server_name = str(ipaddress.ip_address(tls_server_name))
        except ValueError:
            try:
                tls_server_name = tls_server_name.encode("idna").decode("ascii").lower()
            except UnicodeError:
                raise ValueError("TLS 证书名称格式不正确。")
            labels = tls_server_name.split(".")
            if len(tls_server_name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
                raise ValueError("TLS 证书名称必须是有效的主机名。")
    source_address = str(payload.get("source_address", "")).strip()
    if source_address:
        if "%" in source_address:
            raise ValueError("上游源地址不能包含 IPv6 接口作用域标识。")
        try:
            source_ip = ipaddress.ip_address(source_address)
        except ValueError:
            raise ValueError("上游源地址必须是有效的 IPv4 或 IPv6 地址。")
        if source_ip.is_unspecified or source_ip.is_multicast:
            raise ValueError("上游源地址不能使用未指定或多播地址。")
        source_address = str(source_ip)
    egress_line = str(payload.get("egress_line", "")).strip()
    if egress_line and egress_line not in ALLOWED_LINES:
        raise ValueError("请选择列表中的出口线路，或留空不标记。")
    raw_servers = payload.get("servers")
    if not isinstance(raw_servers, list) or not 1 <= len(raw_servers) <= 8:
        raise ValueError("每个上游组需要配置 1 至 8 个 DNS 服务器或 HTTPS 端点。")
    servers = []
    default_port = {"udp": 53, "tls": 853, "doh": 443}[transport]
    for raw in raw_servers:
        if transport == "doh":
            endpoint = str(raw.get("address", "") if isinstance(raw, dict) else raw).strip()
            bootstrap_address = str(raw.get("bootstrap_address", "")).strip() if isinstance(raw, dict) else ""
            if any(ord(char) < 33 for char in endpoint):
                raise ValueError("DoH 端点 URL 不能包含空白或控制字符。")
            try:
                parsed = urlsplit(endpoint)
                host = parsed.hostname or ""
                port = parsed.port if parsed.port is not None else default_port
            except ValueError:
                raise ValueError("DoH 端点必须是有效的 HTTPS URL。")
            if parsed.scheme.lower() != "https" or not parsed.netloc or not host or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
                raise ValueError("DoH 端点必须是无凭据、无查询参数的 HTTPS URL。")
            if "%" in host:
                raise ValueError("DoH 端点主机名不能包含接口作用域标识。")
            if isinstance(raw, dict) and raw.get("port") not in (None, "", port):
                try:
                    if int(raw["port"]) != port:
                        raise ValueError("DoH 自定义端口请直接写在 HTTPS URL 中。")
                except (TypeError, ValueError):
                    raise ValueError("DoH 自定义端口请直接写在 HTTPS URL 中。")
            try:
                normalized_host = str(ipaddress.ip_address(host))
            except ValueError:
                try:
                    normalized_host = host.encode("idna").decode("ascii").lower().rstrip(".")
                except UnicodeError:
                    raise ValueError("DoH 端点主机名格式不正确。")
                labels = normalized_host.split(".")
                if len(normalized_host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
                    raise ValueError("DoH 端点主机名必须是有效的主机名。")
            if port < 1 or port > 65535:
                raise ValueError("DoH 端点端口必须为 1 至 65535。")
            netloc_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
            netloc = netloc_host if port == 443 else f"{netloc_host}:{port}"
            server = {"address": urlunsplit(("https", netloc, parsed.path or "/dns-query", "", "")), "port": port}
            if bootstrap_address:
                if "%" in bootstrap_address:
                    raise ValueError("DoH 引导地址不能包含接口作用域标识。")
                try:
                    server["bootstrap_address"] = str(ipaddress.ip_address(bootstrap_address))
                except ValueError:
                    raise ValueError("DoH 引导地址必须是有效的 IPv4 或 IPv6 地址。")
            try:
                endpoint_ip = ipaddress.ip_address(normalized_host)
            except ValueError:
                endpoint_ip = None
            if source_address and endpoint_ip and endpoint_ip.version != source_ip.version:
                raise ValueError("上游源地址与 DoH 端点 IP 必须使用相同的地址族。")
            if source_address and server.get("bootstrap_address") and ipaddress.ip_address(server["bootstrap_address"]).version != source_ip.version:
                raise ValueError("上游源地址与 DoH 引导 IP 必须使用相同的地址族。")
            if server not in servers:
                servers.append(server)
            continue
        if isinstance(raw, str):
            server_text = raw.strip()
            if server_text.startswith("["):
                match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", server_text)
                if not match:
                    raise ValueError("IPv6 上游地址请使用 [2001:db8::53]:5353 格式。")
                host, port_text = match.groups()
                port = int(port_text) if port_text else default_port
            else:
                try:
                    host = str(ipaddress.ip_address(server_text))
                    port = default_port
                except ValueError:
                    if server_text.count(":") != 1:
                        raise ValueError("上游 DNS 地址必须是 IPv4/IPv6 地址；IPv6 自定义端口请用方括号。")
                    host, _, port_text = server_text.partition(":")
                    try:
                        port = int(port_text)
                    except ValueError:
                        raise ValueError("上游 DNS 端口必须是整数。")
        elif isinstance(raw, dict):
            host = str(raw.get("address", "")).strip()
            try:
                port = int(raw.get("port", default_port))
            except (TypeError, ValueError):
                raise ValueError("上游 DNS 端口必须是整数。")
        else:
            raise ValueError("上游 DNS 服务器格式不正确。")
        if "%" in host:
            raise ValueError("上游 DNS 地址不能包含接口作用域标识。")
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            raise ValueError("上游 DNS 地址必须是有效的 IPv4 或 IPv6 地址。")
        if source_address and ipaddress.ip_address(host).version != source_ip.version:
            raise ValueError("上游源地址与 DNS 服务器 IP 必须使用相同的地址族。")
        if port < 1 or port > 65535:
            raise ValueError("上游 DNS 端口必须为 1 至 65535。")
        server = {"address": host, "port": port}
        if server not in servers:
            servers.append(server)
    is_default = payload.get("is_default", False)
    if not isinstance(is_default, bool):
        raise ValueError("默认上游标记必须是布尔值。")
    trust_dnssec_ad = payload.get("trust_dnssec_ad", False)
    if not isinstance(trust_dnssec_ad, bool):
        raise ValueError("DNSSEC AD 信任标记必须是布尔值。")
    if trust_dnssec_ad and transport not in {"tls", "doh"}:
        raise ValueError("仅可信任经过证书校验的 DNS-over-TLS 或 DNS-over-HTTPS 上游返回的 DNSSEC AD 标记。")
    selection_mode = str(payload.get("selection_mode", "latency")).strip().lower()
    if selection_mode not in {"latency", "priority"}:
        raise ValueError("上游选择方式只能是延迟优先或按配置顺序。")
    return {"name": name, "servers": servers, "transport": transport, "tls_server_name": tls_server_name, "source_address": source_address, "egress_line": egress_line, "trust_dnssec_ad": trust_dnssec_ad, "selection_mode": selection_mode, "is_default": is_default}


def normalize_policy(payload: dict) -> dict:
    name = str(payload.get("name", "")).strip()
    domain = str(payload.get("domain", "")).strip().lower()
    network = str(payload.get("network", "")).strip()
    line = str(payload.get("line", "")).strip()
    try:
        priority = int(payload.get("priority", 100))
    except (TypeError, ValueError):
        raise ValueError("优先级必须是整数。")
    action_type = str(payload.get("action_type", "answer")).strip()
    target = str(payload.get("target", "")).strip()
    try:
        ttl = int(payload.get("ttl", 0))
    except (TypeError, ValueError):
        raise ValueError("TTL 必须是整数。")
    try:
        probe_port = int(payload.get("probe_port", 0))
        probe_interval = int(payload.get("probe_interval", 15))
    except (TypeError, ValueError):
        raise ValueError("TCP 健康检查端口和间隔必须是整数。")
    probe_type = str(payload.get("probe_type", "tcp")).strip().lower()
    probe_path = str(payload.get("probe_path", "/")).strip()
    schedule = normalize_policy_schedule(payload.get("schedule"))
    expires_on = str(payload.get("expires_on") or "").strip()
    if expires_on:
        try:
            parsed_expiry = date.fromisoformat(expires_on)
        except ValueError:
            raise ValueError("策略到期日必须使用 YYYY-MM-DD 格式。")
        if parsed_expiry.isoformat() != expires_on:
            raise ValueError("策略到期日必须使用 YYYY-MM-DD 格式。")

    if not name or len(name) > 48:
        raise ValueError("策略名称不能为空，且最多 48 个字符。")
    if len(domain) > 253:
        raise ValueError("域名长度超限。")
    wildcard = domain.startswith("*.")
    raw_domain = domain[2:] if wildcard else domain
    try:
        ascii_domain = raw_domain.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("域名格式不正确。")
    labels = ascii_domain.split(".")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if len(labels) < 2 or any(not label_re.fullmatch(label) for label in labels):
        raise ValueError("域名格式不正确，请填写完整域名或通配后缀。")
    domain = ("*." if wildcard else "") + ascii_domain
    try:
        parsed_network = ipaddress.ip_network(network, strict=False)
    except ValueError:
        raise ValueError("网段请使用有效的 IPv4 或 IPv6 CIDR 格式。")
    network = str(parsed_network)
    if action_type == "answer":
        try:
            target = str(ipaddress.IPv4Address(target))
        except ValueError:
            raise ValueError("A 记录返回地址必须是有效的 IPv4。")
    elif action_type == "answer_aaaa":
        try:
            parsed_target = ipaddress.IPv6Address(target)
        except ValueError:
            raise ValueError("AAAA 记录返回地址必须是有效的 IPv6。")
        if parsed_target.scope_id is not None:
            raise ValueError("AAAA 记录不能使用带接口范围的 IPv6 地址。")
        target = str(parsed_target)
    elif action_type == "answer_pool":
        raw_addresses = [value for value in re.split(r"[,;\s]+", target) if value]
        if len(raw_addresses) < 2 or len(raw_addresses) > 16:
            raise ValueError("A/AAAA 轮询策略需要 2 至 16 个地址。")
        try:
            parsed_addresses = [ipaddress.ip_address(value) for value in raw_addresses]
        except ValueError as exc:
            raise ValueError("轮询策略中的每个目标都必须是有效的 IPv4 或 IPv6 地址。") from exc
        if len({address.version for address in parsed_addresses}) != 1:
            raise ValueError("同一轮询策略不能混用 IPv4 和 IPv6 地址。")
        if any(isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None for address in parsed_addresses):
            raise ValueError("AAAA 轮询地址不能使用带接口范围的 IPv6 地址。")
        addresses = [str(address) for address in parsed_addresses]
        if len(set(addresses)) != len(addresses):
            raise ValueError("轮询策略不能包含重复地址。")
        target = ",".join(addresses)
    elif action_type == "forward":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", target):
            raise ValueError("上游组名称只能包含字母、数字、点、下划线和连字符。")
    elif action_type == "block_nxdomain":
        target = "NXDOMAIN"
    elif action_type == "block_refused":
        target = "REFUSED"
    else:
        raise ValueError("请选择支持的策略动作。")
    if probe_port < 0 or probe_port > 65535:
        raise ValueError("TCP 健康检查端口必须为 0 至 65535；0 表示关闭。")
    if action_type != "answer_pool" and probe_port:
        raise ValueError("TCP 健康检查仅适用于 A/AAAA 多地址轮询策略。")
    if probe_type not in {"tcp", "http"}:
        raise ValueError("健康检查类型仅支持 TCP 或 HTTP。")
    if probe_type == "http" and probe_port:
        if not probe_path.startswith("/") or len(probe_path) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in probe_path) or "#" in probe_path:
            raise ValueError("HTTP 健康检查路径必须以 / 开头，且不能包含控制字符或片段标记。")
    else:
        probe_type, probe_path = "tcp", "/"
    if probe_interval < 5 or probe_interval > 300:
        raise ValueError("TCP 健康检查间隔必须为 5 至 300 秒。")
    if line not in ALLOWED_LINES:
        raise ValueError("请选择列表中的出口线路。")
    if priority < 0 or priority > 10000:
        raise ValueError("优先级必须为 0 至 10000；数值越大越优先。")
    if ttl < 1 or ttl > 86400:
        raise ValueError("TTL 必须为 1 至 86400 秒。")
    return {"name": name, "domain": domain, "network": network, "line": line, "priority": priority, "action_type": action_type, "target": target, "ttl": ttl, "probe_port": probe_port, "probe_interval": probe_interval, "probe_type": probe_type, "probe_path": probe_path, "schedule": schedule, "expires_on": expires_on}


def normalize_policy_schedule(value: object) -> dict | None:
    if value is None or value == "":
        return None
    if not isinstance(value, dict) or set(value) != {"weekdays", "start", "end"}:
        raise ValueError("策略时间表需包含 weekdays、start 和 end 字段。")
    weekdays = value["weekdays"]
    start = value["start"]
    end = value["end"]
    if not isinstance(weekdays, list) or not weekdays or any(isinstance(day, bool) or not isinstance(day, int) or day < 1 or day > 7 for day in weekdays):
        raise ValueError("生效星期需至少选择一天，使用 1 至 7 表示周一至周日。")
    if len(set(weekdays)) != len(weekdays):
        raise ValueError("生效星期不能重复。")
    time_pattern = re.compile(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    if not isinstance(start, str) or not isinstance(end, str) or not time_pattern.fullmatch(start) or not time_pattern.fullmatch(end):
        raise ValueError("策略开始和结束时间需使用 24 小时制 HH:MM。")
    if start == end:
        raise ValueError("策略开始和结束时间不能相同；留空时间可设置为全天生效。")
    return {"weekdays": sorted(weekdays), "start": start, "end": end}


def normalize_zone_name(value: str) -> str:
    raw = str(value).strip().rstrip(".")
    if not raw or len(raw) > 253:
        raise ValueError("区域名称不能为空，且最多 253 个字符。")
    try:
        name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("区域名称格式不正确。")
    labels = name.split(".")
    if len(name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("区域名称必须由有效的 DNS 域名标签组成。")
    return name


def normalize_dns_hostname(value: str) -> str:
    raw = str(value).strip().rstrip(".")
    try:
        name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("SOA 主名称服务器或负责人名称格式不正确。")
    labels = name.split(".")
    if not name or len(name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("SOA 主名称服务器和负责人必须填写有效的绝对 DNS 名称。")
    return name + "."


def normalize_zone_record(payload: dict, zone_name: str) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("权威记录必须是 JSON 对象。")
    raw_owner = str(payload.get("owner", "@")).strip()
    if not raw_owner or raw_owner == "@":
        owner = zone_name
    else:
        absolute = raw_owner.endswith(".")
        owner_text = raw_owner.rstrip(".")
        try:
            owner_text = owner_text.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("记录名称格式不正确。")
        if not absolute and owner_text != zone_name and not owner_text.endswith("." + zone_name):
            owner_text += "." + zone_name
        labels = owner_text.split(".")
        valid_label = re.compile(r"^(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?|_[a-z0-9_-]{0,62})$")
        if len(owner_text) > 253 or any(
            not (label == "*" and index == 0) and not valid_label.fullmatch(label)
            for index, label in enumerate(labels)
        ):
            raise ValueError("记录名称必须是有效的 DNS 名称或区域内相对名称。")
        if owner_text != zone_name and not owner_text.endswith("." + zone_name):
            raise ValueError("记录名称必须位于当前区域内。")
        owner = owner_text

    record_type = str(payload.get("type", "")).strip().upper()
    if record_type not in ZONE_RECORD_TYPES:
        raise ValueError("当前支持 A、AAAA、CAA、CNAME、DNAME、HTTPS、MX、NS、PTR、SRV、SVCB 和 TXT 记录。")
    value = str(payload.get("value", "")).strip()
    try:
        ttl = int(payload.get("ttl", 300))
    except (TypeError, ValueError):
        raise ValueError("记录 TTL 必须是整数。")
    if not value or len(value) > 4096:
        raise ValueError("记录值不能为空，且最多 4096 个字符。")
    if ttl < 1 or ttl > 86400:
        raise ValueError("记录 TTL 必须为 1 至 86400 秒。")
    try:
        origin = dns.name.from_text(zone_name + ".")
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.from_text(record_type),
            value,
            origin=origin,
        )
        value = rdata.to_text(origin=origin, relativize=False)
    except (dns.exception.DNSException, ValueError, TypeError):
        raise ValueError(f"{record_type} 记录值格式不正确。")
    return {"owner": owner + ".", "type": record_type, "value": value, "ttl": ttl}


def validate_zone_record_set(zone_name: str, records: list[dict]) -> None:
    apex = zone_name + "."
    owners: dict[str, set[str]] = {}
    identities = set()
    dname_owners = set()
    for record in records:
        owner = record["owner"]
        record_type = record["type"]
        owner_types = owners.setdefault(owner, set())
        if (record_type == "CNAME" and (owner_types or owner == apex)) or "CNAME" in owner_types:
            raise ValueError(f"区域「{zone_name}」的 CNAME 记录不能与其他记录共存，也不能放在区域顶点。")
        if record_type == "DNAME":
            if owner.startswith("*."):
                raise ValueError(f"区域「{zone_name}」不支持通配符 DNAME，以避免未定义的匹配行为。")
            if "DNAME" in owner_types or "CNAME" in owner_types:
                raise ValueError(f"区域「{zone_name}」的同一名称只能有一条 DNAME，且不能与 CNAME 共存。")
            if "NS" in owner_types and owner != apex:
                raise ValueError(f"区域「{zone_name}」的非顶点 DNAME 不能与 NS 委派记录共存。")
            dname_owners.add(owner)
        elif record_type == "NS" and "DNAME" in owner_types and owner != apex:
            raise ValueError(f"区域「{zone_name}」的非顶点 DNAME 不能与 NS 委派记录共存。")
        identity = (owner, record_type, record["value"])
        if identity in identities:
            raise ValueError(f"区域「{zone_name}」存在重复记录。")
        identities.add(identity)
        owner_types.add(record_type)

    for owner in owners:
        current = owner.rstrip(".")
        while current != zone_name:
            current = current.split(".", 1)[1]
            if current + "." in dname_owners:
                raise ValueError(f"区域「{zone_name}」的 DNAME 名称下不能再配置子域记录。")


def normalize_zone(payload: dict) -> dict:
    name = normalize_zone_name(payload.get("name", ""))
    raw_zone_id = payload.get("id")
    if isinstance(raw_zone_id, bool):
        raise ValueError("区域 ID 必须是正整数。")
    try:
        zone_id = int(raw_zone_id) if raw_zone_id is not None else None
    except (TypeError, ValueError):
        raise ValueError("区域 ID 必须是正整数。")
    if zone_id is not None and zone_id < 1:
        raise ValueError("区域 ID 必须是正整数。")
    mname = normalize_dns_hostname(payload.get("mname") or f"ns1.{name}.")
    rname = normalize_dns_hostname(payload.get("rname") or f"hostmaster.{name}.")
    transfer_allow_cidrs = normalize_transfer_allow_cidrs(payload.get("transfer_allow_cidrs", ""))
    transfer_tsig_key_name, transfer_tsig_secret = normalize_transfer_tsig(payload.get("transfer_tsig_key_name", ""), payload.get("transfer_tsig_secret", ""))
    raw_records = payload.get("records", [])
    if not isinstance(raw_records, list) or len(raw_records) > 5000:
        raise ValueError(f"区域「{name}」记录清单格式不正确或超过 5000 条。")
    try:
        serial = int(payload.get("serial", 1))
        default_ttl = int(payload.get("default_ttl", 300))
        soa_refresh = normalize_soa_timer(payload.get("soa_refresh", 3600), "refresh")
        soa_retry = normalize_soa_timer(payload.get("soa_retry", 600), "retry")
        soa_expire = normalize_soa_timer(payload.get("soa_expire", 1209600), "expire")
    except (TypeError, ValueError):
        raise ValueError(f"区域「{name}」的 SOA serial、默认 TTL 或计时参数无效。")
    if serial < 0 or serial > 4294967295 or default_ttl < 1 or default_ttl > 86400:
        raise ValueError(f"区域「{name}」的 SOA serial 或默认 TTL 超出范围。")
    status = str(payload.get("status", "启用"))
    if status not in {"启用", "停用"}:
        raise ValueError(f"区域「{name}」的状态不受支持。")

    records = []
    for item in raw_records:
        if not isinstance(item, dict):
            raise ValueError(f"区域「{name}」的记录必须是 JSON 对象。")
        record = normalize_zone_record(item, name)
        raw_record_id = item.get("id")
        if isinstance(raw_record_id, bool):
            raise ValueError("权威记录 ID 必须是正整数。")
        try:
            record_id = int(raw_record_id) if raw_record_id is not None else None
        except (TypeError, ValueError):
            raise ValueError("权威记录 ID 必须是正整数。")
        if record_id is not None and record_id < 1:
            raise ValueError("权威记录 ID 必须是正整数。")
        record["id"] = record_id
        records.append(record)
    validate_zone_record_set(name, records)
    apex = name + "."
    if not any(record["owner"] == apex and record["type"] == "NS" for record in records):
        records.append({"owner": apex, "type": "NS", "value": mname, "ttl": default_ttl})
    return {
        "id": zone_id,
        "name": name,
        "serial": serial,
        "mname": mname,
        "rname": rname,
        "default_ttl": default_ttl,
        "soa_refresh": soa_refresh,
        "soa_retry": soa_retry,
        "soa_expire": soa_expire,
        "transfer_allow_cidrs": transfer_allow_cidrs,
        "transfer_tsig_key_name": transfer_tsig_key_name,
        "transfer_tsig_secret": transfer_tsig_secret,
        "status": status,
        "created_at": str(payload.get("created_at") or now_text())[:64],
        "updated_at": str(payload.get("updated_at") or now_text())[:64],
        "records": records,
    }


def normalize_soa_timer(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"SOA {field} 必须是 0 至 4294967295 秒的整数。")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"SOA {field} 必须是 0 至 4294967295 秒的整数。")
    try:
        timer = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"SOA {field} 必须是 0 至 4294967295 秒的整数。") from exc
    if timer < 0 or timer > 4294967295:
        raise ValueError(f"SOA {field} 必须是 0 至 4294967295 秒的整数。")
    return timer


def normalize_transfer_allow_cidrs(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("区域传送授权必须是 CIDR 字符串列表。")
    entries = [item.strip() for item in value.replace(";", ",").split(",") if item.strip()]
    if len(entries) > 128:
        raise ValueError("每个区域最多配置 128 个区域传送授权网段。")
    networks = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ValueError(f"区域传送网段无效：{entry}") from exc
        if network.prefixlen == 0:
            raise ValueError("区域传送授权不能开放给整个 IPv4 或 IPv6 网络。")
        if network not in networks:
            networks.append(network)
    return ", ".join(str(network) for network in networks)


def normalize_transfer_tsig(key_name: object, secret: object) -> tuple[str, str]:
    if not isinstance(key_name, str) or not isinstance(secret, str):
        raise ValueError("TSIG key 名称和共享密钥必须是字符串。")
    key_name = key_name.strip()
    secret = secret.strip()
    if not key_name:
        if secret:
            raise ValueError("删除 TSIG key 时必须同时清空共享密钥。")
        return "", ""
    key_name = normalize_dns_hostname(key_name)
    try:
        decoded = base64.b64decode(secret, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("TSIG 共享密钥必须是有效的 Base64。") from exc
    if len(decoded) < 16 or len(decoded) > 64:
        raise ValueError("TSIG 共享密钥解码后长度必须为 16 至 64 字节。")
    return key_name, base64.b64encode(decoded).decode("ascii")


def normalize_zone_file(zone_name: str, text: str) -> dict:
    name = normalize_zone_name(zone_name)
    if not text.strip() or len(text.encode("utf-8")) > 1_048_576:
        raise ValueError("区域文件不能为空，且最多 1 MB。")
    origin = dns.name.from_text(name + ".")
    try:
        parsed = dns.zone.from_text(text.lstrip("\ufeff"), origin=origin, relativize=False, check_origin=True)
    except dns.exception.DNSException:
        raise ValueError("区域文件无法解析，或缺少有效的 SOA/NS 区域顶点记录。")
    if parsed.origin != origin:
        raise ValueError("区域文件的 $ORIGIN 与填写的区域名称不一致。")
    soa_rrset = parsed.get_rdataset(origin, dns.rdatatype.SOA)
    if soa_rrset is None or len(soa_rrset) != 1:
        raise ValueError("区域文件必须包含一条区域顶点 SOA 记录。")
    soa = next(iter(soa_rrset))
    records = []
    for owner, rdataset in parsed.iterate_rdatasets():
        if rdataset.rdtype == dns.rdatatype.SOA:
            continue
        record_type = dns.rdatatype.to_text(rdataset.rdtype)
        if record_type not in ZONE_RECORD_TYPES:
            raise ValueError(f"区域文件包含当前不支持的 {record_type} 记录。")
        for rdata in rdataset:
            records.append({
                "owner": owner.to_text(),
                "type": record_type,
                "value": rdata.to_text(origin=dns.name.root, relativize=False),
                "ttl": rdataset.ttl,
            })
    return normalize_zone({
        "name": name,
        "serial": soa.serial,
        "mname": soa.mname.to_text(),
        "rname": soa.rname.to_text(),
        "default_ttl": soa.minimum,
        "soa_refresh": soa.refresh,
        "soa_retry": soa.retry,
        "soa_expire": soa.expire,
        "records": records,
    })


def insert_zone(db: sqlite3.Connection, zone: dict, serial: int, stamp: str) -> int:
    cursor = db.execute(
        "INSERT INTO zones(name,serial,mname,rname,default_ttl,soa_refresh,soa_retry,soa_expire,transfer_allow_cidrs,transfer_tsig_key_name,transfer_tsig_secret,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (zone["name"], serial, zone["mname"], zone["rname"], zone["default_ttl"], zone["soa_refresh"], zone["soa_retry"], zone["soa_expire"], zone["transfer_allow_cidrs"], zone["transfer_tsig_key_name"], zone["transfer_tsig_secret"], zone["status"], stamp, stamp),
    )
    for record in zone["records"]:
        db.execute(
            "INSERT INTO zone_records(zone_id,owner,type,value,ttl) VALUES(?,?,?,?,?)",
            (cursor.lastrowid, record["owner"], record["type"], record["value"], record["ttl"]),
        )
    record_zone_snapshot(db, int(cursor.lastrowid))
    return int(cursor.lastrowid)


def zone_file_text(db: sqlite3.Connection, zone: sqlite3.Row) -> str:
    lines = [
        f"$ORIGIN {zone['name']}.",
        f"$TTL {zone['default_ttl']}",
        f"@ {zone['default_ttl']} IN SOA {zone['mname']} {zone['rname']} (",
        f"  {zone['serial']} {zone['soa_refresh']} {zone['soa_retry']} {zone['soa_expire']} {zone['default_ttl']}",
        ")",
    ]
    for record in db.execute("SELECT * FROM zone_records WHERE zone_id=? ORDER BY owner,type,value", (zone["id"],)):
        owner = record["owner"].rstrip(".")
        owner_label = "@" if owner == zone["name"] else owner[:-(len(zone["name"]) + 1)].rstrip(".")
        lines.append(f"{owner_label} {record['ttl']} IN {record['type']} {record['value']}")
    return "\n".join(lines) + "\n"


def build_artifact() -> dict:
    today = datetime.now().astimezone().date().isoformat()
    with connect() as db:
        rows = db.execute("SELECT * FROM policies ORDER BY priority DESC, id").fetchall()
        blocklist_rows = db.execute("SELECT * FROM domain_blocklists ORDER BY priority DESC, id").fetchall()
    policies = []
    for row in rows:
        policies.append({
            "id": row["id"],
            "name": row["name"],
            "match": {
                "domain": row["domain"],
                "domain_mode": "suffix" if row["domain"].startswith("*.") else "exact",
                "client_cidr": row["network"],
            },
            "decision": ({"type": "return_a", "address": row["target"]}
                         if row["action_type"] == "answer"
                         else {"type": "return_aaaa", "address": row["target"]}
                         if row["action_type"] == "answer_aaaa"
                         else {"type": "return_aaaa_pool" if ":" in row["target"] else "return_a_pool", "addresses": row["target"].split(",")}
                         if row["action_type"] == "answer_pool"
                         else {"type": "forward_group", "group": row["target"]}
                         if row["action_type"] == "forward"
                         else {"type": row["action_type"]}),
            "egress_line": row["line"],
            "priority": row["priority"],
            "ttl_seconds": row["ttl"],
            "schedule": json.loads(row["schedule_json"] or "null"),
            "expires_on": row["expires_on"],
            "status": "已过期" if row["expires_on"] and row["expires_on"] < today else row["status"],
            "health_check": ({"type": row["probe_type"], "path": row["probe_path"], "port": row["probe_port"], "interval_seconds": row["probe_interval"]}
                              if row["action_type"] == "answer_pool" and row["probe_port"] else None),
        })
    for source in blocklist_rows:
        client_cidrs = json.loads(source["client_networks_json"])
        for domain_index, domain in enumerate(json.loads(source["domains_json"])):
            policies.append({
                "id": -(source["id"] * 20_001 + domain_index + 1),
                "name": f"威胁域名库：{source['name']} / {domain}",
                "match": {"domain": domain, "domain_mode": "suffix_inclusive" if source["match_mode"] == "suffix" else "exact", "client_cidrs": client_cidrs},
                "decision": {"type": "block_nxdomain"},
                "egress_line": "威胁域名库",
                "priority": source["priority"],
                "ttl_seconds": 30,
                "schedule": None,
                "status": source["status"],
                "health_check": None,
            })
    return {"schema_version": "dns-policy/v1", "generated_at": now_text(), "policies": policies}


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(APP_DIR), **kwargs)

    def end_headers(self):
        if urlsplit(self.path).path in {"/", "/index.html"}:
            self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def log_message(self, fmt, *args):
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def send_json(self, code: int, payload: dict, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def host_allowed(self) -> bool:
        host = self.headers.get("Host", "").lower()
        try:
            hostname = urlsplit(f"//{host}").hostname
        except ValueError:
            return False
        return hostname is not None and hostname.lower().rstrip(".") in ALLOWED_HOSTS

    def session_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def authenticated(self) -> bool:
        if not ADMIN_PASSWORD:
            return True
        token = self.session_token()
        if not token:
            return False
        with SESSION_LOCK:
            expires = SESSIONS.get(token)
            if expires is None:
                return False
            if expires <= time.monotonic():
                SESSIONS.pop(token, None)
                return False
            return True

    def origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urlsplit(origin)
            origin_host = parsed.hostname.lower().rstrip(".") if parsed.hostname else ""
        except ValueError:
            return False
        if parsed.netloc.lower() != self.headers.get("Host", "").lower():
            return False
        if origin_host not in ALLOWED_HOSTS or parsed.scheme not in {"http", "https"}:
            return False
        return not COOKIE_SECURE or parsed.scheme == "https"

    def require_auth(self) -> bool:
        if not self.authenticated():
            self.send_json(401, {"error": "需要管理员登录。"})
            return False
        if ADMIN_PASSWORD and not self.origin_allowed():
            self.send_json(403, {"error": "请求来源与管理界面不一致。"})
            return False
        return True

    def login(self) -> None:
        if not ADMIN_PASSWORD:
            return self.send_json(404, {"error": "管理员认证未启用。"})
        if not self.origin_allowed():
            return self.send_json(403, {"error": "请求来源与管理界面不一致。"})
        payload = self.read_json(max_bytes=4096)
        password = payload.get("password")
        if not isinstance(password, str) or not hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
            return self.send_json(401, {"error": "管理员密码错误。"})
        token = secrets.token_urlsafe(32)
        with SESSION_LOCK:
            SESSIONS[token] = time.monotonic() + SESSION_TTL_SECONDS
        cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}"
        if COOKIE_SECURE:
            cookie += "; Secure"
        return self.send_json(200, {"authenticated": True}, {"Set-Cookie": cookie})

    def logout(self) -> None:
        if ADMIN_PASSWORD and not self.origin_allowed():
            return self.send_json(403, {"error": "请求来源与管理界面不一致。"})
        token = self.session_token()
        if token:
            with SESSION_LOCK:
                SESSIONS.pop(token, None)
        cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        if COOKIE_SECURE:
            cookie += "; Secure"
        return self.send_json(200, {"authenticated": False}, {"Set-Cookie": cookie})

    def read_json(self, max_bytes: int = 16_384) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 1 or length > max_bytes:
            raise ValueError(f"请求内容为空或超过 {max_bytes // 1024} KB。")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("请求内容必须是有效 JSON。")
        if not isinstance(body, dict):
            raise ValueError("请求内容必须是 JSON 对象。")
        return body

    def doh_client_ip(self) -> str | None:
        remote = ipaddress.ip_address(self.client_address[0])
        if remote.version == 6 and remote.ipv4_mapped:
            remote = remote.ipv4_mapped
        if not remote.is_loopback:
            return str(remote)
        forwarded = self.headers.get("X-Forwarded-For")
        if forwarded is None:
            try:
                hostname = urlsplit(f"//{self.headers.get('Host', '')}").hostname
            except ValueError:
                hostname = None
            if hostname and hostname.lower().rstrip(".") in REMOTE_ALLOWED_HOSTS:
                return None
            return str(remote)
        if not forwarded.strip() or "," in forwarded:
            return None
        try:
            return str(ipaddress.ip_address(forwarded.strip()))
        except ValueError:
            return None

    def send_doh_response(self, wire: bytes) -> None:
        if RUNTIME is None:
            return self.send_json(503, {"error": "DNS 服务尚未启动。"})
        try:
            query = dns.message.from_wire(wire)
        except dns.exception.DNSException:
            return self.send_json(400, {"error": "DNS 查询报文格式不正确。"})
        if query.flags & dns.flags.QR:
            return self.send_json(400, {"error": "DoH 只接受 DNS 查询报文。"})
        client_ip = self.doh_client_ip()
        if client_ip is None:
            return self.send_json(400, {"error": "同机反向代理必须提供单个有效的 X-Forwarded-For 客户端地址。"})
        response = RUNTIME.answer(wire, client_ip, transport="doh")
        if not response:
            return self.send_json(400, {"error": "DNS 查询报文无法处理。"})
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(response)

    def handle_doh_get(self, parsed) -> None:
        try:
            params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=8)
        except ValueError:
            return self.send_json(400, {"error": "DoH GET 参数格式不正确。"})
        encoded = params.get("dns", [])
        max_encoded_bytes = ((DNS_MAX_MESSAGE_BYTES + 2) // 3) * 4
        if len(encoded) != 1 or not encoded[0] or len(encoded[0]) > max_encoded_bytes or not re.fullmatch(r"[A-Za-z0-9_-]+", encoded[0]):
            return self.send_json(400, {"error": "DoH GET 需要一个有效的 base64url dns 参数。"})
        value = encoded[0]
        try:
            wire = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            return self.send_json(400, {"error": "DoH GET 的 dns 参数不是有效的 base64url。"})
        if not wire or len(wire) > DNS_MAX_MESSAGE_BYTES:
            return self.send_json(400, {"error": "DoH DNS 报文长度无效。"})
        return self.send_doh_response(wire)

    def handle_doh_post(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.send_json(400, {"error": "Content-Length 格式不正确。"})
        if length < 0:
            return self.send_json(400, {"error": "Content-Length 格式不正确。"})
        if length > DNS_MAX_MESSAGE_BYTES:
            return self.send_json(413, {"error": "DNS 查询报文超过 65535 字节。"})
        if self.headers.get_content_type().lower() != "application/dns-message":
            if length and len(self.rfile.read(length)) != length:
                return self.send_json(400, {"error": "DoH POST 请求内容不完整。"})
            return self.send_json(415, {"error": "DoH POST 的 Content-Type 必须是 application/dns-message。"})
        if length < 1:
            return self.send_json(400, {"error": "DoH POST 请求内容不能为空。"})
        wire = self.rfile.read(length)
        if len(wire) != length:
            return self.send_json(400, {"error": "DoH POST 请求内容不完整。"})
        return self.send_doh_response(wire)

    def do_GET(self):
        if not self.host_allowed():
            return self.send_json(403, {"error": "仅允许本机访问。"})
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/dns-query":
            return self.handle_doh_get(parsed)
        if path == "/api/session":
            return self.send_json(200, {"auth_required": bool(ADMIN_PASSWORD), "authenticated": self.authenticated()})
        if path.startswith("/api/") and path != "/api/health" and not self.require_auth():
            return
        if path == "/metrics":
            body = prometheus_metrics().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/logs/export":
            try:
                params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=2)
            except ValueError:
                return self.send_json(400, {"error": "日志导出参数过多。"})
            query = params.get("q", [""])[0].strip()
            if len(query) > 200:
                return self.send_json(400, {"error": "日志检索词最多 200 个字符。"})
            if RUNTIME:
                RUNTIME.flush_logs()
            where = ""
            values: list[object] = []
            if query:
                where = " WHERE client_ip LIKE ? OR qname LIKE ? OR qtype LIKE ? OR action LIKE ? OR target LIKE ? OR rcode LIKE ?"
                values = [f"%{query}%"] * 6
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="dns-query-logs.csv"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            output = io.StringIO(newline="")
            writer = csv.writer(output)
            writer.writerow(["时间", "客户端 IP", "查询名称", "类型", "响应码", "命中线路", "耗时", "处理动作"])
            self.wfile.write(b"\xef\xbb\xbf" + output.getvalue().encode("utf-8"))
            output.seek(0)
            output.truncate(0)
            with connect() as db:
                cursor = db.execute(
                    f"SELECT created_at,created_at_epoch,client_ip,qname,qtype,rcode,target,latency_ms,action FROM query_logs{where} ORDER BY id DESC",
                    values,
                )
                while rows := cursor.fetchmany(1000):
                    writer.writerows([
                        [csv_safe_cell(query_log_timestamp(row))]
                        + [csv_safe_cell(row[key]) for key in ("client_ip", "qname", "qtype", "rcode", "target", "latency_ms", "action")]
                        for row in rows
                    ])
                    self.wfile.write(output.getvalue().encode("utf-8"))
                    output.seek(0)
                    output.truncate(0)
            return
        if path == "/api/logs":
            params = parse_qs(parsed.query, keep_blank_values=True)
            query = params.get("q", [""])[0].strip()
            try:
                page = int(params.get("page", ["1"])[0])
            except ValueError:
                return self.send_json(400, {"error": "日志页码必须为正整数。"})
            if page < 1:
                return self.send_json(400, {"error": "日志页码必须为正整数。"})
            if len(query) > 200:
                return self.send_json(400, {"error": "日志检索词最多 200 个字符。"})
            where = ""
            values: list[object] = []
            if query:
                where = " WHERE client_ip LIKE ? OR qname LIKE ? OR qtype LIKE ? OR action LIKE ? OR target LIKE ? OR rcode LIKE ?"
                values = [f"%{query}%"] * 6
            offset = (page - 1) * 100
            if offset > 9_223_372_036_854_775_807:
                return self.send_json(400, {"error": "日志页码超出可查询范围。"})
            with connect() as db:
                total = db.execute(f"SELECT COUNT(*) FROM query_logs{where}", values).fetchone()[0]
                rows = db.execute(f"SELECT * FROM query_logs{where} ORDER BY id DESC LIMIT 100 OFFSET ?", (*values, offset)).fetchall()
            logs = [[query_log_timestamp(row), row["client_ip"], row["qname"], row["qtype"], row["rcode"], row["target"], f'{row["latency_ms"]:.2f} ms', row["action"]] for row in rows]
            return self.send_json(200, {"logs": logs, "total": total, "page": page, "page_size": 100, "retained_limit": QUERY_LOG_RETENTION_LIMIT})
        if path == "/api/analytics":
            try:
                params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4)
            except ValueError:
                return self.send_json(400, {"error": "查询分析参数过多。"})
            try:
                hours = int(params.get("hours", ["24"])[0])
            except ValueError:
                return self.send_json(400, {"error": "统计时间窗仅支持 1、6 或 24 小时。"})
            if hours not in {1, 6, 24}:
                return self.send_json(400, {"error": "统计时间窗仅支持 1、6 或 24 小时。"})
            return self.send_json(200, query_analytics(hours))
        if path == "/api/state":
            return self.send_json(200, read_state())
        if path == "/api/live-state":
            return self.send_json(200, read_live_state())
        match = re.fullmatch(r"/api/zones/(\d+)/export", path)
        if match:
            with connect() as db:
                zone = db.execute("SELECT * FROM zones WHERE id=?", (int(match.group(1)),)).fetchone()
                if zone is None:
                    return self.send_json(404, {"error": "权威区域不存在。"})
                body = zone_file_text(db, zone).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{zone["name"]}.zone"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/config/export":
            with connect() as db:
                config = capture_config(db)
            return self.send_json(200, {**config, "exported_at": now_text(), "application_version": VERSION})
        if path == "/api/health":
            runtime = RUNTIME.info() if RUNTIME else {"running": False, "endpoint": dns_endpoint()}
            ok = bool(RUNTIME and runtime.get("running"))
            return self.send_json(200 if ok else 503, {"ok": ok, "version": VERSION, "mode": "local-mvp", "dns_runtime": runtime, "dnsdist_connected": None, "production_nodes_connected": None})
        if path not in {"/", "/index.html"}:
            return self.send_error(404)
        return super().do_GET()

    def do_HEAD(self):
        if not self.host_allowed():
            return self.send_error(403)
        try:
            path = urlsplit(self.path).path
        except ValueError:
            return self.send_error(400)
        if path not in {"/", "/index.html"}:
            return self.send_error(404)
        return super().do_HEAD()

    def do_POST(self):
        if not self.host_allowed():
            return self.send_json(403, {"error": "仅允许本机访问。"})
        path = urlsplit(self.path).path
        if path == "/dns-query":
            return self.handle_doh_post()
        if path == "/api/login":
            try:
                return self.login()
            except ValueError as exc:
                return self.send_json(400, {"error": str(exc)})
        if path == "/api/logout":
            return self.logout()
        if path.startswith("/api/") and not self.require_auth():
            return
        try:
            max_bytes = 2_097_152 if path == "/api/zones/import" else 1_048_576 if path in {"/api/config/import", "/api/blocklists", "/api/blocklists/preview"} else 16_384
            payload = self.read_json(max_bytes=max_bytes)
            if path == "/api/blocklists/preview":
                domains, invalid, duplicates = normalize_blocklist_domains(payload.get("domains", ""))
                return self.send_json(200, {"domain_count": len(domains), "duplicate_count": duplicates, "invalid_count": len(invalid), "invalid_lines": invalid[:20], "sample": domains[:10]})
            if path == "/api/blocklists":
                return self.save_blocklist(payload)
            if path == "/api/cache/clear":
                if RUNTIME is None:
                    return self.send_json(503, {"error": "DNS 运行时尚未启动。"})
                cleared_entries = RUNTIME.clear_response_cache()
                stamp = now_text()
                with connect() as db:
                    db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"清空本机上游响应缓存，共 {cleared_entries} 条", "管理员", stamp))
                return self.send_json(200, {"cleared_entries": cleared_entries, "state": read_state()})
            if path == "/api/policies":
                return self.create_policy(payload)
            if path == "/api/zones/import":
                return self.import_zone_file(payload)
            if path == "/api/zones":
                return self.create_zone(payload)
            if path == "/api/upstreams/test":
                if RUNTIME is None:
                    return self.send_json(503, {"error": "DNS 运行时尚未启动。"})
                if not isinstance(payload, dict):
                    raise ValueError("上游测试配置必须是 JSON 对象。")
                upstream = normalize_upstream(payload)
                raw_test_domain = payload.get("test_domain")
                if raw_test_domain is not None and not isinstance(raw_test_domain, str):
                    raise ValueError("真实域名必须是文本。")
                test_domain = normalize_zone_name(raw_test_domain) + "." if raw_test_domain and raw_test_domain.strip() else None
                test_type = str(payload.get("test_type", "A")).strip().upper()
                if test_type not in {"A", "AAAA"}:
                    raise ValueError("真实域名一致性测试仅支持 A 或 AAAA 记录。")
                return self.send_json(200, RUNTIME.test_upstream_group(upstream, test_domain, test_type))
            if path == "/api/upstreams":
                return self.save_upstream(payload)
            if path == "/api/preview":
                return self.preview()
            if path == "/api/apply":
                return self.apply_pending()
            if path == "/api/rollback":
                return self.rollback(payload)
            if path == "/api/config/import":
                return self.import_config(payload)
            match = re.fullmatch(r"/api/policies/(\d+)/(enable|disable|delete)", path)
            if match:
                return self.policy_action(int(match.group(1)), match.group(2))
            match = re.fullmatch(r"/api/blocklists/(\d+)/(enable|disable|delete)", path)
            if match:
                return self.blocklist_action(int(match.group(1)), match.group(2))
            match = re.fullmatch(r"/api/zones/(\d+)/records/(\d+)/delete", path)
            if match:
                return self.delete_zone_record(int(match.group(1)), int(match.group(2)))
            match = re.fullmatch(r"/api/zones/(\d+)/records", path)
            if match:
                return self.create_zone_record(int(match.group(1)), payload)
            match = re.fullmatch(r"/api/zones/(\d+)/(enable|disable|delete)", path)
            if match:
                return self.zone_action(int(match.group(1)), match.group(2))
            match = re.fullmatch(r"/api/upstreams/([A-Za-z0-9_.-]+)/delete", path)
            if match:
                return self.delete_upstream(match.group(1))
            return self.send_json(404, {"error": "接口不存在。"})
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            return self.send_json(409, {"error": "策略、区域、记录或域名库名称已存在。"})

    def do_PUT(self):
        if not self.host_allowed():
            return self.send_json(403, {"error": "仅允许本机访问。"})
        if not self.require_auth():
            return
        path = urlsplit(self.path).path
        zone_match = re.fullmatch(r"/api/zones/(\d+)/transfer-acl", path)
        transfer_settings_match = re.fullmatch(r"/api/zones/(\d+)/transfer-settings", path)
        zone_settings_match = re.fullmatch(r"/api/zones/(\d+)", path)
        zone_record_match = re.fullmatch(r"/api/zones/(\d+)/records/(\d+)", path)
        policy_match = re.fullmatch(r"/api/policies/(\d+)", path)
        if not zone_match and not transfer_settings_match and not zone_settings_match and not zone_record_match and not policy_match:
            return self.send_json(404, {"error": "接口不存在。"})
        try:
            payload = self.read_json()
            if zone_match:
                return self.update_zone_transfer_acl(int(zone_match.group(1)), payload)
            if transfer_settings_match:
                return self.update_zone_transfer_settings(int(transfer_settings_match.group(1)), payload)
            if zone_settings_match:
                return self.update_zone_settings(int(zone_settings_match.group(1)), payload)
            if zone_record_match:
                return self.update_zone_record(int(zone_record_match.group(1)), int(zone_record_match.group(2)), payload)
            if policy_match:
                return self.update_policy(int(policy_match.group(1)), payload)
            return self.send_json(404, {"error": "接口不存在。"})
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            return self.send_json(409, {"error": "策略或区域记录已存在。"})

    def save_blocklist(self, payload: dict) -> None:
        domains, invalid, _duplicates = normalize_blocklist_domains(payload.get("domains", ""))
        if invalid:
            raise ValueError(f"域名清单包含无效行：{', '.join(invalid[:10])}。请先预览并修正。")
        blocklist = normalize_blocklist({**payload, "domains": domains})
        stamp = now_text()
        with connect() as db:
            existing = db.execute("SELECT id FROM domain_blocklists WHERE name=?", (blocklist["name"],)).fetchone()
            domain_total = sum(len(json.loads(row[0])) for row in db.execute("SELECT domains_json FROM domain_blocklists WHERE name<>?", (blocklist["name"],)))
            if domain_total + len(blocklist["domains"]) > 50_000:
                raise ValueError("所有威胁域名库合计不得超过 50000 个域名。")
            save_revision(db, ("替换" if existing else "新增") + f"威胁域名库 {blocklist['name']} 前", stamp)
            if existing:
                db.execute(
                    "UPDATE domain_blocklists SET match_mode=?,client_networks_json=?,priority=?,domains_json=?,status=?,updated_at=? WHERE id=?",
                    (blocklist["match_mode"], json.dumps(blocklist["client_networks"]), blocklist["priority"], json.dumps(blocklist["domains"]), blocklist["status"], stamp, existing["id"]),
                )
                blocklist_id = existing["id"]
                action = "替换"
            else:
                cursor = db.execute(
                    "INSERT INTO domain_blocklists(name,match_mode,client_networks_json,priority,domains_json,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (blocklist["name"], blocklist["match_mode"], json.dumps(blocklist["client_networks"]), blocklist["priority"], json.dumps(blocklist["domains"]), blocklist["status"], stamp, stamp),
                )
                blocklist_id = cursor.lastrowid
                action = "新增"
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"{action}威胁域名库 {blocklist['name']}：{len(blocklist['domains'])} 个域名，状态{blocklist['status']}", "管理员", stamp))
        return self.send_json(200 if existing else 201, {"state": read_state(), "blocklist_id": blocklist_id, "domain_count": len(blocklist["domains"])})

    def blocklist_action(self, blocklist_id: int, action: str) -> None:
        stamp = now_text()
        with connect() as db:
            row = db.execute("SELECT name FROM domain_blocklists WHERE id=?", (blocklist_id,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "威胁域名库不存在。"})
            save_revision(db, f"{action}威胁域名库 {row['name']} 前", stamp)
            if action == "delete":
                db.execute("DELETE FROM domain_blocklists WHERE id=?", (blocklist_id,))
            else:
                status = "启用" if action == "enable" else "停用"
                db.execute("UPDATE domain_blocklists SET status=?,updated_at=? WHERE id=?", (status, stamp, blocklist_id))
            message = f"{'删除' if action == 'delete' else '启用' if action == 'enable' else '停用'}威胁域名库 {row['name']}"
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (message, "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def create_policy(self, payload: dict) -> None:
        policy = normalize_policy(payload)
        if policy["action_type"] == "forward":
            with connect() as db:
                group = db.execute("SELECT servers_json,egress_line FROM upstream_groups WHERE name=?", (policy["target"],)).fetchone()
            if group is None or not json.loads(group["servers_json"]):
                raise ValueError("该上游组不存在或没有配置 DNS 服务器。")
            if group["egress_line"]:
                policy["line"] = group["egress_line"]
        stamp = now_text()
        with connect() as db:
            save_revision(db, "新增策略前", stamp)
            cursor = db.execute(
                "INSERT INTO policies(name,domain,network,line,priority,action_type,target,ttl,probe_port,probe_interval,probe_type,probe_path,schedule_json,expires_on,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (policy["name"], policy["domain"], policy["network"], policy["line"], policy["priority"], policy["action_type"], policy["target"], policy["ttl"], policy["probe_port"], policy["probe_interval"], policy["probe_type"], policy["probe_path"], json.dumps(policy["schedule"], ensure_ascii=False) if policy["schedule"] else "", policy["expires_on"], "待发布", stamp),
            )
            policy_id = cursor.lastrowid
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f'新增策略草稿「{policy["name"]}」', "管理员", stamp))
        return self.send_json(201, {"policy": {**policy, "id": policy_id, "match": policy["network"], "ttl_seconds": policy["ttl"], "ttl": f'{policy["ttl"]}s', "expired": bool(policy["expires_on"] and policy["expires_on"] < datetime.now().astimezone().date().isoformat()), "status": "待发布", "created_at": stamp}, "state": read_state()})

    def update_policy(self, policy_id: int, payload: dict) -> None:
        policy = normalize_policy(payload)
        stamp = now_text()
        with connect() as db:
            row = db.execute("SELECT status FROM policies WHERE id=?", (policy_id,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "策略不存在。"})
            if policy["action_type"] == "forward":
                group = db.execute("SELECT servers_json,egress_line FROM upstream_groups WHERE name=?", (policy["target"],)).fetchone()
                if group is None or not json.loads(group["servers_json"]):
                    raise ValueError("该上游组不存在或没有配置 DNS 服务器。")
                if group["egress_line"]:
                    policy["line"] = group["egress_line"]
            save_revision(db, f"编辑策略前 #{policy_id}", stamp)
            db.execute(
                "UPDATE policies SET name=?,domain=?,network=?,line=?,priority=?,action_type=?,target=?,ttl=?,probe_port=?,probe_interval=?,probe_type=?,probe_path=?,schedule_json=?,expires_on=? WHERE id=?",
                (policy["name"], policy["domain"], policy["network"], policy["line"], policy["priority"], policy["action_type"], policy["target"], policy["ttl"], policy["probe_port"], policy["probe_interval"], policy["probe_type"], policy["probe_path"], json.dumps(policy["schedule"], ensure_ascii=False) if policy["schedule"] else "", policy["expires_on"], policy_id),
            )
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f'编辑策略「{policy["name"]}」', "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def save_upstream(self, payload: dict) -> None:
        upstream = normalize_upstream(payload)
        stamp = now_text()
        with connect() as db:
            save_revision(db, ("更新" if db.execute("SELECT 1 FROM upstream_groups WHERE name=?", (upstream["name"],)).fetchone() else "新增") + "上游组前", stamp)
            if upstream["is_default"]:
                db.execute("UPDATE upstream_groups SET is_default=0")
            existing = db.execute("SELECT 1 FROM upstream_groups WHERE name=?", (upstream["name"],)).fetchone()
            db.execute(
                "INSERT INTO upstream_groups(name,servers_json,transport,tls_server_name,source_address,egress_line,trust_dnssec_ad,selection_mode,is_default,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET servers_json=excluded.servers_json,transport=excluded.transport,tls_server_name=excluded.tls_server_name,source_address=excluded.source_address,egress_line=excluded.egress_line,trust_dnssec_ad=excluded.trust_dnssec_ad,selection_mode=excluded.selection_mode,is_default=excluded.is_default,updated_at=excluded.updated_at",
                (upstream["name"], json.dumps(upstream["servers"]), upstream["transport"], upstream["tls_server_name"], upstream["source_address"], upstream["egress_line"], int(upstream["trust_dnssec_ad"]), upstream["selection_mode"], int(upstream["is_default"]), stamp, stamp),
            )
            inherited_count = 0
            if upstream["egress_line"]:
                inherited_count = db.execute(
                    "UPDATE policies SET line=? WHERE action_type='forward' AND target=? AND line<>?",
                    (upstream["egress_line"], upstream["name"], upstream["egress_line"]),
                ).rowcount
            verb = "更新" if existing else "新增"
            suffix = f"，同步线路标签至 {inherited_count} 条转发策略" if inherited_count else ""
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f'{verb}上游组「{upstream["name"]}」{suffix}', "管理员", stamp))
        return self.send_json(200 if existing else 201, {"state": read_state()})

    def delete_upstream(self, name: str) -> None:
        stamp = now_text()
        with connect() as db:
            row = db.execute("SELECT is_default FROM upstream_groups WHERE name=?", (name,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "上游组不存在。"})
            if row["is_default"]:
                raise ValueError("请先将默认上游切换到其他组，再删除该组。")
            used = db.execute("SELECT COUNT(*) FROM policies WHERE action_type='forward' AND target=?", (name,)).fetchone()[0]
            if used:
                raise ValueError("该上游组仍被解析策略引用，不能删除。")
            save_revision(db, f"删除上游组 {name} 前", stamp)
            db.execute("DELETE FROM upstream_groups WHERE name=?", (name,))
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f'删除上游组「{name}」', "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def create_zone(self, payload: dict) -> None:
        zone = normalize_zone(payload)
        stamp = now_text()
        serial = int(datetime.now(timezone.utc).strftime("%Y%m%d")) * 100 + 1
        with connect() as db:
            if db.execute("SELECT COUNT(*) FROM zones").fetchone()[0] >= 1000:
                raise ValueError("权威区域数量已达到 1000 个上限。")
            save_revision(db, f"新增区域 {zone['name']} 前", stamp)
            insert_zone(db, zone, serial, stamp)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"创建权威区域「{zone['name']}」", "管理员", stamp))
        return self.send_json(201, {"state": read_state()})

    def update_zone_settings(self, zone_id: int, payload: dict) -> None:
        if not isinstance(payload, dict):
            raise ValueError("区域 SOA 设置必须是 JSON 对象。")
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            if zone is None:
                return self.send_json(404, {"error": "权威区域不存在。"})
            mname = normalize_dns_hostname(payload.get("mname", zone["mname"]))
            rname = normalize_dns_hostname(payload.get("rname", zone["rname"]))
            raw_default_ttl = payload.get("default_ttl", zone["default_ttl"])
            if isinstance(raw_default_ttl, bool):
                raise ValueError("SOA 默认 TTL 必须是 1 至 86400 秒的整数。")
            try:
                default_ttl = int(raw_default_ttl)
            except (TypeError, ValueError):
                raise ValueError("SOA 默认 TTL 必须是 1 至 86400 秒的整数。")
            if default_ttl < 1 or default_ttl > 86400:
                raise ValueError("SOA 默认 TTL 必须是 1 至 86400 秒的整数。")
            soa_refresh = normalize_soa_timer(payload.get("soa_refresh", zone["soa_refresh"]), "refresh")
            soa_retry = normalize_soa_timer(payload.get("soa_retry", zone["soa_retry"]), "retry")
            soa_expire = normalize_soa_timer(payload.get("soa_expire", zone["soa_expire"]), "expire")
            if (mname, rname, default_ttl, soa_refresh, soa_retry, soa_expire) == (zone["mname"], zone["rname"], zone["default_ttl"], zone["soa_refresh"], zone["soa_retry"], zone["soa_expire"]):
                return self.send_json(200, {"state": read_state()})
            save_revision(db, f"修改区域 {zone['name']} SOA 设置前", stamp)
            # Zone history stores record sets only; force old IXFR requests to use a safe full AXFR.
            db.execute("DELETE FROM zone_history WHERE zone_id=?", (zone_id,))
            serial = (zone["serial"] + 1) % 4294967296
            db.execute(
                "UPDATE zones SET mname=?,rname=?,default_ttl=?,soa_refresh=?,soa_retry=?,soa_expire=?,serial=?,updated_at=? WHERE id=?",
                (mname, rname, default_ttl, soa_refresh, soa_retry, soa_expire, serial, stamp, zone_id),
            )
            record_zone_snapshot(db, zone_id)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"区域「{zone['name']}」SOA 设置已更新，serial={serial}", "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def update_zone_transfer_acl(self, zone_id: int, payload: dict) -> None:
        if not isinstance(payload, dict):
            raise ValueError("区域传送授权必须是 JSON 对象。")
        cidrs = normalize_transfer_allow_cidrs(payload.get("transfer_allow_cidrs", ""))
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            if zone is None:
                return self.send_json(404, {"error": "权威区域不存在。"})
            if zone["transfer_allow_cidrs"] == cidrs:
                return self.send_json(200, {"state": read_state()})
            save_revision(db, f"修改区域 {zone['name']} 传送授权前", stamp)
            db.execute("UPDATE zones SET transfer_allow_cidrs=?,updated_at=? WHERE id=?", (cidrs, stamp, zone_id))
            message = f"更新区域「{zone['name']}」传送授权：{cidrs or '全部拒绝'}"
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (message, "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def update_zone_transfer_settings(self, zone_id: int, payload: dict) -> None:
        if not isinstance(payload, dict):
            raise ValueError("区域传送设置必须是 JSON 对象。")
        cidrs = normalize_transfer_allow_cidrs(payload.get("transfer_allow_cidrs", ""))
        raw_key_name = payload.get("transfer_tsig_key_name", "")
        raw_secret = payload.get("transfer_tsig_secret", "")
        if not isinstance(raw_key_name, str) or not isinstance(raw_secret, str):
            raise ValueError("TSIG key 名称和共享密钥必须是字符串。")
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            if zone is None:
                return self.send_json(404, {"error": "权威区域不存在。"})
            key_name_input = raw_key_name.strip()
            if key_name_input:
                normalized_key_name = normalize_dns_hostname(key_name_input)
                if not raw_secret and normalized_key_name == zone["transfer_tsig_key_name"] and zone["transfer_tsig_secret"]:
                    key_name, secret = zone["transfer_tsig_key_name"], zone["transfer_tsig_secret"]
                else:
                    key_name, secret = normalize_transfer_tsig(raw_key_name, raw_secret)
            else:
                key_name, secret = normalize_transfer_tsig(raw_key_name, raw_secret)
            if key_name:
                conflicts = db.execute("SELECT transfer_tsig_secret FROM zones WHERE transfer_tsig_key_name=? AND id<>?", (key_name, zone_id)).fetchall()
                if any(row["transfer_tsig_secret"] != secret for row in conflicts):
                    raise ValueError("同名 TSIG key 已用于其他区域且共享密钥不同。")
            if (zone["transfer_allow_cidrs"], zone["transfer_tsig_key_name"], zone["transfer_tsig_secret"]) == (cidrs, key_name, secret):
                return self.send_json(200, {"state": read_state()})
            save_revision(db, f"修改区域 {zone['name']} 传送设置前", stamp)
            db.execute(
                "UPDATE zones SET transfer_allow_cidrs=?,transfer_tsig_key_name=?,transfer_tsig_secret=?,updated_at=? WHERE id=?",
                (cidrs, key_name, secret, stamp, zone_id),
            )
            message = f"更新区域「{zone['name']}」传送设置：CIDR={cidrs or '全部拒绝'}，TSIG={key_name or '未配置'}"
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (message, "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def import_zone_file(self, payload: dict) -> None:
        zone = normalize_zone_file(str(payload.get("name", "")), str(payload.get("zone_file", "")))
        stamp = now_text()
        with connect() as db:
            if db.execute("SELECT COUNT(*) FROM zones").fetchone()[0] >= 1000:
                raise ValueError("权威区域数量已达到 1000 个上限。")
            if db.execute("SELECT COUNT(*) FROM zone_records").fetchone()[0] + len(zone["records"]) > 10000:
                raise ValueError("权威记录总数将超过 10000 条上限。")
            save_revision(db, f"导入区域 {zone['name']} 前", stamp)
            insert_zone(db, zone, zone["serial"], stamp)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"从 BIND 区域文件导入「{zone['name']}」，共 {len(zone['records'])} 条记录", "管理员", stamp))
        return self.send_json(201, {"state": read_state()})

    def create_zone_record(self, zone_id: int, payload: dict) -> None:
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            if zone is None:
                return self.send_json(404, {"error": "权威区域不存在。"})
            if db.execute("SELECT COUNT(*) FROM zone_records WHERE zone_id=?", (zone_id,)).fetchone()[0] >= 5000:
                raise ValueError("单个区域最多允许 5000 条记录。")
            if db.execute("SELECT COUNT(*) FROM zone_records").fetchone()[0] >= 10000:
                raise ValueError("权威记录总数已达到 10000 条上限。")
            record = normalize_zone_record(payload, zone["name"])
            existing_records = [dict(row) for row in db.execute("SELECT owner,type,value,ttl FROM zone_records WHERE zone_id=?", (zone_id,))]
            validate_zone_record_set(zone["name"], existing_records + [record])
            save_revision(db, f"新增区域记录 {zone['name']} 前", stamp)
            record_zone_snapshot(db, zone_id)
            db.execute(
                "INSERT INTO zone_records(zone_id,owner,type,value,ttl) VALUES(?,?,?,?,?)",
                (zone_id, record["owner"], record["type"], record["value"], record["ttl"]),
            )
            serial = (zone["serial"] + 1) % 4294967296
            db.execute("UPDATE zones SET serial=?,updated_at=? WHERE id=?", (serial, stamp, zone_id))
            record_zone_snapshot(db, zone_id)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"区域「{zone['name']}」新增 {record['owner']} {record['type']} 记录，SOA serial={serial}", "管理员", stamp))
        return self.send_json(201, {"state": read_state()})

    def update_zone_record(self, zone_id: int, record_id: int, payload: dict) -> None:
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            current = db.execute("SELECT * FROM zone_records WHERE id=? AND zone_id=?", (record_id, zone_id)).fetchone()
            if zone is None or current is None:
                return self.send_json(404, {"error": "区域或记录不存在。"})
            record = normalize_zone_record(payload, zone["name"])
            existing_records = [
                dict(row) for row in db.execute("SELECT id,owner,type,value,ttl FROM zone_records WHERE zone_id=?", (zone_id,))
                if row["id"] != record_id
            ]
            validate_zone_record_set(zone["name"], existing_records + [record])
            if current["owner"] == zone["name"] + "." and current["type"] == "NS" and (
                record["owner"] != zone["name"] + "." or record["type"] != "NS"
            ):
                remaining_apex_ns = any(item["owner"] == zone["name"] + "." and item["type"] == "NS" for item in existing_records)
                if not remaining_apex_ns:
                    raise ValueError("区域顶点至少保留一条 NS 记录。")
            if all(current[key] == record[key] for key in ("owner", "type", "value", "ttl")):
                return self.send_json(200, {"state": read_state()})
            save_revision(db, f"修改区域记录 {zone['name']} 前", stamp)
            record_zone_snapshot(db, zone_id)
            db.execute(
                "UPDATE zone_records SET owner=?,type=?,value=?,ttl=? WHERE id=? AND zone_id=?",
                (record["owner"], record["type"], record["value"], record["ttl"], record_id, zone_id),
            )
            serial = (zone["serial"] + 1) % 4294967296
            db.execute("UPDATE zones SET serial=?,updated_at=? WHERE id=?", (serial, stamp, zone_id))
            record_zone_snapshot(db, zone_id)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"区域「{zone['name']}」修改 {record['owner']} {record['type']} 记录，SOA serial={serial}", "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def delete_zone_record(self, zone_id: int, record_id: int) -> None:
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            record = db.execute("SELECT * FROM zone_records WHERE id=? AND zone_id=?", (record_id, zone_id)).fetchone()
            if zone is None or record is None:
                return self.send_json(404, {"error": "区域或记录不存在。"})
            if record["type"] == "NS" and record["owner"] == zone["name"] + ".":
                count = db.execute("SELECT COUNT(*) FROM zone_records WHERE zone_id=? AND owner=? AND type='NS'", (zone_id, record["owner"])).fetchone()[0]
                if count <= 1:
                    raise ValueError("区域顶点至少保留一条 NS 记录。")
            save_revision(db, f"删除区域记录 {zone['name']} 前", stamp)
            record_zone_snapshot(db, zone_id)
            db.execute("DELETE FROM zone_records WHERE id=?", (record_id,))
            serial = (zone["serial"] + 1) % 4294967296
            db.execute("UPDATE zones SET serial=?,updated_at=? WHERE id=?", (serial, stamp, zone_id))
            record_zone_snapshot(db, zone_id)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"区域「{zone['name']}」删除 {record['owner']} {record['type']} 记录，SOA serial={serial}", "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def zone_action(self, zone_id: int, action: str) -> None:
        stamp = now_text()
        with connect() as db:
            zone = db.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
            if zone is None:
                return self.send_json(404, {"error": "权威区域不存在。"})
            if action == "delete":
                save_revision(db, f"删除区域 {zone['name']} 前", stamp)
                db.execute("DELETE FROM zone_history WHERE zone_id=?", (zone_id,))
                db.execute("DELETE FROM zone_records WHERE zone_id=?", (zone_id,))
                db.execute("DELETE FROM zones WHERE id=?", (zone_id,))
                message = f"删除权威区域「{zone['name']}」"
            else:
                status = "启用" if action == "enable" else "停用"
                if zone["status"] == status:
                    return self.send_json(200, {"state": read_state()})
                save_revision(db, f"{status}区域 {zone['name']} 前", stamp)
                db.execute("UPDATE zones SET status=?,updated_at=? WHERE id=?", (status, stamp, zone_id))
                message = f"将区域「{zone['name']}」设为{status}"
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (message, "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def policy_action(self, policy_id: int, action: str) -> None:
        stamp = now_text()
        with connect() as db:
            row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "策略不存在。"})
            if action == "delete":
                if row["status"] == "启用":
                    raise ValueError("请先停用策略，再删除。")
                save_revision(db, f"删除策略 #{policy_id} 前", stamp)
                db.execute("DELETE FROM policies WHERE id=?", (policy_id,))
                message = f'删除策略「{row["name"]}」'
            else:
                status = "启用" if action == "enable" else "停用"
                if status == "启用" and row["expires_on"] and row["expires_on"] < datetime.now().astimezone().date().isoformat():
                    raise ValueError("该策略已到期，请先更新到期日再启用。")
                if status == "启用" and row["action_type"] == "forward":
                    group = db.execute("SELECT servers_json FROM upstream_groups WHERE name=?", (row["target"],)).fetchone()
                    if group is None or not json.loads(group["servers_json"]):
                        raise ValueError("该策略引用的上游组未配置 DNS 服务器。")
                if row["status"] == status:
                    return self.send_json(200, {"state": read_state()})
                save_revision(db, f"{status}策略 #{policy_id} 前", stamp)
                db.execute("UPDATE policies SET status=? WHERE id=?", (status, policy_id))
                message = f'将策略「{row["name"]}」设为{status}'
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (message, "管理员", stamp))
        return self.send_json(200, {"state": read_state()})

    def preview(self) -> None:
        artifact = build_artifact()
        pending = [policy for policy in artifact["policies"] if policy["status"] == "待发布"]
        with connect() as db:
            current_config = capture_config(db)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"生成配置预览，包含 {len(pending)} 条待发布策略", "管理员", now_text()))
        engine_preview = compile_fragment(artifact)
        try:
            lab_config_preview = compile_lab_config(artifact, current_config["upstream_groups"], current_config["zones"])
        except ValueError as exc:
            lab_config_preview = {
                "target": "incomplete dnsdist candidate config",
                "complete_config": False,
                "runnable": False,
                "deployable": False,
                "listener": "127.0.0.1:5300",
                "backend_endpoints": {},
                "warnings": [f"无法生成完整 dnsdist 候选配置：{exc}", "期望配置 JSON 与规则片段仍可查看；请修复上游定义后重新预览。"],
                "config": "-- dnsdist candidate config unavailable; see the preview warnings.\n",
            }
        return self.send_json(200, {"passed": True, "pending_count": len(pending), "policies": pending, "artifact": artifact, "engine_preview": engine_preview, "dnsdist_lab_preview": lab_config_preview, "dnsdist_connected": None, "production_nodes_connected": None})

    def apply_pending(self) -> None:
        stamp = now_text()
        today = datetime.now().astimezone().date().isoformat()
        with connect() as db:
            pending = db.execute("SELECT * FROM policies WHERE status='待发布' AND (expires_on='' OR expires_on>=?) ORDER BY id", (today,)).fetchall()
            for row in pending:
                if row["action_type"] == "forward":
                    group = db.execute("SELECT servers_json FROM upstream_groups WHERE name=?", (row["target"],)).fetchone()
                    if group is None or not json.loads(group["servers_json"]):
                        raise ValueError(f"策略「{row['name']}」引用的上游组不可用。")
            if pending:
                save_revision(db, "本地 DNS 应用前", stamp)
                db.execute("UPDATE policies SET status='启用' WHERE status='待发布' AND (expires_on='' OR expires_on>=?)", (today,))
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"应用 {len(pending)} 条待发布策略到本机 DNS", "管理员", stamp))
        return self.send_json(200, {"state": read_state(), "applied_count": len(pending), "production_nodes_connected": None})

    def rollback(self, payload: dict) -> None:
        try:
            revision_id = int(payload.get("revision_id", 0))
        except (TypeError, ValueError):
            raise ValueError("快照 ID 必须是正整数。")
        if revision_id < 1:
            raise ValueError("请选择一个可用快照。")
        stamp = now_text()
        with connect() as db:
            revision = db.execute("SELECT config_json FROM revisions WHERE id=?", (revision_id,)).fetchone()
            if revision is None:
                return self.send_json(404, {"error": "快照不存在。"})
            config = normalize_config(json.loads(revision["config_json"]))
            save_revision(db, f"回滚至快照 #{revision_id} 前", stamp)
            restore_config(db, config)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"已回滚至配置快照 #{revision_id}", "管理员", stamp))
        return self.send_json(200, {"state": read_state(), "restored_revision": revision_id})

    def import_config(self, payload: dict) -> None:
        config = normalize_config(payload.get("config", payload))
        stamp = now_text()
        with connect() as db:
            save_revision(db, "导入配置前", stamp)
            restore_config(db, config)
            db.execute("INSERT INTO events(message,actor,created_at) VALUES(?,?,?)", (f"导入配置：{len(config['policies'])} 条策略、{len(config['upstream_groups'])} 个上游组", "管理员", stamp))
        return self.send_json(200, {"state": read_state(), "imported_policies": len(config["policies"]), "imported_upstreams": len(config["upstream_groups"]), "imported_zones": len(config["zones"])})


def _handle_sigterm(_signum, _frame) -> None:
    raise KeyboardInterrupt


def main() -> None:
    global RUNTIME
    init_db()
    server = ThreadingHTTPServer((API_HOST, PORT), Handler)
    from dns_runtime import DEFAULT_RECURSION_ALLOW_CIDRS, DnsRuntime
    try:
        allow_cidrs = tuple(value.strip() for value in os.environ.get("DNS_ALT_RECURSION_ALLOW_CIDRS", ",".join(DEFAULT_RECURSION_ALLOW_CIDRS)).split(",") if value.strip())
        RUNTIME = DnsRuntime(
            DB_PATH,
            DNS_HOST,
            DNS_PORT,
            recursion_allow_cidrs=allow_cidrs,
            dot_host=DOT_HOST,
            dot_port=DOT_PORT,
            dot_cert_file=DOT_CERT_FILE,
            dot_key_file=DOT_KEY_FILE,
            proxy_protocol=DNS_PROXY_PROTOCOL,
            query_log_retention_limit=QUERY_LOG_RETENTION_LIMIT,
            stream_worker_count=DNS_STREAM_WORKERS,
            udp_socket_receive_buffer_bytes=DNS_UDP_RECEIVE_BUFFER_BYTES,
            udp_worker_count=DNS_UDP_WORKERS,
        )
        RUNTIME.start()
    except Exception:
        server.server_close()
        raise
    signal.signal(signal.SIGTERM, _handle_sigterm)
    print(f"DNS Alternative console: http://127.0.0.1:{PORT}")
    print(f"DNS query endpoint: {dns_endpoint()} (UDP/TCP)")
    if RUNTIME.dot_server:
        print(f"DNS-over-TLS 查询入口：{RUNTIME.info()['dot_endpoint']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("MVP 服务已停止。")
    finally:
        server.server_close()
        if RUNTIME:
            RUNTIME.stop()
            RUNTIME = None


if __name__ == "__main__":
    main()
