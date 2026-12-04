#!/usr/bin/env python3
"""Verify the container's DNS service through host loopback port 53."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

import dns.message
import dns.query
import dns.rcode


BASE_URL = "http://127.0.0.1:8765"
DOMAIN = "port53.example.test."
EXPECTED_ADDRESS = "192.0.2.53"


def post(path: str, payload: dict) -> dict:
    request = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {path} returned HTTP {error.code}: {detail}") from error


deadline = time.monotonic() + 45
while True:
    try:
        with urllib.request.urlopen(f"{BASE_URL}/api/health", timeout=2) as response:
            if response.status == 200:
                break
    except urllib.error.HTTPError as error:
        if error.code != 503:
            raise
    except OSError:
        pass
    if time.monotonic() >= deadline:
        raise TimeoutError("DNS Alternative API did not become healthy within 45 seconds.")
    time.sleep(1)

created = post(
    "/api/policies",
    {
        "name": "CI host port 53",
        "domain": DOMAIN,
        "network": "0.0.0.0/0",
        "line": "内网",
        "action_type": "answer",
        "target": EXPECTED_ADDRESS,
        "priority": 1000,
        "ttl": 30,
    },
)
post(f"/api/policies/{created['policy']['id']}/enable", {})

for transport in (dns.query.udp, dns.query.tcp):
    response = transport(dns.message.make_query(DOMAIN, "A"), "127.0.0.1", port=53, timeout=5)
    if response.rcode() != dns.rcode.NOERROR:
        raise AssertionError(f"{transport.__name__} returned {dns.rcode.to_text(response.rcode())}")
    addresses = [record.address for rrset in response.answer for record in rrset]
    if addresses != [EXPECTED_ADDRESS]:
        raise AssertionError(f"{transport.__name__} returned unexpected addresses: {addresses}")
    print(f"{transport.__name__}: host port 53 returned {EXPECTED_ADDRESS}")
