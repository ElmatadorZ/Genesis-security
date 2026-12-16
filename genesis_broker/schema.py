# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Strict Proposal schema (research → Broker).

There is deliberately no field for tier, ctx, agent name, tool name or owner
approval: anything not listed is rejected, so a research process cannot
claim T1 or smuggle gate context (spike case 7).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .canonical import strict_loads
from .errors import Deny
from .policy import ID_RE, valid_exact_host

PROPOSAL_KEYS = {"v", "session_id", "nonce", "ts", "intent", "url", "headers", "body", "purpose"}
MAX_MESSAGE = 64 * 1024
MAX_HEADERS = 20
MAX_URL = 2048
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~\-]{1,64}$")
URL_SAFE = re.compile(r"^[\x21-\x7e]+$")                  # printable ASCII, no spaces/controls
FORBIDDEN_HEADERS = {"host", "connection", "proxy-authorization", "proxy-connection", "keep-alive",
                     "transfer-encoding", "te", "trailer", "upgrade", "content-length", "expect",
                     "forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip"}
INTENT_METHOD = {"http_get": "GET", "http_head": "HEAD"}


@dataclass(frozen=True)
class Proposal:
    session_id: str
    nonce: str
    ts: float
    intent: str
    url: str
    host: str
    port: int
    headers: dict[str, str]
    purpose: str


def parse_url(url: object) -> tuple[str, int]:
    """https only, exact DNS host, no userinfo/fragment/IP literal. Returns (host, port)."""
    if not isinstance(url, str) or not 8 <= len(url) <= MAX_URL or not URL_SAFE.match(url):
        raise Deny("url", "url must be printable ASCII without spaces, ≤2048 chars")
    if "\\" in url:
        raise Deny("url", "backslash in url")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise Deny("url", "unparseable url") from None
    if "%" in parts.netloc:
        raise Deny("url", "percent-encoding in authority")
    if parts.scheme != "https":
        raise Deny("url", "scheme must be https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise Deny("url", "userinfo not allowed")
    if parts.fragment:
        raise Deny("url", "fragment not allowed")
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        raise Deny("url", "IP literal hosts are never authorized")
    except ValueError:
        pass
    if "*" in host or not valid_exact_host(host):
        raise Deny("url", "host is not an exact DNS name")
    netloc_host = parts.netloc.rsplit(":", 1)[0] if parts.port is not None else parts.netloc
    if netloc_host != host:                                 # uppercase / trailing dot / odd forms
        raise Deny("url", "host must be lowercase canonical form")
    return host, port if port is not None else 443


def parse_proposal(raw: bytes) -> Proposal:
    if len(raw) > MAX_MESSAGE:
        raise Deny("oversized", f"{len(raw)} bytes > {MAX_MESSAGE}")
    d = strict_loads(raw)
    if not isinstance(d, dict) or set(d) != PROPOSAL_KEYS:
        extra = sorted(set(d) - PROPOSAL_KEYS) if isinstance(d, dict) else []
        missing = sorted(PROPOSAL_KEYS - set(d)) if isinstance(d, dict) else []
        raise Deny("schema", f"fields must be exactly the proposal schema (extra={extra}, missing={missing})")
    if d["v"] != 1 or isinstance(d["v"], bool):
        raise Deny("schema", "v must be 1")
    if not isinstance(d["session_id"], str) or not ID_RE.match(d["session_id"]):
        raise Deny("schema", "bad session_id")
    if not isinstance(d["nonce"], str) or not NONCE_RE.match(d["nonce"]):
        raise Deny("schema", "nonce must be 32 lowercase hex chars")
    if not isinstance(d["ts"], (int, float)) or isinstance(d["ts"], bool):
        raise Deny("schema", "ts must be a number")
    if d["intent"] not in INTENT_METHOD:
        raise Deny("intent", f"intent not in v1 allowlist: {str(d['intent'])[:40]!r}")
    if d["body"] is not None:
        raise Deny("schema", "body must be null for GET/HEAD")
    if not isinstance(d["purpose"], str) or len(d["purpose"]) > 200:
        raise Deny("schema", "purpose must be a string ≤200 chars")
    h = d["headers"]
    if not isinstance(h, dict) or len(h) > MAX_HEADERS:
        raise Deny("schema", f"headers must be an object with ≤{MAX_HEADERS} entries")
    seen: set[str] = set()
    for k, v in h.items():
        if not isinstance(k, str) or not HEADER_NAME.match(k):
            raise Deny("header", "bad header name")
        lk = k.lower()
        if lk in seen:
            raise Deny("header", f"duplicate header {k}")
        seen.add(lk)
        if lk in FORBIDDEN_HEADERS or lk.startswith("proxy-"):
            raise Deny("header", f"header {k} is set by the broker only")
        if not isinstance(v, str) or len(v) > 1024 or any(c in v for c in "\r\n\x00"):
            raise Deny("header", f"bad value for header {k}")
    host, port = parse_url(d["url"])
    return Proposal(d["session_id"], d["nonce"], float(d["ts"]), d["intent"], d["url"], host, port,
                    dict(h), d["purpose"])
