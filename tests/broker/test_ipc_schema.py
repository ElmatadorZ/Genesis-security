# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""IPC contract: strict schema, intent allowlist, size limits, URL rules.
Acceptance: malformed / oversized proposals are refused and nothing is sent."""
from __future__ import annotations

import json

import pytest

from genesis_broker.errors import Deny
from genesis_broker.schema import MAX_MESSAGE, parse_proposal, parse_url

from .conftest import RESEARCH, proposal


def _code(fn, *a):
    with pytest.raises(Deny) as e:
        fn(*a)
    return e.value.code


def test_valid_proposal_parses():
    p = parse_proposal(proposal("s-abcdef123456"))
    assert (p.host, p.port, p.intent) == ("app.example.com", 443, "http_get")


@pytest.mark.parametrize("raw,code", [
    (b"{", "schema"),
    (b"\xff\xfe{}", "schema"),
    (b"[]", "schema"),
    (b'{"v":1,"v":1}', "schema"),                                   # duplicate key
    (b'{"a":NaN}', "schema"),
    (b"[" * 1000 + b"]" * 1000, "schema"),                          # deep nesting
    (b" " * (MAX_MESSAGE + 1), "oversized"),
])
def test_malformed_and_oversized(raw, code):
    assert _code(parse_proposal, raw) == code


@pytest.mark.parametrize("field", ["origin_tier", "tier", "ctx", "agent", "tool", "owner_approval", "approved"])
def test_extra_fields_cannot_claim_authority(field):
    """Spike case 7: a research process has no way to say 'I am T1'."""
    assert _code(parse_proposal, proposal("s-abcdef123456", **{field: 1})) == "schema"


def test_missing_field_rejected():
    d = json.loads(proposal("s-abcdef123456"))
    del d["purpose"]
    assert _code(parse_proposal, json.dumps(d).encode()) == "schema"


@pytest.mark.parametrize("over,code", [
    ({"v": 2}, "schema"), ({"v": True}, "schema"), ({"nonce": "short"}, "schema"),
    ({"nonce": "A" * 32}, "schema"), ({"ts": "now"}, "schema"), ({"session_id": "x"}, "schema"),
    ({"intent": "http_post"}, "intent"), ({"intent": "shell_exec"}, "intent"),
    ({"body": "x=1"}, "schema"), ({"purpose": "p" * 201}, "schema"),
])
def test_field_rules(over, code):
    d = json.loads(proposal("s-abcdef123456"))
    d.update(over)
    assert _code(parse_proposal, json.dumps(d).encode()) == code


@pytest.mark.parametrize("headers", [
    {"Host": "evil.example.net"}, {"Proxy-Authorization": "x"}, {"X-Forwarded-For": "1.2.3.4"},
    {"Transfer-Encoding": "chunked"}, {"X-A": "a\r\nInjected: 1"}, {"bad name": "x"},
    {f"X-H{i}": "v" for i in range(21)},
])
def test_header_rules(headers):
    assert _code(parse_proposal, proposal("s-abcdef123456", headers=headers)) in ("header", "schema")


@pytest.mark.parametrize("url", [
    "http://app.example.com/",                     # not https
    "https://user:pw@app.example.com/",            # userinfo
    "https://app.example.com/#frag",
    "https://10.0.0.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://2130706433/",
    "https://*.example.com/", "https://APP.example.com/", "https://app.example.com./",
    "https://app%2eexample.com/", "https://app.example.com\\@evil.net/",
    "app.example.com/v1",                          # spike case 4/5: bare host, no scheme
    "//app.example.com/v1", "https://app.example.com/a b", "https://localhost/",
    "https://app.example.com:99999/",
])
def test_url_rules(url):
    assert _code(parse_url, url) == "url"


def test_explicit_port_is_parsed_not_ignored():
    assert parse_url("https://app.example.com:8443/x") == ("app.example.com", 8443)


def test_broker_refuses_and_audits_malformed(running):
    env, b, t, sid = running
    for raw in (b"{", proposal(sid, origin_tier=1), b" " * (MAX_MESSAGE + 1)):
        assert b.handle(raw, RESEARCH)["ok"] is False
    assert t.calls == []
    denied = [e for e in env.audit_events() if e["event"] == "broker.denied"]
    assert {e["payload"]["code"] for e in denied} >= {"schema", "oversized"}
