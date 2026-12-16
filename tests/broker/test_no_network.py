# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Completion criterion: no real network capability exists in the Phase 1 runtime.

Static: no HTTP/TLS/inet code in genesis_broker; `socket` only in ipc.py and only
AF_UNIX; no Transport implementation shipped in the package.
Dynamic: a full allowed flow under a CPython audit hook records zero inet
connects, zero DNS lookups and zero inet socket creations."""
from __future__ import annotations

import ast
import socket
import sys
import threading
from pathlib import Path

from .conftest import RESEARCH, proposal

PKG = Path(__file__).resolve().parents[2] / "genesis_broker"
FORBIDDEN_MODULES = {"http", "ssl", "requests", "httpx", "aiohttp", "urllib3", "ftplib", "smtplib",
                     "telnetlib", "asyncio", "selectors", "xmlrpc", "socketserver", "urllib.request",
                     "poplib", "imaplib", "nntplib"}
FORBIDDEN_NAMES = {"create_connection", "AF_INET", "AF_INET6", "getaddrinfo", "gethostbyname",
                   "urlopen", "HTTPSConnection", "HTTPConnection", "create_default_context"}


def _modules():
    return {p.name: ast.parse(p.read_text()) for p in PKG.glob("*.py")}


def test_no_network_imports():
    for name, tree in _modules().items():
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [node.module or ""]
            for m in mods:
                assert not any(m == f or m.startswith(f + ".") for f in FORBIDDEN_MODULES), (name, m)
                if m == "socket":
                    assert name == "ipc.py", f"{name} imports socket"
                if m.startswith("urllib"):
                    assert m == "urllib.parse", (name, m)


def test_no_inet_names_and_only_af_unix():
    for name, tree in _modules().items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr not in FORBIDDEN_NAMES, (name, node.attr)
            if isinstance(node, ast.Name):
                assert node.id not in FORBIDDEN_NAMES, (name, node.id)
    ipc = (PKG / "ipc.py").read_text()
    assert ipc.count("socket.socket(") == ipc.count("socket.socket(socket.AF_UNIX")


def test_package_ships_no_transport_implementation():
    for name, tree in _modules().items():
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name != "Transport":
                methods = {n.name for n in node.body if isinstance(n, ast.FunctionDef)}
                assert "send" not in methods, f"{name}:{node.name} implements send()"


_EVENTS: list = []
_ON = threading.Event()


def _hook(event, args):
    if not _ON.is_set():
        return
    if event == "socket.connect" and not isinstance(args[1], (str, bytes)):
        _EVENTS.append((event, args[1]))
    elif event == "socket.getaddrinfo" or event == "socket.gethostbyname":
        _EVENTS.append((event, args[0]))
    elif event == "socket.__new__" and args[1] in (socket.AF_INET, socket.AF_INET6):
        _EVENTS.append((event, args[1]))


sys.addaudithook(_hook)


def test_full_flow_opens_no_inet_socket(running):
    env, b, t, sid = running
    sids = [sid]                                     # F6: one allowed request per session
    for _ in range(4):
        g = env.grant()
        assert b.activate_session(g)["ok"]
        sids.append(g["payload"]["session_id"])
    _EVENTS.clear()
    _ON.set()
    try:
        for s in sids:
            assert b.handle(proposal(s), RESEARCH)["ok"]
        b.handle(proposal(sid, url="https://unlisted.example.org/"), RESEARCH)
        b.revoke(env.revocation("session", sid))
    finally:
        _ON.clear()
    assert _EVENTS == [] and len(t.calls) == 5
