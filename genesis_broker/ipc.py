# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Unix-domain-socket IPC (AF_UNIX only — this module never opens an inet socket).

Two sockets, each checked with the kernel's SO_PEERCRED (C6):
  research.sock  Proposals; peer must be the research uid.
  control.sock   Owner operations (activate / revoke / update_policy); peer must be the owner uid.

Framing: 4-byte big-endian length + JSON. Frames over 64 KiB are refused
before reading the body. At most 32 connections are served at once; the 33rd
gets {"code": "busy"} immediately.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import struct
import threading
from pathlib import Path
from typing import Optional

from .broker import Broker
from .canonical import strict_loads
from .errors import Deny, StartupRefused
from .peer import PeerCred
from .schema import MAX_MESSAGE

MAX_INFLIGHT = 32
RECV_TIMEOUT_S = 5.0
_CRED = struct.Struct("3i")


def peer_cred(sock: socket.socket) -> PeerCred:
    pid, uid, gid = _CRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size))
    return PeerCred(pid, uid, gid)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed mid-frame")
        buf += chunk
    return bytes(buf)


def read_frame(sock: socket.socket, limit: int = MAX_MESSAGE) -> bytes:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > limit:
        raise Deny("oversized", f"frame of {n} bytes > {limit}")
    return _recv_exact(sock, n)


def write_frame(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def client_request(path: str | Path, payload: bytes | dict, timeout: float = 10.0) -> dict:
    """Research/owner side helper."""
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(path))
        s.sendall(struct.pack(">I", len(raw)) + raw)
        (n,) = struct.unpack(">I", _recv_exact(s, 4))
        return json.loads(_recv_exact(s, n))


class BrokerServer:
    def __init__(self, broker: Broker, socket_dir: str | Path, research_gid: int, owner_gid: int,
                 max_inflight: int = MAX_INFLIGHT):
        self.broker = broker
        self.dir = Path(socket_dir)
        self.research_gid, self.owner_gid = research_gid, owner_gid
        self.slots = threading.BoundedSemaphore(max_inflight)
        self._socks: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()

    @property
    def research_path(self) -> Path:
        return self.dir / "research.sock"

    @property
    def control_path(self) -> Path:
        return self.dir / "control.sock"

    def _check_dir(self) -> None:
        st = self.dir.stat()
        if st.st_uid != os.geteuid():
            raise StartupRefused("socket dir must be owned by the broker uid")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise StartupRefused("socket dir must not be group/other writable (research must not create files)")

    def _bind(self, path: Path, gid: int) -> socket.socket:
        if path.exists() or path.is_symlink():
            path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(path))
        os.chown(path, os.geteuid(), gid)
        os.chmod(path, 0o660)                   # connect needs write on the socket file
        s.listen(MAX_INFLIGHT * 2)
        s.settimeout(0.2)
        return s

    def start(self) -> None:
        if not self.broker.started:
            raise StartupRefused("start the Broker before the IPC server")
        self._check_dir()
        for path, gid, kind in ((self.research_path, self.research_gid, "research"),
                                (self.control_path, self.owner_gid, "control")):
            s = self._bind(path, gid)
            self._socks.append(s)
            t = threading.Thread(target=self._accept_loop, args=(s, kind), daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)
        for s in self._socks:
            s.close()
        for p in (self.research_path, self.control_path):
            if p.exists():
                p.unlink()

    def _accept_loop(self, srv: socket.socket, kind: str) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            if not self.slots.acquire(blocking=False):
                try:
                    conn.settimeout(1.0)
                    write_frame(conn, {"ok": False, "code": "busy", "detail": "too many in-flight requests"})
                except OSError:
                    pass
                conn.close()
                continue
            threading.Thread(target=self._serve, args=(conn, kind), daemon=True).start()

    def _serve(self, conn: socket.socket, kind: str) -> None:
        try:
            conn.settimeout(RECV_TIMEOUT_S)
            peer = peer_cred(conn)
            try:
                if kind == "research":
                    if peer.uid != self.broker.cfg.research_uid:
                        raise Deny("unauthorized_peer", f"uid {peer.uid} on research socket")
                    resp = self.broker.handle(read_frame(conn), peer)
                else:
                    resp = self._control(read_frame(conn), peer)
            except Deny as d:
                resp = self.broker._deny(d, None, peer)
            write_frame(conn, resp)
        except (OSError, ConnectionError, struct.error):
            pass
        finally:
            conn.close()
            self.slots.release()

    def _control(self, raw: bytes, peer: PeerCred) -> dict:
        if peer.uid != self.broker.cfg.owner_uid:
            raise Deny("unauthorized_peer", f"uid {peer.uid} on control socket")
        msg = strict_loads(raw)
        if not isinstance(msg, dict) or set(msg) != {"op", "envelope"}:
            raise Deny("schema", "control message must be exactly {op, envelope}")
        op: Optional[str] = msg["op"] if isinstance(msg["op"], str) else None
        fn = {"activate": self.broker.activate_session, "revoke": self.broker.revoke,
              "update_policy": self.broker.update_policy}.get(op or "")
        if fn is None:
            raise Deny("schema", "unknown control op")
        return fn(msg["envelope"])
