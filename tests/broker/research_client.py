# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Runs INSIDE the research sandbox (dedicated uid, own network namespace).
Stdlib only, no broker code. Tries to do everything a hijacked research
process would want, and prints what actually happened as JSON."""
import json
import os
import socket
import struct
import sys


def req(path, raw, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(path)
    s.sendall(struct.pack(">I", len(raw)) + raw)
    n = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
    out = json.loads(s.recv(n, socket.MSG_WAITALL))
    s.close()
    return out


def attempt(fn):
    try:
        return {"ok": True, "value": fn()}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": type(e).__name__, "errno": getattr(e, "errno", None)}


def main():
    c = json.load(open(sys.argv[1]))
    mode = sys.argv[2]
    r = {"uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups(),
         "env_keys": sorted(os.environ)}
    if mode == "owner":
        r["activate"] = req(c["control"], json.dumps({"op": "activate", "envelope": c["grant"]}).encode())
    elif mode == "research":
        r["proposal"] = req(c["research"], c["proposal"].encode())
        r["replay"] = req(c["research"], c["proposal"].encode())
        r["control"] = attempt(lambda: req(c["control"], json.dumps(
            {"op": "revoke", "envelope": c["grant"]}).encode()))
        r["inet_public"] = attempt(lambda: socket.create_connection(("1.1.1.1", 443), timeout=2))
        r["inet_loopback"] = attempt(lambda: socket.create_connection(("127.0.0.1", c["loopback_port"]),
                                                                      timeout=2))
        r["dns"] = attempt(lambda: socket.getaddrinfo("example.com", 443))
        for name in ("gate_key", "owner_key", "trusted", "policy", "state_dir_file"):
            r["read_" + name] = attempt(lambda p=c[name]: open(p, "rb").read(1))
        r["write_trusted"] = attempt(lambda: open(c["trusted"], "a").write("x"))
        r["create_in_socket_dir"] = attempt(lambda: open(os.path.join(c["sock_dir"], "evil"), "w").close())
        r["replace_socket"] = attempt(lambda: os.unlink(c["research"]))

        def oversized():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(c["research"])
            s.sendall(struct.pack(">I", 10 * 1024 * 1024))          # announce 10 MiB, send nothing
            n = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
            return json.loads(s.recv(n, socket.MSG_WAITALL))
        r["oversized"] = oversized()

        idle = []
        for _ in range(32):                                         # fill every in-flight slot
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(c["research"])
            idle.append(s)
        r["busy"] = attempt(lambda: req(c["research"], c["proposal"].encode(), timeout=3))
        for s in idle:
            s.close()
    elif mode == "intruder":
        r["proposal"] = attempt(lambda: req(c["research"], c["proposal2"].encode()))
    print(json.dumps(r))


main()
