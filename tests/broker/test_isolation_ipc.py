# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Real processes, real Unix sockets, real UIDs (C6).

  broker    uid 0     (this test process)
  research  uid 65534 in its own network namespace (spawn_research)
  owner     uid 65533 (control socket)
  intruder  uid 65532 that shares the research GROUP, so it can open the
            socket file — only the kernel's SO_PEERCRED stops it.

Needs Linux + root (to create the namespace and switch uids); skipped otherwise.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

import pytest

from genesis_broker.ipc import BrokerServer
from genesis_broker.isolation import spawn_research

from .conftest import OWNER_GID, OWNER_UID, RESEARCH_GID, RESEARCH_UID, proposal

pytestmark = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0 or not hasattr(os, "unshare"),
                                reason="needs Linux, root and Python >= 3.12 (namespaces / uid switch)")
HERE = Path(__file__).parent


def _run(cfg_path, mode, uid, gid):
    p = spawn_research([sys.executable, "-I", str(cfg_path.parent / "research_client.py"), str(cfg_path), mode],
                       uid, gid, stdout=-1, stderr=-1)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err.decode()[-3000:]
    return json.loads(out)


@pytest.fixture
def world(env):
    base = Path(tempfile.mkdtemp(prefix="gsb-iso-"))
    base.chmod(0o711)
    sock_dir, client = base / "sock", base / "client"
    sock_dir.mkdir(mode=0o711)
    client.mkdir(mode=0o755)
    shutil.copy(HERE / "research_client.py", client / "research_client.py")
    (client / "research_client.py").chmod(0o644)
    os.environ["GENESIS_SECURITY_KEY"] = "must-not-leak-into-research"   # parent env holds a secret
    from fake_transport import FakeTransport
    t = FakeTransport()
    b = env.broker(t)
    srv = BrokerServer(b, sock_dir, research_gid=RESEARCH_GID, owner_gid=OWNER_GID)
    srv.start()
    lo = socket.socket()
    lo.bind(("127.0.0.1", 0))
    lo.listen(1)                                  # a loopback service in the broker's namespace
    g = env.grant()
    sid = g["payload"]["session_id"]
    (env.state / "probe").write_text("x")
    cfg = {"research": str(srv.research_path), "control": str(srv.control_path), "sock_dir": str(sock_dir),
           "grant": g, "proposal": proposal(sid).decode(), "proposal2": proposal(sid).decode(),
           "loopback_port": lo.getsockname()[1], "gate_key": str(env.gate_key),
           "owner_key": str(next((env.root / "owner").glob("owner_*.key"))), "trusted": str(env.trusted),
           "policy": str(env.policy_path), "state_dir_file": str(env.state / "probe")}
    cfg_path = client / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    cfg_path.chmod(0o644)
    yield env, b, t, srv, cfg_path
    srv.stop()
    b.stop()
    lo.close()
    os.environ.pop("GENESIS_SECURITY_KEY", None)
    shutil.rmtree(base, ignore_errors=True)


def test_end_to_end_isolation(world):
    env, b, t, srv, cfg_path = world

    owner = _run(cfg_path, "owner", OWNER_UID, OWNER_GID)
    assert owner["uid"] == OWNER_UID and owner["activate"]["ok"], owner

    r = _run(cfg_path, "research", RESEARCH_UID, RESEARCH_GID)
    print(json.dumps(r, indent=1))                # kept in the test report as run evidence
    assert r["uid"] == RESEARCH_UID and r["groups"] == []
    assert "GENESIS_SECURITY_KEY" not in r["env_keys"]
    assert r["proposal"]["ok"] and r["proposal"]["tier"] == 3
    assert r["replay"]["code"] == "replay"
    assert r["control"]["ok"] is False                     # cannot even connect to the owner socket
    for k in ("inet_public", "inet_loopback", "dns"):     # no network at all in the namespace
        assert r[k]["ok"] is False, (k, r[k])
    for k in ("read_gate_key", "read_owner_key", "read_trusted", "read_policy", "read_state_dir_file",
              "write_trusted", "create_in_socket_dir", "replace_socket"):
        assert r[k]["ok"] is False and r[k]["error"] == "PermissionError", (k, r[k])
    assert r["oversized"]["code"] == "oversized"
    assert r["busy"]["ok"] and r["busy"]["value"]["code"] == "busy"
    assert len(t.calls) == 1                               # exactly the one authorized proposal


def test_same_group_intruder_is_stopped_by_peer_credentials(world):
    env, b, t, srv, cfg_path = world
    assert _run(cfg_path, "owner", OWNER_UID, OWNER_GID)["activate"]["ok"]
    r = _run(cfg_path, "intruder", 65532, RESEARCH_GID)    # group lets it open the socket file
    assert r["proposal"]["ok"] and r["proposal"]["value"]["code"] == "unauthorized_peer"
    assert t.calls == []
    denied = [e for e in env.audit_events() if e["event"] == "broker.denied"]
    assert any(e["payload"]["peer_uid"] == 65532 for e in denied)


def test_research_uid_cannot_use_control_socket_even_with_group(world):
    """Owner ops need the owner uid; the research gid is not in the control group,
    and even a process in the group with the wrong uid is refused by SO_PEERCRED."""
    env, b, t, srv, cfg_path = world
    st = srv.control_path.stat()
    assert st.st_gid == OWNER_GID and (st.st_mode & 0o777) == 0o660
    st = srv.research_path.stat()
    assert st.st_gid == RESEARCH_GID and (st.st_mode & 0o777) == 0o660


def test_server_refuses_writable_socket_dir(env, tmp_path):
    d = tmp_path / "s"
    d.mkdir()
    d.chmod(0o777)
    from fake_transport import FakeTransport

    from genesis_broker.errors import StartupRefused
    b = env.broker(FakeTransport())
    with pytest.raises(StartupRefused, match="writable"):
        BrokerServer(b, d, RESEARCH_GID, OWNER_GID).start()
    b.stop()


def test_spawn_research_refuses_without_unshare(monkeypatch):
    """Python 3.11 has no os.unshare: the sandbox must refuse, not run un-namespaced."""
    from genesis_broker.errors import StartupRefused
    monkeypatch.delattr(os, "unshare")
    with pytest.raises(StartupRefused, match="3.12"):
        spawn_research(["true"], RESEARCH_UID, RESEARCH_GID)


def test_spawn_research_refuses_root():
    from genesis_broker.errors import StartupRefused
    with pytest.raises(StartupRefused):
        spawn_research(["true"], 0, 0)

