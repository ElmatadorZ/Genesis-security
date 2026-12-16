# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""F4 — clock rollback.

Design: expiry is latched (terminal); every session also has a MONOTONIC deadline,
so moving the wall clock back cannot extend it; rate buckets and nonce windows use
the monotonic clock; a persisted wall-clock high-water mark catches a step back of
more than `clock_tolerance_s` (default 2 s) at run time → halt, and at start-up
(including after a reboot, where the monotonic clock restarts) → refuse to start.
"""
from __future__ import annotations

import json

import pytest
from fake_transport import FakeTransport

from genesis_broker.errors import StartupRefused

from .conftest import RESEARCH, proposal


def _session(b, env, **over):
    g = env.grant(**over)
    assert b.activate_session(g)["ok"]
    return g["payload"]["session_id"]


def test_rollback_after_expiry_does_not_revive(env):
    """The exact probe from the review: expire, then roll back → still expired."""
    b = env.broker()
    sid = _session(b, env)
    env.clock.advance(3601)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "expired"
    env.clock.set_wall(env.clock.t - 3601)         # beyond tolerance → also a halt
    r = b.handle(proposal(sid, ts=env.clock.t), RESEARCH)
    assert r["code"] in ("expired", "halted") and r.get("ok") is not True
    b.stop()


def test_expiry_is_latched_even_within_tolerance(env):
    b = env.broker()
    sid = _session(b, env, expires_at=env.clock.t + 10, not_before=env.clock.t - 1)
    env.clock.advance(10.5)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "expired"
    env.clock.set_wall(env.clock.t - 1.5)          # within the 2 s tolerance: no halt
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "expired"
    assert not b.halted
    assert b.sessions[sid].state == "expired"
    b.stop()


def test_rollback_before_expiry_cannot_extend_session(env):
    """Wall clock rolled back in small steps (each within tolerance) cannot buy more
    time: the monotonic deadline still ends the session on schedule."""
    t = FakeTransport()
    b = env.broker(t)
    sid = _session(b, env, expires_at=env.clock.t + 60, not_before=env.clock.t - 1)
    for _ in range(40):                            # 40 × (advance 2 s, step back 1.9 s)
        env.clock.advance(2.0)
        env.clock.set_wall(env.clock.t - 1.9)
    env.clock.advance(0.0)
    # wall clock has moved only ~4 s, monotonic 80 s: the session must be over
    assert env.clock.t - 1_800_000_000.0 < 10
    r = b.handle(proposal(sid, ts=env.clock.t), RESEARCH)
    assert r["code"] in ("expired", "halted")
    assert t.calls == []
    b.stop()


def test_rollback_beyond_tolerance_halts(env):
    t = FakeTransport()
    b = env.broker(t)
    sid = _session(b, env)
    env.clock.advance(100)
    env.clock.set_wall(env.clock.t - 30)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "halted"
    assert b.halted and (env.state / "HALTED").exists() and t.calls == []
    assert any(e["event"] == "broker.clock_rollback" for e in env.audit_events())
    b.stop()


def test_rollback_across_restart_refuses_start(env):
    b = env.broker()
    env.clock.advance(500)
    _session(b, env)                               # activation advances + persists the HWM
    b.stop()
    assert json.loads((env.state / "clock_hwm.json").read_text())["wall"] >= env.clock.t - 1
    env.clock.set_wall(env.clock.t - 120)          # "reboot" with an older wall clock
    env.clock.m = 5.0                              # monotonic restarts after reboot
    with pytest.raises(StartupRefused, match="clock rollback"):
        env.broker()


def test_small_step_back_within_tolerance_is_tolerated(env):
    b = env.broker()
    sid = _session(b, env)
    env.clock.advance(10)
    env.clock.set_wall(env.clock.t - 1.0)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["ok"]
    assert not b.halted
    b.stop()


def test_rate_refill_follows_monotonic_not_wall(env):
    env.write_policy(host_cap=1)
    t = FakeTransport()
    b = env.broker(t)
    s1, s2 = _session(b, env), _session(b, env)
    assert b.handle(proposal(s1), RESEARCH)["ok"]
    env.clock.t += 1.5                              # wall jumps forward, monotonic does not
    assert b.handle(proposal(s2, ts=env.clock.t), RESEARCH)["code"] == "rate"
    env.clock.m += 1.0                              # real elapsed time → refill
    assert b.handle(proposal(s2, ts=env.clock.t), RESEARCH)["ok"]
    assert len(t.calls) == 2
    b.stop()


def test_nonce_window_not_shortened_by_wall_rollback(env):
    """A nonce stays remembered for its monotonic window even if the wall clock moves."""
    b = env.broker()
    sid = _session(b, env, max_requests=10)
    n = "ef" * 16
    first = b.handle(proposal(sid, nonce=n, url="https://app.example.com:8443/"), RESEARCH)
    assert first["code"] == "scope"                  # denied, but its nonce is now burned
    env.clock.t += 290                               # wall forward (monotonic unchanged)
    env.clock.t -= 1.5                               # and slightly back, within tolerance
    assert b.handle(proposal(sid, nonce=n, ts=env.clock.t), RESEARCH)["code"] == "replay"
    b.stop()


def test_future_not_before_is_not_live_yet(env):
    b = env.broker()
    sid = _session(b, env, not_before=env.clock.t + 100, expires_at=env.clock.t + 200)
    assert b.handle(proposal(sid), RESEARCH)["code"] == "not_yet_valid"
    env.clock.advance(101)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["ok"]
    b.stop()


# ── round 2: idle detection by the background clock monitor ──
def _wait(pred, timeout=3.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return pred()


def _monitored(env, interval=0.02):
    from genesis_broker import Broker
    b = Broker(env.config(clock_monitor_interval_s=interval), FakeTransport())
    b.start()
    return b


def test_idle_rollback_halts_without_any_request(env):
    """Review round 2: no proposal, no activation — the monitor alone must halt."""
    b = _monitored(env)
    env.clock.advance(100)
    env.clock.set_wall(env.clock.t - 30)
    assert _wait(lambda: b.halted), "monitor did not halt on idle rollback"
    assert _wait(lambda: (env.state / "HALTED").exists())
    assert _wait(lambda: any(e["event"] == "broker.clock_rollback" for e in env.audit_events()))
    b.stop()


def test_idle_monitor_no_false_halt_while_time_passes(env):
    import time
    b = _monitored(env)
    for _ in range(20):
        env.clock.advance(5)                  # normal time flow, wall and monotonic together
        time.sleep(0.01)
    env.clock.set_wall(env.clock.t - 1.0)     # within tolerance
    time.sleep(0.1)
    assert not b.halted
    b.stop()


def test_idle_rollback_then_request_is_refused(env):
    t = FakeTransport()
    from genesis_broker import Broker
    b = Broker(env.config(clock_monitor_interval_s=0.02), t)
    b.start()
    sid = _session(b, env)
    env.clock.set_wall(env.clock.t - 60)
    assert _wait(lambda: b.halted)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "halted"
    assert t.calls == []
    b.stop()


def test_monitor_thread_stops_with_broker(env):
    import threading
    b = _monitored(env)
    assert any(th.name == "broker-clock-monitor" for th in threading.enumerate())
    b.stop()
    assert not any(th.name == "broker-clock-monitor" and th.is_alive() for th in threading.enumerate())
