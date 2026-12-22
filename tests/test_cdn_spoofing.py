from detection.dns_verifier import DnsVerifier  # noqa: F401 (ensures module imports)
from tests.test_blocking import build, flood, warm_up


def test_forged_forwarded_header_cannot_borrow_a_verified_identity(tmp_path):
    app, clock, client = build(tmp_path)  # hops = 0: direct peer is the identity
    app.extensions["verifier"].record("198.51.100.70")
    attacker = {"REMOTE_ADDR": "198.51.100.99"}
    warm_up(client, clock, attacker)
    flood(client, clock, attacker, windows=3, headers={"X-Forwarded-For": "198.51.100.70"})
    blocked = {b["ip"] for b in app.extensions["db"].query("SELECT ip FROM blocked_ips WHERE active=1")}
    assert blocked == {"198.51.100.99"}


def test_spoofed_left_entry_ignored_behind_proxy(tmp_path):
    app, clock, client = build(tmp_path, TRUSTED_PROXY_HOPS=1)
    app.extensions["verifier"].record("198.51.100.70")
    proxy = {"REMOTE_ADDR": "127.0.0.1"}
    header = {"X-Forwarded-For": "198.51.100.70, 203.0.113.5"}  # real client is the last entry
    for _ in range(8):  # warm up as the same real client, with the same forged header
        for _ in range(3):
            client.get("/", environ_base=proxy, headers=header)
        clock.now += 3
    flood(client, clock, proxy, windows=3, headers=header)
    blocked = {b["ip"] for b in app.extensions["db"].query("SELECT ip FROM blocked_ips WHERE active=1")}
    assert blocked == {"203.0.113.5"}


def test_baseline_freezes_during_attack_and_resumes_after_verified_quiet(tmp_path):
    app, clock, client = build(tmp_path)
    env = {"REMOTE_ADDR": "198.51.100.80"}
    verifier = app.extensions["verifier"]
    verifier.record("198.51.100.80")
    monitor = app.extensions["monitor"]
    warm_up(client, clock, env)
    flood(client, clock, env, windows=3)
    state = monitor.states["198.51.100.80"]
    assert state.frozen
    history_during_attack = list(state.history)
    flood(client, clock, env, windows=1)
    assert list(state.history) == history_during_attack  # baseline not polluted
    for _ in range(app.extensions["monitor"].cfg.PAUSE_RESUME_WINDOWS):
        client.get("/", environ_base=env)
        clock.now += 3
    assert not state.frozen
    actions = {e["action"] for e in app.extensions["db"].query("SELECT action FROM mitigation_events")}
    assert {"BASELINE_FROZEN", "BASELINE_RESUMED", "VERIFIED_LEGIT"} <= actions
