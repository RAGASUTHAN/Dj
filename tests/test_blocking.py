import pytest

from app import create_app, set_password
from tests.helpers import FakeClock, make_config

ATTACKER = {"REMOTE_ADDR": "198.51.100.20"}


def build(tmp_path, **overrides):
    clock = FakeClock()
    app = create_app(make_config(tmp_path, **overrides), clock)
    app.testing = True
    set_password(app.extensions["db"], "admin", "test-password-1")
    return app, clock, app.test_client()


def warm_up(client, clock, env=ATTACKER, windows=8):
    for _ in range(windows):
        for _ in range(3):
            assert client.get("/", environ_base=env).status_code == 200
        clock.now += 3


def flood(client, clock, env=ATTACKER, windows=2, **kwargs):
    codes = []
    for _ in range(windows):
        codes += [client.get("/", environ_base=env, **kwargs).status_code for _ in range(40)]
        clock.now += 3
    return codes


def admin(client):
    client.get("/login")
    with client.session_transaction() as session:
        token = session["csrf"]
    response = client.post("/login", data={"username": "admin", "password": "test-password-1", "csrf": token})
    assert response.status_code == 302
    client.get("/admin")
    with client.session_transaction() as session:
        return {"X-CSRF-Token": session["csrf"]}


def test_detect_block_reject_and_auto_unblock(tmp_path):
    app, clock, client = build(tmp_path)
    warm_up(client, clock)
    first = flood(client, clock, windows=1)
    assert set(first) == {200}, "one window is not enough to confirm"
    assert 403 in flood(client, clock, windows=2)
    assert client.get("/protected", environ_base=ATTACKER).status_code == 403
    assert client.get("/", environ_base={"REMOTE_ADDR": "198.51.100.99"}).status_code == 200

    totals = app.extensions["monitor"].snapshot()["totals"]
    assert totals["suspicious"] > 0 and totals["malicious"] > 0
    assert totals["total"] == totals["normal"] + totals["suspicious"] + totals["malicious"]

    block = app.extensions["db"].query("SELECT * FROM blocked_ips WHERE active=1")[0]
    assert block["source"] == "auto" and "3/3 detectors" in block["reason"]
    assert block["expires_at"] - block["blocked_at"] == 60

    clock.now = block["expires_at"] + 1
    assert client.get("/", environ_base=ATTACKER).status_code == 200
    actions = {e["action"] for e in app.extensions["db"].query("SELECT action FROM mitigation_events")}
    assert {"AUTO_BLOCK", "AUTO_UNBLOCK"} <= actions
    for table in ("request_history", "ip_statistics", "detection_results"):
        assert app.extensions["db"].query(f"SELECT * FROM {table}")


def test_no_auto_block_during_warm_up_but_rate_limited(tmp_path):
    app, clock, client = build(tmp_path)
    codes = flood(client, clock, windows=5)
    assert 429 in codes and 403 not in codes


def test_protected_address_is_never_blocked(tmp_path):
    app, clock, client = build(tmp_path)
    env = {"REMOTE_ADDR": "127.0.0.1"}
    warm_up(client, clock, env)
    assert 403 not in flood(client, clock, env, windows=3)
    ok, message = app.extensions["monitor"].blocker.block("127.0.0.1", "test", 60)
    assert not ok and "protected" in message


def test_uncertain_identity_gets_short_block(tmp_path):
    app, clock, client = build(tmp_path)
    warm_up(client, clock)
    flood(client, clock, headers={"X-Forwarded-For": "1.2.3.4"}, windows=3)
    block = app.extensions["db"].query("SELECT * FROM blocked_ips")[0]
    assert block["ip"] == "198.51.100.20"
    assert block["expires_at"] - block["blocked_at"] == 20


def test_admin_manual_block_unblock_and_clear(tmp_path):
    app, clock, client = build(tmp_path)
    headers = admin(client)
    target = {"ip": "198.51.100.20", "seconds": 30}
    assert client.post("/api/block", json=target, headers=headers).status_code == 200
    assert client.post("/api/block", json=target, headers=headers).status_code == 409
    other = app.test_client()
    assert other.get("/", environ_base=ATTACKER).status_code == 403
    assert client.post("/api/unblock", json=target, headers=headers).status_code == 200
    assert other.get("/", environ_base=ATTACKER).status_code == 200
    assert "Cleared 1" in client.post("/api/clear-expired", headers=headers).get_json()["message"]
    assert client.get("/api/stats").get_json()["blocked"] == []


def test_admin_security_and_validation(tmp_path):
    app, clock, client = build(tmp_path)
    assert client.get("/api/stats").status_code == 401
    assert client.get("/admin").status_code == 302
    headers = admin(client)
    assert client.post("/api/block", json={"ip": "198.51.100.1"}).status_code == 400  # no CSRF
    for bad in ({"ip": "abc"}, {"ip": 5}, {"ip": "198.51.100.1", "seconds": -1},
                {"ip": "198.51.100.1", "seconds": "x"}):
        assert client.post("/api/block", json=bad, headers=headers).status_code == 400
    assert client.post("/api/block", json={"ip": "127.0.0.1"}, headers=headers).status_code == 409
    stored = app.extensions["db"].query("SELECT password_hash FROM admins")[0]["password_hash"]
    assert "test-password-1" not in stored


def test_login_lockout(tmp_path):
    app, clock, client = build(tmp_path)
    client.get("/login")
    with client.session_transaction() as session:
        token = session["csrf"]
    data = {"username": "admin", "password": "wrong", "csrf": token}
    codes = [client.post("/login", data=data).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_behind_proxy_attacker_identified_by_forwarded_ip(tmp_path):
    app, clock, client = build(tmp_path, TRUSTED_PROXY_HOPS=1)
    proxy = {"REMOTE_ADDR": "127.0.0.1"}  # what Render's proxy looks like to the app
    attacker = {"X-Forwarded-For": "203.0.113.50"}
    for _ in range(8):
        for _ in range(3):
            assert client.get("/", environ_base=proxy, headers=attacker).status_code == 200
        clock.now += 3
    codes = []
    for _ in range(3):
        codes += [client.get("/", environ_base=proxy, headers=attacker).status_code for _ in range(40)]
        clock.now += 3
    assert 403 in codes
    blocked = app.extensions["db"].query("SELECT ip FROM blocked_ips WHERE active=1")
    assert [b["ip"] for b in blocked] == ["203.0.113.50"]
    assert client.get("/", environ_base=proxy,
                      headers={"X-Forwarded-For": "198.51.100.3"}).status_code == 200


def test_allowlisted_user_never_blocked_or_limited(tmp_path):
    app, clock, client = build(tmp_path, ALLOWLIST=["198.51.100.77"])
    env = {"REMOTE_ADDR": "198.51.100.77"}
    warm_up(client, clock, env)
    codes = flood(client, clock, env, windows=4)
    assert set(codes) == {200}
    ok, _ = app.extensions["monitor"].blocker.block("198.51.100.77", "test", 60)
    assert not ok


def test_suspicious_ip_is_rate_limited_before_block(tmp_path):
    app, clock, client = build(tmp_path)
    warm_up(client, clock)
    flood(client, clock, windows=1)
    assert app.extensions["db"].query("SELECT 1 FROM blocked_ips") == []
