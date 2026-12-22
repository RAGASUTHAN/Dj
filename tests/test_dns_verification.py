from tests.test_blocking import build, flood, warm_up


def test_verified_client_is_not_blocked_even_when_flooding(tmp_path):
    app, clock, client = build(tmp_path)
    env = {"REMOTE_ADDR": "198.51.100.40"}
    app.extensions["verifier"].record("198.51.100.40", domain="example.test")
    warm_up(client, clock, env)
    codes = flood(client, clock, env, windows=4)
    assert 403 not in codes
    actions = {e["action"] for e in app.extensions["db"].query("SELECT action FROM mitigation_events")}
    assert "VERIFIED_LEGIT" in actions
    assert app.extensions["db"].query("SELECT 1 FROM blocked_ips WHERE active=1") == []


def test_flood_without_dns_record_is_still_blocked(tmp_path):
    app, clock, client = build(tmp_path)
    env = {"REMOTE_ADDR": "198.51.100.41"}
    warm_up(client, clock, env)
    flood(client, clock, env, windows=3)
    assert app.extensions["db"].query(
        "SELECT 1 FROM blocked_ips WHERE ip='198.51.100.41' AND active=1")


def test_verified_and_unverified_clients_are_separated(tmp_path):
    app, clock, client = build(tmp_path)
    app.extensions["verifier"].record("198.51.100.50")
    warm_up(client, clock, {"REMOTE_ADDR": "198.51.100.50"})
    warm_up(client, clock, {"REMOTE_ADDR": "198.51.100.51"})
    flood(client, clock, {"REMOTE_ADDR": "198.51.100.50"}, windows=3)
    flood(client, clock, {"REMOTE_ADDR": "198.51.100.51"}, windows=3)
    blocked = {b["ip"] for b in app.extensions["db"].query("SELECT ip FROM blocked_ips WHERE active=1")}
    assert blocked == {"198.51.100.51"}


def test_dns_record_expires_after_window(tmp_path):
    app, clock, client = build(tmp_path)
    verifier = app.extensions["verifier"]
    verifier.record("198.51.100.60")
    assert verifier.is_verified("198.51.100.60")
    clock.now += app.extensions["monitor"].cfg.DNS_LOG_WINDOW_SECONDS + 1
    assert not verifier.is_verified("198.51.100.60")


def test_dns_ingest_requires_token_and_validates(tmp_path):
    app, clock, client = build(tmp_path, DNS_LOG_TOKEN="ingest-secret-123")
    body = {"records": [{"client_ip": "198.51.100.61", "ldns_ip": "203.0.113.1", "domain": "site.test"}]}
    assert client.post("/api/dns-log", json=body).status_code == 401
    assert client.post("/api/dns-log", json=body, headers={"X-DNS-Token": "wrong"}).status_code == 401
    ok = client.post("/api/dns-log", json=body, headers={"X-DNS-Token": "ingest-secret-123"})
    assert ok.status_code == 200 and ok.get_json()["stored"] == 1
    assert app.extensions["verifier"].is_verified("198.51.100.61")
    bad = client.post("/api/dns-log", json={"records": [{"client_ip": "not-an-ip"}]},
                      headers={"X-DNS-Token": "ingest-secret-123"})
    assert bad.status_code == 400
    empty = client.post("/api/dns-log", json={"records": []}, headers={"X-DNS-Token": "ingest-secret-123"})
    assert empty.status_code == 400


def test_ingest_disabled_without_token(tmp_path):
    app, clock, client = build(tmp_path)
    body = {"records": [{"client_ip": "198.51.100.62"}]}
    assert client.post("/api/dns-log", json=body, headers={"X-DNS-Token": ""}).status_code == 401
