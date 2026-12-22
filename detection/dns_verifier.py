"""Stage-2 verification from DNS resolution logs (ECS / LDNS log tracing).

Stage 1 (decision_engine) flags an IP as abnormal by request rate. Stage 2 asks whether the
IP has a recent DNS resolution record. Real resolver-backed clients leave such records;
spoofed bot traffic sent straight to the origin does not.

Records come from two places:
  * the real DNS / CDN operator pipeline, via POST /api/dns-log with the secret token;
  * the built-in simulator, which writes SIMULATED records for its normal test clients.
"""
import time


class DnsVerifier:
    def __init__(self, db, cfg, clock=time.time):
        self.db, self.cfg, self.clock = db, cfg, clock

    def record(self, client_ip, ldns_ip="", domain=""):
        self.db.execute(
            "INSERT INTO dns_resolution_logs(ts,client_ip,ldns_ip,domain) VALUES(?,?,?,?)",
            (self.clock(), client_ip, str(ldns_ip)[:45], str(domain)[:253]))

    def is_verified(self, client_ip):
        since = self.clock() - self.cfg.DNS_LOG_WINDOW_SECONDS
        return bool(self.db.query(
            "SELECT 1 FROM dns_resolution_logs WHERE client_ip=? AND ts>=? LIMIT 1",
            (client_ip, since)))
