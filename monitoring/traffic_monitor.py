"""Identify the client, count requests per window, run detection and block."""
import ipaddress
import threading
import time
from collections import deque

from detection.decision_engine import Result, evaluate
from mitigation.blocker import Blocker, normalize_ip
from mitigation.rate_limiter import RateLimiter

MAX_TRACKED_IPS = 5000


def client_identity(remote_addr, forwarded_for, trusted_proxies, hops=0):
    """Return (client_ip, certain).

    hops > 0: the app runs behind exactly `hops` proxies that each append the client IP to
    X-Forwarded-For. The entry `hops` from the right is the real client. Left entries are
    forgeable and ignored. If the header is too short, identity is uncertain.

    hops == 0: X-Forwarded-For is used only when the direct peer is a trusted proxy.
    """
    if hops > 0:
        peer = normalize_ip(remote_addr or "0.0.0.0")
        entries = [item.strip() for item in (forwarded_for or "").split(",") if item.strip()]
        if len(entries) >= hops:
            try:
                return normalize_ip(entries[-hops]), True
            except ValueError:
                pass
        return peer, False  # missing or malformed header: conservative short block

    networks = [ipaddress.ip_network(p, strict=False) for p in trusted_proxies]

    def trusted(ip):
        return any(ipaddress.ip_address(ip) in net for net in networks)

    peer = normalize_ip(remote_addr or "0.0.0.0")
    if not trusted(peer):
        # A forwarding header from an unknown peer suggests a shared, unconfigured proxy.
        return peer, not forwarded_for
    for item in reversed((forwarded_for or "").split(",")):
        try:
            candidate = normalize_ip(item)
        except ValueError:
            break
        if not trusted(candidate):
            return candidate, True
    return peer, False  # the proxy itself: protected, so it is never blocked


class IPState:
    def __init__(self, window, size):
        self.window = window
        self.count = 0
        self.history = deque(maxlen=size)
        self.worst = 0            # highest trigger count seen in this window
        self.streak = 0           # consecutive windows that met the block condition
        self.last_hit_window = None
        self.frozen = False       # baseline frozen while an attack is active (paper's rule)
        self.clean_verified = 0   # consecutive verified-quiet windows while frozen

    def advance(self, window):
        """Close finished windows. Anomalous windows are kept out of the baseline."""
        gap = window - self.window
        if gap <= 0:
            return
        if not self.frozen:
            if self.worst < 2:
                self.history.append(self.count)
            self.history.extend([0] * min(gap - 1, self.history.maxlen))
        self.window, self.count, self.worst = window, 0, 0


class TrafficMonitor:
    def __init__(self, db, cfg, clock=time.time, verifier=None):
        self.db, self.cfg, self.clock = db, cfg, clock
        self.verifier = verifier
        self.lock = threading.RLock()
        self.states = {}
        self.limiter = RateLimiter(cfg.RATE_LIMIT_REQUESTS, cfg.RATE_LIMIT_SECONDS, clock)
        self.blocker = Blocker(db, list(cfg.NEVER_BLOCK) + list(cfg.TRUSTED_PROXIES) + list(cfg.ALLOWLIST),
                               clock, on_release=self.reset_ip)

    def reset_ip(self, ip):
        """After an unblock, give the client a fresh start (the baseline is kept)."""
        with self.lock:
            state = self.states.get(ip)
            if state:
                state.count = state.worst = state.streak = 0
                state.last_hit_window = None
        self.limiter.reset(ip)

    def process(self, ip, certain, method, path):
        """Handle one incoming request. Returns (http_status, message)."""
        with self.lock:
            block = self.blocker.get_active(ip)
            if block:
                self._record(ip, method, path, "malicious", 403)
                return 403, "Your IP address is temporarily blocked."

            result = self._detect(ip, certain)
            if self.blocker.get_active(ip):
                status, message = 403, "Suspicious traffic detected. Your IP is now blocked."
            elif not self.blocker.is_protected(ip) and not self.limiter.allow(ip):
                status, message = 429, "Too many requests. Please slow down."
            else:
                status, message = 200, "OK"

            if status == 403:          # confirmed by the block policy
                kind = "malicious"
            elif result.triggers or status == 429:
                kind = "suspicious"
            else:
                kind = "normal"
            self._record(ip, method, path, kind, status)
            return status, message

    def _detect(self, ip, certain):
        cfg = self.cfg
        window = int(self.clock() // cfg.WINDOW_SECONDS)
        state = self.states.get(ip)
        if state is None:
            if len(self.states) >= MAX_TRACKED_IPS:
                self.states.pop(next(iter(self.states)))
            state = self.states[ip] = IPState(window, cfg.HISTORY_WINDOWS)
        state.advance(window)
        state.count += 1
        result = evaluate(list(state.history), state.count, cfg)

        if result.triggers >= cfg.BLOCK_MIN_TRIGGERS and not state.frozen:
            state.frozen = True
            state.clean_verified = 0
            self.blocker.log(ip, "BASELINE_FROZEN", "Attack suspected: baseline updates paused")
        elif state.frozen:
            quiet = result.triggers == 0
            verified = self.verifier is None or self.verifier.is_verified(ip)
            state.clean_verified = state.clean_verified + 1 if (quiet and verified) else 0
            if state.clean_verified >= cfg.PAUSE_RESUME_WINDOWS:
                state.frozen, state.clean_verified = False, 0
                self.blocker.log(ip, "BASELINE_RESUMED", "Verified quiet windows: baseline updates resumed")

        if result.triggers > state.worst:  # store once each time the risk level rises
            state.worst = result.triggers
            self._save_result(ip, result)

        if result.triggers >= cfg.BLOCK_MIN_TRIGGERS and state.last_hit_window != window:
            consecutive = state.last_hit_window == window - 1
            state.streak = state.streak + 1 if consecutive else 1
            state.last_hit_window = window
            if cfg.AUTO_BLOCK_ENABLED and state.streak >= cfg.BLOCK_CONFIRM_WINDOWS:
                if self.verifier and self.verifier.is_verified(ip):
                    # Stage 2: a DNS resolution record exists, so this is a real client.
                    self.blocker.log(ip, "VERIFIED_LEGIT",
                                     "Abnormal rate, but a DNS resolution record confirms the client; not blocked")
                    state.streak = 0
                else:
                    self._auto_block(ip, certain, result, state.streak)
        return result

    def _auto_block(self, ip, certain, result: Result, streak):
        seconds = self.cfg.BLOCK_SECONDS
        note = ""
        if not certain:
            seconds = min(seconds, self.cfg.UNCERTAIN_BLOCK_SECONDS)
            note = " [identity uncertain: short block]"
        if self.blocker.is_protected(ip):
            self.blocker.log(ip, "SKIPPED_PROTECTED", "Protected address was not blocked")
            return
        reason = (f"{result.triggers}/3 detectors in {streak} consecutive windows, "
                  f"{result.count} requests: {result.reason}{note}")
        self.blocker.block(ip, reason, seconds, "auto")

    def _save_result(self, ip, r):
        self.db.execute(
            "INSERT INTO detection_results(ts,ip,request_count,zscore,ewma,iqr,triggers,"
            "risk_level,reason) VALUES(?,?,?,?,?,?,?,?,?)",
            (self.clock(), ip, r.count, r.zscore, r.ewma, r.iqr, r.triggers, r.level, r.reason))

    def _record(self, ip, method, path, kind, status):
        now = self.clock()
        self.db.execute(
            "INSERT INTO request_history(ts,ip,method,path,classification,status) "
            "VALUES(?,?,?,?,?,?)", (now, ip, method[:10], path[:200], kind, status))
        # `kind` is one of three fixed strings chosen by this module (never user input).
        self.db.execute(
            f"INSERT INTO ip_statistics(ip,first_seen,last_seen,total,{kind}) VALUES(?,?,?,1,1) "
            f"ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, total=total+1, "
            f"{kind}={kind}+1", (ip, now, now))

    def maintenance(self):
        """Called every second by a background thread."""
        with self.lock:
            self.blocker.expire()
            self.limiter.prune()
            cfg, now = self.cfg, self.clock()
            oldest = int(now // cfg.WINDOW_SECONDS) - cfg.HISTORY_WINDOWS
            for ip in [k for k, s in self.states.items() if s.window < oldest]:
                del self.states[ip]
            cutoff = now - cfg.RETENTION_HOURS * 3600
            self.db.execute("DELETE FROM request_history WHERE ts<?", (cutoff,))
            self.db.execute("DELETE FROM detection_results WHERE ts<?", (cutoff,))
            self.db.execute("DELETE FROM dns_resolution_logs WHERE ts<?", (cutoff,))

    def snapshot(self):
        """Real data for the dashboard."""
        now = self.clock()
        totals = self.db.query(
            "SELECT COALESCE(SUM(total),0) total, COALESCE(SUM(normal),0) normal, "
            "COALESCE(SUM(suspicious),0) suspicious, COALESCE(SUM(malicious),0) malicious "
            "FROM ip_statistics")[0]
        blocks = self.blocker.listing()
        totals["blocked_count"] = sum(b["active"] for b in blocks)
        end = int(now)
        totals["rps"] = round(self.db.query(
            "SELECT COUNT(*) n FROM request_history WHERE ts>=? AND ts<?",
            (end - 5, end))[0]["n"] / 5, 1)
        series = {end - 60 + i: {"normal": 0, "suspicious": 0, "malicious": 0} for i in range(60)}
        for row in self.db.query(
                "SELECT CAST(ts AS INTEGER) sec, classification, COUNT(*) n FROM request_history "
                "WHERE ts>=? AND ts<? GROUP BY sec, classification", (end - 60, end)):
            series[row["sec"]][row["classification"]] = row["n"]
        suspicious = self.db.query(
            "SELECT d.*, s.total FROM detection_results d LEFT JOIN ip_statistics s ON s.ip=d.ip "
            "WHERE d.id IN (SELECT MAX(id) FROM detection_results WHERE ts>=? GROUP BY ip) "
            "ORDER BY d.ts DESC LIMIT 50", (now - 900,))
        active = {b["ip"] for b in blocks if b["active"]}
        for row in suspicious:
            row["blocked"] = row["ip"] in active
        return {
            "now": now,
            "totals": totals,
            "series": [{"t": t, **v} for t, v in series.items()],
            "suspicious": suspicious,
            "blocked": blocks,
            "clients": self.db.query("SELECT * FROM ip_statistics ORDER BY last_seen DESC LIMIT 20"),
            "events": self.db.query("SELECT * FROM mitigation_events ORDER BY id DESC LIMIT 20"),
        }
