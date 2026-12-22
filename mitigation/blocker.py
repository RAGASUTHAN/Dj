"""Temporary IP blocklist stored in SQLite."""
import ipaddress
import sqlite3
import time

MAX_BLOCK_SECONDS = 86400


def normalize_ip(value):
    """Return the canonical text form of an IP address, or raise ValueError."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Invalid IP address")
    address = ipaddress.ip_address(value.strip())
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


class Blocker:
    def __init__(self, db, protected=(), clock=time.time, on_release=None):
        self.db, self.clock, self.on_release = db, clock, on_release
        self.protected = [ipaddress.ip_network(item, strict=False) for item in protected]

    def is_protected(self, ip):
        address = ipaddress.ip_address(ip)
        if address.is_unspecified or address.is_multicast:
            return True
        return any(address in network for network in self.protected)

    def log(self, ip, action, details):
        self.db.execute("INSERT INTO mitigation_events(ts,ip,action,details) VALUES(?,?,?,?)",
                        (self.clock(), ip, action, details))

    def block(self, ip, reason, seconds, source="auto"):
        """Block an IP. Returns (success, message)."""
        ip = normalize_ip(ip)
        if not 1 <= int(seconds) <= MAX_BLOCK_SECONDS:
            raise ValueError(f"Duration must be 1-{MAX_BLOCK_SECONDS} seconds")
        if self.is_protected(ip):
            return False, f"{ip} is protected (trusted infrastructure) and cannot be blocked"
        self.expire()
        now = self.clock()
        try:
            self.db.execute(
                "INSERT INTO blocked_ips(ip,reason,source,blocked_at,expires_at) VALUES(?,?,?,?,?)",
                (ip, reason[:500], source, now, now + int(seconds)))
        except sqlite3.IntegrityError:
            return False, f"{ip} is already blocked"
        self.log(ip, f"{source.upper()}_BLOCK", f"{int(seconds)}s: {reason[:500]}")
        return True, f"{ip} blocked for {int(seconds)} seconds"

    def get_active(self, ip):
        """Return the active block for this IP, or None. Expires old blocks first."""
        self.expire()
        rows = self.db.query("SELECT * FROM blocked_ips WHERE ip=? AND active=1", (ip,))
        return rows[0] if rows else None

    def _release(self, row, release_type, action):
        changed = self.db.execute(
            "UPDATE blocked_ips SET active=0, released_at=?, release_type=? WHERE id=? AND active=1",
            (self.clock(), release_type, row["id"]))
        if changed:
            self.log(row["ip"], action, f"Block released ({release_type})")
            if self.on_release:
                self.on_release(row["ip"])
        return changed

    def unblock(self, ip):
        ip = normalize_ip(ip)
        rows = self.db.query("SELECT * FROM blocked_ips WHERE ip=? AND active=1", (ip,))
        return bool(rows and self._release(rows[0], "manual", "MANUAL_UNBLOCK"))

    def expire(self):
        """Automatically unblock every IP whose time is up. Returns how many."""
        rows = self.db.query("SELECT * FROM blocked_ips WHERE active=1 AND expires_at<=?",
                             (self.clock(),))
        return sum(self._release(row, "expired", "AUTO_UNBLOCK") for row in rows)

    def clear_expired(self):
        """Remove finished blocks from the dashboard list (history stays in the database)."""
        self.expire()
        return self.db.execute("UPDATE blocked_ips SET cleared=1 WHERE active=0 AND cleared=0")

    def listing(self):
        self.expire()
        return self.db.query("SELECT * FROM blocked_ips WHERE cleared=0 "
                             "ORDER BY active DESC, blocked_at DESC LIMIT 50")
