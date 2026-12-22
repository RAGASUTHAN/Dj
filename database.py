"""Small thread-safe SQLite wrapper."""
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS request_history(
    id INTEGER PRIMARY KEY, ts REAL, ip TEXT, method TEXT, path TEXT,
    classification TEXT, status INTEGER);
CREATE INDEX IF NOT EXISTS idx_req_ts ON request_history(ts);
CREATE TABLE IF NOT EXISTS ip_statistics(
    ip TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, total INTEGER DEFAULT 0,
    normal INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0, malicious INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS detection_results(
    id INTEGER PRIMARY KEY, ts REAL, ip TEXT, request_count INTEGER, zscore INTEGER,
    ewma INTEGER, iqr INTEGER, triggers INTEGER, risk_level TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS blocked_ips(
    id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, source TEXT, blocked_at REAL,
    expires_at REAL, active INTEGER DEFAULT 1, released_at REAL, release_type TEXT,
    cleared INTEGER DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active ON blocked_ips(ip) WHERE active=1;
CREATE TABLE IF NOT EXISTS mitigation_events(
    id INTEGER PRIMARY KEY, ts REAL, ip TEXT, action TEXT, details TEXT);
CREATE TABLE IF NOT EXISTS dns_resolution_logs(
    id INTEGER PRIMARY KEY, ts REAL, client_ip TEXT, ldns_ip TEXT, domain TEXT);
CREATE INDEX IF NOT EXISTS idx_dns_ip_ts ON dns_resolution_logs(client_ip, ts);
CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY, password_hash TEXT);
"""


class Database:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)

    def execute(self, sql, params=()):
        """Run a statement and return the number of changed rows."""
        with self.lock:
            return self.conn.execute(sql, params).rowcount

    def query(self, sql, params=()):
        with self.lock:
            return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def close(self):
        with self.lock:
            self.conn.close()
