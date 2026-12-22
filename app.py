"""DDoS suspicious-IP detection and automatic blocking. Run: python app.py"""
import getpass
import logging
import os
import secrets
import sys
import threading
import time
from functools import wraps

from flask import (Flask, abort, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import Database
from mitigation.blocker import normalize_ip
from mitigation.rate_limiter import RateLimiter
from detection.dns_verifier import DnsVerifier
from monitoring.traffic_monitor import TrafficMonitor, client_identity
from simulator.traffic_simulator import TrafficSimulator

ADMIN_ENDPOINTS = {"dashboard", "api_stats", "api_block", "api_unblock", "api_clear",
                   "api_sim_start", "api_sim_stop"}


def set_password(db, username, password):
    db.execute("INSERT OR REPLACE INTO admins(username,password_hash) VALUES(?,?)",
               (username, generate_password_hash(password)))


def create_app(cfg=None, clock=time.time):
    cfg = cfg or Config()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=3600,
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    db = Database(cfg.DATABASE)

    # Render: create/update the admin account from private environment variables.
    # This runs for both Gunicorn's app factory and local execution.
    admin_username = os.environ.get("ADMIN_USERNAME", cfg.ADMIN_USERNAME)
    admin_password = os.environ.get("ADMIN_PASSWORD")
    if admin_password:
        if len(admin_password) < 12:
            raise RuntimeError("ADMIN_PASSWORD must be at least 12 characters long")
        set_password(db, admin_username, admin_password)

    verifier = DnsVerifier(db, cfg, clock) if cfg.DNS_VERIFY_ENABLED else None
    monitor = TrafficMonitor(db, cfg, clock, verifier)
    simulator = TrafficSimulator(
        cfg.PORT, record_dns=(lambda ip: verifier.record(ip, domain="simulated.local")) if verifier else None)
    login_failures = RateLimiter(cfg.LOGIN_MAX_FAILURES, cfg.LOGIN_LOCK_SECONDS, clock)
    app.extensions.update(db=db, monitor=monitor, simulator=simulator, verifier=verifier)

    # ---------------- monitoring and blocking middleware ----------------
    @app.before_request
    def guard():
        # Exempt: stylesheets/scripts, the login form (has its own brute-force limit),
        # and a logged-in admin using the dashboard (so you cannot lock yourself out).
        if request.endpoint in {"static", "login", "logout", "api_dns_log"}:
            return None
        if request.endpoint in ADMIN_ENDPOINTS and session.get("admin"):
            return None
        ip, certain = client_identity(request.remote_addr,
                                      request.headers.get("X-Forwarded-For"),
                                      cfg.TRUSTED_PROXIES, cfg.TRUSTED_PROXY_HOPS)
        g.client_ip = ip
        status, message = monitor.process(ip, certain, request.method, request.path)
        if status != 200:
            headers = {"Retry-After": str(cfg.RATE_LIMIT_SECONDS)} if status == 429 else {}
            return jsonify(error=message, ip=ip), status, headers
        return None

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:")
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    # ---------------- protected website ----------------
    @app.get("/")
    def home():
        return render_template("protected_site.html", page="home", ip=g.get("client_ip"))

    @app.get("/protected")
    def protected():
        return render_template("protected_site.html", page="protected", ip=g.get("client_ip"))

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    # ---------------- authentication ----------------
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    def csrf_ok(value):
        expected = session.get("csrf", "")
        return bool(expected) and secrets.compare_digest(expected.encode(), (value or "").encode())

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error, status = None, 200
        if request.method == "POST":
            if not csrf_ok(request.form.get("csrf")):
                abort(400)
            ip = request.remote_addr or "unknown"
            if len(login_failures.hits.get(ip, ())) >= cfg.LOGIN_MAX_FAILURES and \
                    login_failures.hits[ip][-1] > clock() - cfg.LOGIN_LOCK_SECONDS:
                error, status = "Too many failed attempts. Try again in a minute.", 429
            else:
                username = request.form.get("username", "")[:64]
                password = request.form.get("password", "")[:128]
                rows = db.query("SELECT password_hash FROM admins WHERE username=?", (username,))
                if rows and check_password_hash(rows[0]["password_hash"], password):
                    session.clear()
                    session.permanent = True
                    session["admin"] = username
                    login_failures.reset(ip)
                    return redirect(url_for("dashboard"))
                login_failures.allow(ip)
                error, status = "Wrong username or password.", 401
        return render_template("login.html", error=error), status

    @app.post("/logout")
    def logout():
        if not csrf_ok(request.form.get("csrf")):
            abort(400)
        session.clear()
        return redirect(url_for("login"))

    def admin_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("admin"):
                if request.path.startswith("/api/"):
                    return jsonify(error="Login required"), 401
                return redirect(url_for("login"))
            if request.method == "POST" and not csrf_ok(request.headers.get("X-CSRF-Token")):
                return jsonify(error="Invalid CSRF token. Reload the page."), 400
            return view(*args, **kwargs)
        return wrapper

    # ---------------- admin dashboard and API ----------------
    @app.get("/admin")
    @admin_required
    def dashboard():
        return render_template("dashboard.html", cfg=cfg)

    @app.get("/api/stats")
    @admin_required
    def api_stats():
        data = monitor.snapshot()
        data["simulator"] = simulator.status()
        return jsonify(data)

    def json_body():
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else {}

    @app.post("/api/block")
    @admin_required
    def api_block():
        body = json_body()
        try:
            ip = normalize_ip(body.get("ip"))
            seconds = int(str(body.get("seconds") or cfg.BLOCK_SECONDS))
            reason = str(body.get("reason") or "Manual block by admin").strip()[:200]
            with monitor.lock:
                ok, message = monitor.blocker.block(ip, reason, seconds, "manual")
        except ValueError:
            return jsonify(error="Enter a valid IP address and a duration of 1-86400 seconds"), 400
        return (jsonify(message=message), 200) if ok else (jsonify(error=message), 409)

    @app.post("/api/unblock")
    @admin_required
    def api_unblock():
        try:
            ip = normalize_ip(json_body().get("ip"))
        except ValueError:
            return jsonify(error="Invalid IP address"), 400
        with monitor.lock:
            ok = monitor.blocker.unblock(ip)
        if not ok:
            return jsonify(error=f"{ip} is not blocked"), 404
        return jsonify(message=f"{ip} unblocked")

    @app.post("/api/clear-expired")
    @admin_required
    def api_clear():
        with monitor.lock:
            count = monitor.blocker.clear_expired()
        return jsonify(message=f"Cleared {count} expired/released block(s)")

    @app.post("/api/simulation/start")
    @admin_required
    def api_sim_start():
        started = simulator.start()
        return jsonify(message="Simulation started" if started else "Simulation already running")

    @app.post("/api/simulation/stop")
    @admin_required
    def api_sim_stop():
        stopped = simulator.stop()
        return jsonify(message="Simulation stopped" if stopped else "Simulation was not running")

    @app.post("/api/dns-log")
    def api_dns_log():
        """Ingest DNS resolution records from the real DNS / CDN log pipeline.

        Authenticated by the DNS_LOG_TOKEN secret (header X-DNS-Token), not by admin login.
        Body: {"records": [{"client_ip": "...", "ldns_ip": "...", "domain": "..."}, ...]}
        """
        expected = cfg.DNS_LOG_TOKEN
        supplied = request.headers.get("X-DNS-Token", "")
        if not expected or not secrets.compare_digest(supplied.encode(), expected.encode()):
            return jsonify(error="Unauthorized"), 401
        records = (request.get_json(silent=True) or {}).get("records")
        if not isinstance(records, list) or not records or len(records) > 500:
            return jsonify(error="Send 1-500 records"), 400
        clean = []
        for item in records:
            try:
                clean.append((normalize_ip((item or {}).get("client_ip")),
                              str((item or {}).get("ldns_ip", ""))[:45],
                              str((item or {}).get("domain", ""))[:253]))
            except (ValueError, AttributeError, TypeError):
                return jsonify(error="Every record needs a valid client_ip"), 400
        if verifier is None:
            return jsonify(error="DNS verification is disabled"), 409
        for ip, ldns, domain in clean:
            verifier.record(ip, ldns, domain)
        return jsonify(stored=len(clean))

    return app


def start_maintenance(monitor):
    def loop():
        while True:
            try:
                monitor.maintenance()
            except Exception:  # keep auto-unblock alive, but report the problem
                logging.exception("Maintenance failed")
            time.sleep(1)
    threading.Thread(target=loop, daemon=True).start()


def main():
    cfg = Config()
    app = create_app(cfg)
    db = app.extensions["db"]
    if "--reset-password" in sys.argv:
        password = getpass.getpass("New admin password (min 8 characters): ")
        if len(password) < 8:
            sys.exit("Password too short. Nothing changed.")
        set_password(db, cfg.ADMIN_USERNAME, password)
        print("Password updated.")
        return
    if not db.query("SELECT 1 FROM admins"):
        password = secrets.token_urlsafe(9)
        set_password(db, cfg.ADMIN_USERNAME, password)
        print("\n" + "=" * 60)
        print(" FIRST RUN - save these admin login details (shown only once)")
        print(f"   Username: {cfg.ADMIN_USERNAME}\n   Password: {password}")
        print("=" * 60 + "\n")
    start_maintenance(app.extensions["monitor"])
    # Hide the per-request console log; it slows the Windows console during bursts.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    print(f"Website:   http://{cfg.HOST}:{cfg.PORT}/")
    print(f"Dashboard: http://{cfg.HOST}:{cfg.PORT}/admin   (Ctrl+C to quit)")
    app.run(host=cfg.HOST, port=cfg.PORT, threaded=True, debug=False)


if __name__ == "__main__":
    main()
  
