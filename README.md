# DDoS Guard: suspicious IP detection and automatic IP blocking

`Request -> IP monitoring -> Detection -> Automatic block -> Admin dashboard`

A final-year-project prototype built with Python 3.11, Flask, SQLite, NumPy and Chart.js
(included in `static/js`, so no internet is needed once packages are installed).

## Install and run (Windows 11)

1. Install Python 3.11 from python.org and tick **Add python.exe to PATH**.
2. Extract the ZIP, open the `ddos_guard` folder, type `cmd` in the address bar and press Enter.
3. Run:

```
py -3.11 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

(`python -m venv venv` also works if `python --version` shows 3.11. In PowerShell, if
activation is refused, use Command Prompt instead.)

4. **The first run prints the admin password in the console. Save it.**
   Forgot it? Stop the app and run `python app.py --reset-password`.
5. Website: http://127.0.0.1:5000  Dashboard: http://127.0.0.1:5000/admin

## Demo script (about 2 minutes)

1. Log in and click **Start test simulation**.
2. For about 24 s all clients behave normally (this builds the baseline).
3. `127.0.0.20` spikes. It is shown as Critical and blocked after two windows;
   its "403 blocked" counter starts rising.
4. At about 36 s `127.0.0.30` sends repeated requests and is blocked the same way.
5. The normal users `127.0.0.10` and `.11` are not blocked.
6. Each block expires after 60 s. Click **Clear expired blocks** to tidy the list.
7. Click **Stop test simulation**. (It also stops by itself after 10 minutes.)

Bursts repeat every 100 s. Manual blocking: enter an IP such as `127.0.0.50`, click
**Block IP**, then **Unblock**. To check from Command Prompt:

```
curl --interface 127.0.0.50 -i http://127.0.0.1:5000/protected
```

The simulator only ever connects to `127.0.0.1`. It uses different `127.0.0.x` source
addresses (works on Windows and Linux; macOS needs loopback aliases). If you change
`PORT`, run it from the dashboard, which uses the configured port.

**Your own browser (`127.0.0.1`) is protected and never blocked.** To demonstrate blocking
your browser, set `NEVER_BLOCK = []` in `config.py`, restart, and block `127.0.0.1`
manually. The dashboard stays usable while you are logged in.

## How detection works

Requests are counted per client IP in 3-second windows. The current count is compared with
that IP's earlier windows:

| Method | Triggers when |
|---|---|
| Z-score | (count - mean) / max(std, 1) > 3 |
| EWMA | count > EWMA mean + 3 x max(EWMA std, 1), alpha = 0.3 |
| IQR | count > Q3 + 1.5 x max(IQR, 1) |

Risk score = number of methods triggered: 0 Normal, 1 Suspicious, 2 High Risk, 3 Critical.

Safeguards against false positives:
- **Warm-up:** at least 6 past windows, 3 of them with traffic.
- **Minimum volume:** fewer than 20 requests in a window is never anomalous.
- **Confirmation:** 3/3 methods in 2 consecutive windows before an automatic block.
- **Clean baseline:** windows rated High Risk or Critical are not added to history.
- **Rate limiter:** over 150 requests in 10 s gets HTTP 429 (no block), even in warm-up.

All values are in `config.py`.

Dashboard counters are **requests**: *Normal* = no detector triggered; *Suspicious* =
allowed but flagged by at least one method, or rate-limited; *Malicious / blocked* = confirmed
and rejected, or rejected by an existing block (including manual blocks).

## Client IP and safety

- The IP is the TCP peer address. `X-Forwarded-For` is ignored unless the peer is listed in
  `TRUSTED_PROXIES`; then the chain is read right to left.
- Trusted proxies and `NEVER_BLOCK` addresses can never be blocked.
- If identity is uncertain (a forwarding header from an unknown peer), automatic blocks are
  shortened to 20 s.
- Admin password is stored as a salted hash; forms use CSRF tokens; five failed logins lock
  that IP's login for 60 s; SQL is parameterised; the dashboard never injects HTML.
- Not monitored: static files, the login/logout routes and a logged-in admin's dashboard calls.

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask app, blocking middleware, login, admin API |
| `config.py` | All settings |
| `database.py` | SQLite tables: `request_history`, `ip_statistics`, `detection_results`, `blocked_ips`, `mitigation_events` |
| `detection/` | Z-score, EWMA, IQR, decision engine |
| `mitigation/` | Blocklist and rate limiter |
| `monitoring/` | Client identification and per-window traffic monitoring |
| `simulator/` | Localhost-only traffic generator |
| `tests/` | Detection and blocking tests: `python -m pytest -q` |

## Limitations (state these in your report)

- Protects **only this Flask application**. It cannot protect any other website.
- Application-level blocking still receives each request, so it cannot stop attacks that
  saturate bandwidth or the server itself.
- A distributed attack with many IPs each sending little traffic can stay under thresholds.
- A client that floods from its very first request is only rate-limited, not auto-blocked,
  until it has enough history. An attacker who ramps up slowly can shift the baseline.
- The three methods use the same request counts, so they usually agree and are not
  independent evidence. With a quiet baseline, a count crossing the 20-request minimum often
  jumps straight from Normal to Critical. A real flash crowd from one shared IP could be blocked.
- Detection history is held in memory and resets on restart; blocks and logs persist.
- Flask's built-in server is for local demonstration, not public deployment.

To start with a clean database, stop the app and delete `ddos_guard.db*`.

## Stage 2: DNS resolution verification (ECS / LDNS log tracing)

Based on Taniguchi & Kamiyama, *IEEE Access* 2026, "Detection Method for CDN-Spoofing DDoS
Attacks Using ECS-Based LDNS Log Tracing".

1. **Stage 1 (rate):** Z-score, EWMA and IQR flag an IP. Auto-block is considered only when all
   three agree for 3 consecutive windows.
2. **Stage 2 (verify):** before blocking, the app checks whether the IP has a DNS resolution
   record in the last 300 s. Records are stored in the `dns_resolution_logs` table.
   - Record found: event `VERIFIED_LEGIT`, **not blocked**. Rate limiting (429) still applies.
   - No record: **blocked** as before. Spoofed bot traffic that goes straight to the origin
     normally has no resolution record.

### Where the records come from

| Source | Status |
|---|---|
| Real DNS / CDN / ISP log pipeline → `POST /api/dns-log` with header `X-DNS-Token` (secret `DNS_LOG_TOKEN`) | **Real integration point.** Works only when the pipeline is connected. |
| Built-in simulator, normal test clients `127.0.0.10` and `127.0.0.11` | **SIMULATED** records, written only to make the demo work. They prove nothing about real traffic. |

Ingest example (from the DNS log pipeline):

```
POST /api/dns-log
X-DNS-Token: <DNS_LOG_TOKEN>
{"records": [{"client_ip": "203.0.113.9", "ldns_ip": "198.51.100.1", "domain": "site.example"}]}
```

### Settings (env vars)

| Variable | Meaning |
|---|---|
| `DNS_VERIFY_ENABLED` | `1` (default) on, `0` off (rate-based blocking only) |
| `DNS_LOG_TOKEN` | Secret for `/api/dns-log`. Empty = ingest disabled |
| `ALLOWLIST` | Comma-separated IPs that are never blocked or rate-limited |
| `TRUSTED_PROXY_HOPS` | `1` on Render, `0` locally |
| `BLOCK_CONFIRM_WINDOWS` | Default `3` consecutive windows |

## Honest limits (state these in the report)

- **No system can guarantee that normal users are never blocked and attackers always are.**
  Stage 1 looks only at rates. Stage 2 is only as good as the DNS records.
- **Real CDN spoofing needs real DNS logs.** A standalone Flask app cannot see CDN or resolver
  logs. The paper's full method needs the authoritative DNS / CDN operator, and the
  simulator's records are only a stand-in.
- **Forged records:** if an attacker can insert DNS records (or the token leaks), Stage 2 is
  bypassed. Keep `DNS_LOG_TOKEN` secret.
- **Shared IPs:** a legitimate user with no DNS record is still blocked when flooding.
- **Spoofed CDN source IPs:** if traffic appears to come from a CDN IP, blocking that IP would
  block all users. Stage 2 exists to avoid exactly that case, but it works only with real logs.
- **Stage 2 is not evaluated against real CDN traffic here.** The paper's precision/recall
  numbers come from its own simulation, not from this project.

## Final mitigation flow (what the code does)

```
request -> identify client IP (X-Forwarded-For only behind a trusted proxy)
        -> already blocked?            -> 403
        -> Stage 1: Z-score, EWMA, IQR per 3 s window (warm-up, min 20 requests)
              all 3 trigger for 3 consecutive windows -> alarm
                 -> baseline FROZEN (BASELINE_FROZEN event)
                 -> Stage 2: DNS resolution record in last 300 s?
                       yes -> VERIFIED_LEGIT, not blocked (rate limit still applies)
                       no  -> AUTO_BLOCK (60 s, or 20 s if identity uncertain)
        -> baseline resumes after 3 verified quiet windows (BASELINE_RESUMED)
        -> 429 when the per-IP rate limit is exceeded (not a block)
```

## Simulator clients (dashboard)

| Client | IP | Behaviour | Expected |
|---|---|---|---|
| Normal user A / B | 127.0.0.10 / .11 | steady, simulated DNS records | never blocked |
| Sudden spike | 127.0.0.20 | sudden burst, no DNS record | blocked |
| Repeating test client | 127.0.0.30 | repeated bursts, no DNS record | blocked |
| CDN-spoofed bot | 127.0.0.40 | bursts, forged `X-Forwarded-For`, no DNS record | blocked |

The forged header is ignored when no trusted proxy is configured, so the bot cannot borrow a
verified identity. Tests cover this (`tests/test_cdn_spoofing.py`).

Live check (about 75 s, real HTTP to the app): normal clients had 0 blocked, and the three
attack clients were blocked.

## Test suite

`python -m pytest -q` runs 31 tests covering detection, blocking and auto-unblock, the admin
API, login lockout, the allowlist, proxy identity (including forged headers), DNS verification,
the DNS ingest API, and the baseline freeze and resume.
