"""Safe traffic simulator. It can ONLY send requests to 127.0.0.1.

Each virtual client binds to its own loopback address (127.0.0.x), so the server sees
genuinely different client IPs without any header spoofing. Works on Windows and Linux.
"""
import http.client
import random
import threading
import time

TARGET_HOST = "127.0.0.1"  # fixed on purpose
PATHS = ["/", "/protected", "/health"]

# name, source IP, normal requests/s, burst requests/s, burst starts, burst ends (seconds)
CLIENTS = [
    ("Normal user A", "127.0.0.10", 1.0, 1.0, 0, 0),
    ("Normal user B", "127.0.0.11", 1.5, 1.5, 0, 0),
    ("Sudden spike", "127.0.0.20", 1.5, 40.0, 24, 40),
    ("Repeating test client", "127.0.0.30", 1.0, 15.0, 36, 52),
    ("CDN-spoofed bot", "127.0.0.40", 1.0, 40.0, 30, 46),
]
CYCLE_SECONDS = 100  # after the first warm-up, bursts repeat every cycle
# Normal test clients. Their requests get SIMULATED DNS resolution records, so Stage 2
# treats them as resolver-backed clients. Attack clients get none.
LEGIT_IPS = {"127.0.0.10", "127.0.0.11"}
# Spoofed CDN-style bot: forges X-Forwarded-For with end-user addresses. No DNS records exist
# for it, and the forged header must not change who it is (see tests).
SPOOF_IPS = {"127.0.0.40"}


class TrafficSimulator:
    def __init__(self, port=5000, max_seconds=600, record_dns=None):
        self.port, self.max_seconds = port, max_seconds
        self.record_dns = record_dns
        self.stop_event = threading.Event()
        self.threads = []
        self.lock = threading.Lock()
        self.stats = {}

    @property
    def running(self):
        return any(t.is_alive() for t in self.threads)

    def start(self):
        with self.lock:
            if self.running:
                return False
            self.stop_event = threading.Event()
            self.started = time.time()
            self.stats = {ip: {"name": n, "ip": ip, "sent": 0, "ok": 0, "blocked": 0,
                               "limited": 0, "errors": 0, "last_error": ""}
                          for n, ip, *_ in CLIENTS}
            self.threads = [threading.Thread(target=self._run, args=(c, self.stop_event),
                                             daemon=True) for c in CLIENTS]
            for thread in self.threads:
                thread.start()
            return True

    def stop(self):
        with self.lock:
            was_running = self.running
            self.stop_event.set()
            for thread in self.threads:
                thread.join(timeout=3)
            return was_running

    def status(self):
        return {"running": self.running and not self.stop_event.is_set(),
                "elapsed": int(time.time() - self.started) if self.running else 0,
                "clients": [dict(s) for s in self.stats.values()]}

    def send(self, source_ip, path, extra_headers=None):
        connection = http.client.HTTPConnection(
            TARGET_HOST, self.port, timeout=2, source_address=(source_ip, 0))
        try:
            headers = {"User-Agent": "local-simulator", **(extra_headers or {})}
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def _run(self, client, stop):
        _, ip, normal_rate, burst_rate, burst_start, burst_end = client
        stats = self.stats[ip]
        while not stop.is_set() and time.time() - self.started < self.max_seconds:
            begin = time.time()
            phase = (begin - self.started) % CYCLE_SECONDS
            bursting = burst_start <= phase < burst_end
            rate = burst_rate if bursting else normal_rate
            try:
                if self.record_dns and ip in LEGIT_IPS:
                    self.record_dns(ip)
                extra = None
                if ip in SPOOF_IPS:
                    extra = {"X-Forwarded-For": f"198.51.100.{random.randint(20, 250)}"}
                status = self.send(ip, random.choice(PATHS), extra)
                key = {200: "ok", 403: "blocked", 429: "limited"}.get(status, "errors")
                stats[key] += 1
            except OSError as error:
                stats["errors"] += 1
                stats["last_error"] = str(error)
            stats["sent"] += 1
            stop.wait(max(0.0, 1.0 / rate - (time.time() - begin)))


if __name__ == "__main__":
    simulator = TrafficSimulator()
    simulator.start()
    print("Sending localhost-only test traffic. Press Ctrl+C to stop.")
    try:
        while simulator.running:
            time.sleep(5)
            for row in simulator.status()["clients"]:
                print(row)
    except KeyboardInterrupt:
        pass
    finally:
        simulator.stop()
