"use strict";
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const $ = (id) => document.getElementById(id);
const time = (ts) => new Date(ts * 1000).toLocaleTimeString();

const dataset = (label, color) => ({ label, data: [], borderColor: color, backgroundColor: color,
  pointRadius: 0, borderWidth: 2, tension: 0.2 });
const chart = new Chart($("trafficChart"), {
  type: "line",
  data: { labels: [], datasets: [dataset("Normal", "#8b5cf6"), dataset("Suspicious", "#f59e0b"),
                                 dataset("Malicious / blocked", "#f43f5e")] },
  options: { animation: false, maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    scales: { x: { ticks: { color: "#9a92b8", maxTicksLimit: 8 }, grid: { color: "#2d2550" } },
              y: { beginAtZero: true, title: { display: true, text: "requests/second", color: "#9a92b8" },
                   ticks: { color: "#9a92b8", precision: 0 }, grid: { color: "#2d2550" } } },
    plugins: { legend: { labels: { color: "#ece9f7" } } } }
});

function say(text, isError) {
  $("message").textContent = text;
  $("message").className = isError ? "error" : "live";
}

async function post(url, body) {
  try {
    const response = await fetch(url, { method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body || {}) });
    const data = await response.json();
    say(data.message || data.error, !response.ok);
  } catch (error) {
    say("Request failed. Is the server running? Reload the page.", true);
  }
  refresh();
}

// Cells are filled with textContent only, so request data can never inject HTML.
// Rows are redrawn only when changed, so buttons stay clickable between refreshes.
const drawn = {};
function table(id, items, cells, emptyText) {
  const rows = items.map(cells);
  const signature = JSON.stringify(rows, (k, v) => (typeof v === "function" ? undefined : v));
  if (drawn[id] === signature) return;
  drawn[id] = signature;
  const body = $(id);
  body.replaceChildren();
  if (!rows.length) {
    const cell = body.insertRow().insertCell();
    cell.colSpan = 9; cell.className = "muted"; cell.textContent = emptyText;
    return;
  }
  for (const row of rows) {
    const tr = body.insertRow();
    for (const value of row) {
      const td = tr.insertCell();
      if (value && typeof value === "object") {
        const el = document.createElement(value.click ? "button" : "span");
        el.textContent = value.text;
        if (value.cls) el.className = value.cls;
        if (value.click) el.addEventListener("click", value.click);
        if (value.wrap) td.className = "wrap";
        td.appendChild(el);
      } else td.textContent = value;
    }
  }
}

const wrap = (text) => ({ text, wrap: true });
const unblockButton = (ip) => ({ text: "Unblock", cls: "ghost", key: ip, click: () => post("/api/unblock", { ip }) });

function render(data) {
  for (const [key, value] of Object.entries(data.totals)) if ($(key)) $(key).textContent = value;
  chart.data.labels = data.series.map((p) => time(p.t));
  ["normal", "suspicious", "malicious"].forEach((k, i) => { chart.data.datasets[i].data = data.series.map((p) => p[k]); });
  chart.update();

  table("suspiciousRows", data.suspicious, (r) => [time(r.ts), r.ip,
    { text: r.risk_level, cls: "badge l" + r.triggers },
    r.zscore ? "✔" : "–", r.ewma ? "✔" : "–", r.iqr ? "✔" : "–", r.request_count, wrap(r.reason),
    r.blocked ? unblockButton(r.ip)
      : { text: "Block", key: r.ip, click: () => post("/api/block", { ip: r.ip, reason: "Manual block from suspicious list" }) }],
    "No suspicious IPs detected.");

  table("blockedRows", data.blocked, (r) => [r.ip,
    { text: r.active ? "Blocked" : (r.release_type === "expired" ? "Expired" : "Unblocked"), cls: "badge " + (r.active ? "l3" : "live") },
    r.source, time(r.blocked_at), time(r.expires_at),
    r.active ? Math.max(0, Math.ceil(r.expires_at - data.now)) + "s" : "–", wrap(r.reason),
    r.active ? unblockButton(r.ip) : ""], "No blocked IPs.");

  table("simRows", data.simulator.clients, (r) => [r.name, r.ip, r.sent, r.ok, r.blocked, r.limited,
    r.last_error ? `${r.errors} (${r.last_error})` : r.errors], "Simulation has not been started.");
  table("clientRows", data.clients, (r) => [r.ip, r.total, r.normal, r.suspicious, r.malicious, time(r.last_seen)], "No requests yet.");
  table("eventRows", data.events, (r) => [time(r.ts), r.ip, r.action, wrap(r.details)], "No events yet.");

  const sim = data.simulator;
  $("simStart").disabled = sim.running;
  $("simStop").disabled = !sim.running;
  $("simState").textContent = sim.running
    ? `Running ${sim.elapsed}s (warm-up first, spike starts at about 24s)` : "Simulation stopped";
}

let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  try {
    const response = await fetch("/api/stats", { cache: "no-store" });
    if (response.status === 401 || response.status === 403) { location.href = "/login"; return; }
    if (!response.ok) throw new Error(response.status);
    render(await response.json());
    $("connection").textContent = "live"; $("connection").className = "badge live";
  } catch (error) {
    $("connection").textContent = "disconnected"; $("connection").className = "badge l3";
  } finally { busy = false; }
}

$("simStart").addEventListener("click", () => post("/api/simulation/start"));
$("simStop").addEventListener("click", () => post("/api/simulation/stop"));
$("clearExpired").addEventListener("click", () => post("/api/clear-expired"));
$("blockForm").addEventListener("submit", (event) => {
  event.preventDefault();
  post("/api/block", { ip: $("blockIp").value, seconds: $("blockSeconds").value, reason: $("blockReason").value });
});
refresh();
setInterval(refresh, 2000);
