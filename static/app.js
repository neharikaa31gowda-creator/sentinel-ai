const API_KEY = "dev-key-change-me"; // dev-only default; change via SENTINEL_API_KEY on the server
const H = { "X-API-Key": API_KEY, "Content-Type": "application/json" };
async function api(path, opts = {}) {
  const r = await fetch(path, { headers: H, ...opts });
  const t = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(t.detail || r.statusText);
  return t;
}
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
function riskBadge(r) { if (r == null) return "—"; const c = r >= 70 ? "high" : r >= 40 ? "med" : "low"; return `<span class="badge ${c}">${r}</span>`; }
async function loadStats() {
  try {
    const s = await api("/api/stats");
    document.getElementById("stats").innerHTML =
      `<div class="stat"><b>${s.total_events}</b><span>Events</span></div><div class="stat"><b>${s.total_incidents}</b><span>Incidents</span></div><div class="stat"><b>${s.open_incidents}</b><span>Open incidents</span></div><div class="stat"><b>${s.high_risk_events}</b><span>High-risk events</span></div>`;
    const d = s.risk_distribution, max = Math.max(1, ...Object.values(d));
    document.getElementById("riskChart").innerHTML = Object.entries(d).map(([k, v]) =>
      `<div class="bar" style="height:${Math.round(v / max * 90)}px"><span>${v}</span><label>${esc(k)}</label></div>`).join("");
    document.getElementById("healthBadge").textContent = "API: ok";
  } catch (e) { document.getElementById("healthBadge").textContent = "API: " + e.message; }
}
async function loadFeed() {
  const d = await api("/api/feed?limit=20");
  document.getElementById("feedBody").innerHTML = d.events.slice().reverse().map(e =>
    `<tr><td>${e.id}</td><td>${esc(e.timestamp.slice(0, 19).replace("T", " "))}</td><td>${esc(e.source_ip)}</td><td>${esc(e.user)}</td><td>${esc(e.event_type)}</td><td>${e.bytes}</td><td>${e.failed_logins}</td><td>${e.port}</td><td>${riskBadge(e.risk_score)}</td><td>${esc(e.predicted_label || "—")}</td></tr>`).join("") || "<tr><td colspan=10>No events yet — load synthetic events.</td></tr>";
}
async function loadEvents() {
  const minRisk = document.getElementById("minRisk").value, label = document.getElementById("labelFilter").value;
  const q = new URLSearchParams({ limit: 50 }); if (minRisk) q.set("min_risk", minRisk); if (label) q.set("predicted_label", label);
  const d = await api("/api/events?" + q);
  document.getElementById("eventsBody").innerHTML = d.events.map(e =>
    `<tr><td>${e.id}</td><td>${esc(e.timestamp.slice(0, 19).replace("T", " "))}</td><td>${esc(e.source_ip)}</td><td>${esc(e.event_type)}</td><td>${riskBadge(e.risk_score)}</td><td>${esc(e.predicted_label || "—")}</td><td>${esc(e.rules_fired || "—")}</td></tr>`).join("") || "<tr><td colspan=7>No events match.</td></tr>";
}
async function loadIncidents() {
  const d = await api("/api/incidents");
  document.getElementById("incBody").innerHTML = d.incidents.map(i =>
    `<tr><td>${i.id}</td><td>${esc(i.source_ip)}</td><td>${esc(i.threat_type)}</td><td>${esc(i.status)}</td><td>${riskBadge(i.risk_score)}</td><td>${i.event_count}</td><td>${esc(i.assignee || "—")}</td><td><button onclick="document.getElementById('triageId').value=${i.id}">Triage</button></td></tr>`).join("") || "<tr><td colspan=8>No incidents yet — run detection on high-risk events.</td></tr>";
}
document.getElementById("btnSample").onclick = async () => { const d = await api("/api/events/generate?count=200&seed=42", { method: "POST" }); document.getElementById("dataMsg").textContent = `Stored ${d.stored} synthetic events. Now run detection.`; await loadStats(); await loadFeed(); };
document.getElementById("btnDetect").onclick = async () => { const d = await api("/api/detect", { method: "POST" }); document.getElementById("dataMsg").textContent = `Scored ${d.scored} events; incidents created: ${d.incidents_created.length}, linked: ${d.incidents_linked.length}.`; await loadStats(); await loadEvents(); await loadIncidents(); };
document.getElementById("btnTick").onclick = async () => { const d = await api("/api/feed/tick?count=3", { method: "POST" }); document.getElementById("dataMsg").textContent = `Live tick: ${d.generated} new synthetic events.`; await loadStats(); await loadFeed(); };
document.getElementById("btnUpload").onclick = async () => {
  const f = document.getElementById("fileInput").files[0]; if (!f) { document.getElementById("dataMsg").textContent = "Choose a .json or .csv file first."; return; }
  const fd = new FormData(); fd.append("file", f);
  const r = await fetch("/api/events/upload", { headers: { "X-API-Key": API_KEY }, method: "POST", body: fd });
  const t = await r.json(); if (!r.ok) throw new Error(t.detail || r.statusText);
  document.getElementById("dataMsg").textContent = `Uploaded ${t.stored} events.`; await loadStats(); await loadFeed();
};
document.getElementById("btnSim").onclick = async () => {
  const d = await api("/api/simulate", { method: "POST", body: JSON.stringify({ attack_type: document.getElementById("simType").value, count: +document.getElementById("simCount").value }) });
  document.getElementById("simMsg").textContent = `Simulated ${d.attack_type}: ${d.generated} events, incidents created ${d.incidents_created.length}. Synthetic only.`;
  await loadStats(); await loadFeed(); await loadIncidents();
};
document.getElementById("btnFeed").onclick = loadFeed;
document.getElementById("btnEvents").onclick = loadEvents;
document.getElementById("btnIncidents").onclick = loadIncidents;
document.getElementById("btnTriage").onclick = async () => {
  const id = document.getElementById("triageId").value; if (!id) return;
  const body = {}; const st = document.getElementById("triageStatus").value; if (st) body.status = st;
  const a = document.getElementById("triageAssignee").value; if (a) body.assignee = a;
  const n = document.getElementById("triageNotes").value; if (n) body.notes = n;
  const d = await api(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  document.getElementById("triageMsg").textContent = `Incident ${d.id} now ${d.status}.`; await loadIncidents();
};
document.getElementById("btnAsk").onclick = async () => {
  const q = document.getElementById("askQ").value; if (!q) return;
  const body = { question: q }; const eid = document.getElementById("askEvent").value; if (eid) body.event_id = +eid;
  const d = await api("/api/assistant/ask", { method: "POST", body: JSON.stringify(body) });
  document.getElementById("assistantAnswer").textContent = d.answer + "\n\nCitations: " + (d.citations.join(", ") || "none") + "\nRecommended actions:\n- " + d.recommended_actions.join("\n- ");
};
let auto = null;
document.getElementById("autoFeed").onchange = e => { if (e.target.checked) auto = setInterval(async () => { await api("/api/feed/tick?count=2", { method: "POST" }); await loadFeed(); await loadStats(); }, 5000); else clearInterval(auto); };
loadStats(); loadFeed(); loadEvents(); loadIncidents();
