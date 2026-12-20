/* IntegraSec Dynamic SPA — 100% Live API Driven */
"use strict";

const state = {
  view: "overview",
  viewer: null,
  summary: null,
  machines: [],
  selectedMachines: new Set(),
  files: [],
  events: [],
  alerts: [],
  soarExecutions: [],
  blockedIps: [],
  incidents: [],
  settings: null,
  activeToken: null,
  wizardStep: 1,
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 3000);
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401) {
    location.href = "/login";
    throw new Error("Authentification requise");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = await res.json();
      detail = j.detail || detail;
    } catch (_) {}
    throw new Error(detail);
  }
  return res.json();
}

function formatAgo(sec) {
  if (sec === null || sec === undefined) return "—";
  if (sec < 60) return `Il y a ${sec}s`;
  if (sec < 3600) return `Il y a ${Math.floor(sec / 60)}m`;
  return `Il y a ${Math.floor(sec / 3600)}h`;
}

function shortTime(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("Z", "");
}

function severityChip(sev) {
  const map = {
    critical: ["chip-crit", "dot-red", "Critique"],
    high: ["chip-crit", "dot-red", "Élevée"],
    medium: ["chip-warn", "dot-amber", "Moyenne"],
    low: ["chip-healthy", "dot-green", "Faible"],
    info: ["chip-neutral", "dot-slate", "Info"],
  };
  const [cls, dot, lbl] = map[sev] || ["chip-neutral", "dot-slate", sev];
  return `<span class="chip ${cls}"><span class="dot ${dot}"></span>${esc(lbl)}</span>`;
}

function fileStatusChip(st) {
  const map = {
    healthy: ["chip-healthy", "dot-green", "Intègre"],
    drift: ["chip-warn", "dot-amber", "Dérive"],
    tamper: ["chip-crit", "dot-red", "Altéré (Tamper)"],
    deleted: ["chip-crit", "dot-red", "Supprimé"],
    quarantined: ["chip-info", "dot-slate", "En quarantaine"],
    new: ["chip-warn", "dot-amber", "Nouveau"],
  };
  const [cls, dot, lbl] = map[st] || ["chip-neutral", "dot-slate", st];
  return `<span class="chip ${cls}"><span class="dot ${dot}"></span>${esc(lbl)}</span>`;
}

function alertStatusChip(st) {
  const map = {
    open: ["chip-crit", "dot-red", "Ouverte"],
    investigating: ["chip-warn", "dot-amber", "En cours"],
    resolved: ["chip-healthy", "dot-green", "Résolue"],
  };
  const [cls, dot, lbl] = map[st] || ["chip-neutral", "dot-slate", st];
  return `<span class="chip ${cls}"><span class="dot ${dot}"></span>${esc(lbl)}</span>`;
}

function copyText(text, label = "Copié dans le presse-papiers !") {
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => showToast(label)).catch(() => showToast(label));
  } else {
    showToast(label);
  }
}

/* ---------- Navigation ---------- */
function switchView(view) {
  state.view = view;
  document.querySelectorAll(".view-section").forEach((s) => s.classList.remove("active"));
  const target = document.getElementById("view-" + view);
  if (target) target.classList.add("active");
  document.querySelectorAll("#sidebar-nav .nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  refreshAll(true);
}
window.switchView = switchView;

/* ---------- Refresh Data ---------- */
function renderViewer() {
  const viewer = state.viewer;
  const name = viewer && viewer.verified ? viewer.name : "Session requise";
  const role = viewer && viewer.verified
    ? (viewer.email ? `${viewer.role} • ${viewer.email}` : viewer.role)
    : "Connectez-vous avec Grok Bot";
  const initials = viewer && viewer.verified ? viewer.initials : "GB";
  const setText = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  };
  setText("sidebar-user-name", name);
  setText("sidebar-user-role", role);
  setText("sidebar-user-avatar", initials);
  setText("topbar-user-name", name);
  setText("topbar-user-role", viewer && viewer.verified ? viewer.role : "Non connecté");
  setText("topbar-user-avatar", initials);
}

async function loadViewer() {
  try {
    state.viewer = await api("/api/me");
  } catch (_) {
    state.viewer = { verified: false };
  }
  renderViewer();
}

async function refreshAll(forceView = false) {
  try {
    if (!state.viewer) await loadViewer();
    const [summary, machines] = await Promise.all([api("/api/summary"), api("/api/machines")]);
    state.summary = summary;
    state.machines = machines;
    renderHeaderAndNav();
    renderViewer();

    if (state.view === "overview" || forceView) {
      const alerts = await api("/api/alerts?limit=8");
      state.alerts = alerts;
      renderOverview();
    }
    if (state.view === "machines") {
      const hb = await api("/api/events?category=heartbeat&limit=12");
      renderMachines(hb);
    }
    if (state.view === "files") {
      await loadFiles();
    }
    if (state.view === "events") {
      await loadEvents();
    }
    if (state.view === "alerts") {
      await loadAlertsAndSoar();
    }
    if (state.view === "settings" && (forceView || !state.settings)) {
      await loadSettings();
    }
    if (state.view === "deploy" && state.activeToken) {
      renderWizardHeartbeat();
    }
  } catch (err) {
    document.getElementById("api-status-dot").className = "dot dot-red";
  }
}

function renderHeaderAndNav() {
  const s = state.summary;
  if (!s) return;
  document.getElementById("api-status-dot").className = "dot dot-green";
  document.getElementById("api-host-label").textContent = `${location.host} • UDP ${s.syslog_udp_port}`;
  document.getElementById("deploy-node-chip").innerHTML = `<span class="dot dot-green"></span> Cluster Local : ${esc(s.node_name)}`;
  document.getElementById("nav-machines-count").textContent = s.machines_total;
  document.getElementById("nav-drift-count").textContent = s.files_drift;
  document.getElementById("nav-alerts-count").textContent = s.alerts_open;

  const pill = document.getElementById("top-telemetry-pill");
  const txt = document.getElementById("top-telemetry-text");
  txt.textContent = `${s.machines_total} machines • ${s.machines_offline} hors-ligne • ${s.integrity_pct}% intègre`;
  pill.className = "telemetry-pill" + (s.alerts_critical > 0 || s.files_drift > 0 ? " crit" : s.machines_offline > 0 ? " warn" : "");
}

/* ---------- View 1: Overview ---------- */
function renderOverview() {
  const s = state.summary;
  if (!s) return;
  document.getElementById("ov-agents-online").textContent = s.machines_online;
  document.getElementById("ov-agents-meta").textContent = `${s.machines_total} machine(s) enregistrée(s)`;
  document.getElementById("ov-files-audited").textContent = s.files_audited.toLocaleString("fr-FR");
  document.getElementById("ov-integrity-meta").textContent = `Intégrité ${s.integrity_pct}%`;
  document.getElementById("ov-files-drift").textContent = s.files_drift;
  document.getElementById("ov-quarantine-meta").textContent = `${s.files_quarantined} en quarantaine`;
  document.getElementById("ov-alerts-open").textContent = s.alerts_open;
  document.getElementById("ov-alerts-crit").textContent = `${s.alerts_critical} critique(s)`;
  document.getElementById("ov-soar-count").textContent = s.soar_executions;
  document.getElementById("ov-blocked-meta").textContent = `${s.blocked_ips} IP bloquée(s)`;

  const atb = document.getElementById("ov-alerts-tbody");
  if (!state.alerts.length) {
    atb.innerHTML = `<tr><td colspan="4" class="empty-state">Aucune alerte de sécurité pour le moment.</td></tr>`;
  } else {
    atb.innerHTML = state.alerts.slice(0, 6).map((a) => `
      <tr>
        <td>${severityChip(a.severity)}</td>
        <td><strong>${esc(a.title)}</strong><div style="font-size:11.5px;color:var(--muted)">${esc(a.rule_id)} • ${shortTime(a.created_at)}</div></td>
        <td class="mono">${esc(a.source_ip || a.machine_name || "—")}</td>
        <td>${alertStatusChip(a.status)}</td>
      </tr>
    `).join("");
  }

  const mtb = document.getElementById("ov-machines-tbody");
  if (!state.machines.length) {
    mtb.innerHTML = `<tr><td colspan="4" class="empty-state">Aucune machine enrôlée. Cliquez sur <strong>+ Déployer un agent</strong> pour connecter un hôte réel.</td></tr>`;
  } else {
    mtb.innerHTML = state.machines.slice(0, 6).map((m) => `
      <tr>
        <td><strong>${esc(m.name)}</strong><div style="font-size:11.5px;color:var(--muted)">${esc(m.hostname)}</div></td>
        <td class="mono">${esc(m.ip_address)}</td>
        <td class="mono">${m.files_count}</td>
        <td>${m.status === "online" ? '<span class="chip chip-healthy"><span class="dot dot-green"></span>En ligne</span>' : '<span class="chip chip-neutral"><span class="dot dot-slate"></span>Hors ligne</span>'}</td>
      </tr>
    `).join("");
  }
}

/* ---------- View 2: Machines ---------- */
function renderMachines(heartbeats) {
  const s = state.summary;
  if (s) {
    document.getElementById("m-kpi-online").textContent = s.machines_online;
    const pct = s.machines_total ? Math.round((s.machines_online / s.machines_total) * 100) : 0;
    document.getElementById("m-kpi-pct").textContent = `${pct}% connectés`;
    document.getElementById("m-kpi-files").textContent = s.files_audited.toLocaleString("fr-FR");
    document.getElementById("m-kpi-drifts").textContent = s.files_drift;
    document.getElementById("m-kpi-drift-lbl").textContent = s.files_drift ? `${s.files_drift} anomalie(s) détectée(s)` : "Aucune anomalie";
    document.getElementById("m-kpi-offline").textContent = s.machines_offline;
  }

  const q = (document.getElementById("m-filter-search").value || "").toLowerCase();
  const osF = document.getElementById("m-filter-os").value;
  const stF = document.getElementById("m-filter-status").value;
  const rkF = document.getElementById("m-filter-risk").value;

  const filtered = state.machines.filter((m) => {
    if (q && !(m.name.toLowerCase().includes(q) || m.hostname.toLowerCase().includes(q) || m.ip_address.includes(q))) return false;
    if (osF !== "all" && !m.os_type.toLowerCase().includes(osF)) return false;
    if (stF !== "all" && m.status !== stF) return false;
    if (rkF !== "all" && m.risk_level !== rkF) return false;
    return true;
  });

  const tb = document.getElementById("machines-tbody");
  if (!filtered.length) {
    tb.innerHTML = `<tr><td colspan="10" class="empty-state"><h3>Aucune machine surveillée</h3>Déployez un agent Python sur une machine Linux ou Windows depuis l’onglet <strong>Déployer un agent</strong>.</td></tr>`;
  } else {
    tb.innerHTML = filtered.map((m) => `
      <tr>
        <td><input type="checkbox" class="m-row-cb" data-id="${m.id}" ${state.selectedMachines.has(m.id) ? "checked" : ""} /></td>
        <td>
          <strong>${esc(m.name)}</strong>
          <span class="chip chip-neutral" style="margin-left:6px;">${esc(m.env)}</span>
          <div class="mono" style="font-size:11.5px;color:var(--muted)">${esc(m.hostname)}</div>
        </td>
        <td class="mono">${esc(m.ip_address)}</td>
        <td>${esc(m.os_version || m.os_type)}</td>
        <td class="mono">v${esc(m.agent_version)}</td>
        <td class="mono" style="font-size:12px;">${formatAgo(m.seconds_since_heartbeat)}</td>
        <td><strong class="mono">${m.files_count}</strong><div style="font-size:11px;color:${m.drift_count ? 'var(--crit-text)' : 'var(--muted)'}">${m.drift_count ? m.drift_count + ' dérive(s)' : 'chemins FIM'}</div></td>
        <td>${severityChip(m.risk_level)}</td>
        <td>${m.status === "online" ? '<span class="chip chip-healthy"><span class="dot dot-green"></span>Actif</span>' : '<span class="chip chip-neutral"><span class="dot dot-slate"></span>Hors ligne</span>'}</td>
        <td style="white-space:nowrap;">
          <button class="btn btn-secondary btn-sm" onclick="sendMachineCmd(${m.id}, 'scan_now')">Scan</button>
          <button class="btn btn-secondary btn-sm" onclick="sendMachineCmd(${m.id}, 'create_baseline')">Baseline</button>
          <button class="btn btn-danger btn-sm" onclick="deleteMachine(${Number(m.id)})">Suppr.</button>
        </td>
      </tr>
    `).join("");
  }

  document.querySelectorAll(".m-row-cb").forEach((cb) => {
    cb.addEventListener("change", () => {
      const id = Number(cb.dataset.id);
      if (cb.checked) state.selectedMachines.add(id);
      else state.selectedMachines.delete(id);
      updateBulkBar();
    });
  });
  updateBulkBar();

  const hbf = document.getElementById("heartbeat-feed");
  if (!heartbeats || !heartbeats.length) {
    hbf.innerHTML = `<div class="empty-state" style="padding:20px;">Aucun battement de cœur reçu pour le moment.</div>`;
  } else {
    hbf.innerHTML = heartbeats.map((ev) => `
      <div class="hb-row">
        <div>
          <span style="color:var(--muted)">${shortTime(ev.created_at)}</span>
          <strong style="margin:0 8px;color:var(--primary)">${esc(ev.machine_name)}</strong>
          <span>${esc(ev.title)}</span>
        </div>
        <span style="color:var(--muted)">${esc(ev.source_ip)}</span>
      </div>
    `).join("");
  }
}

function updateBulkBar() {
  const bar = document.getElementById("machines-bulk-bar");
  const n = state.selectedMachines.size;
  bar.style.display = n > 0 ? "flex" : "none";
  document.getElementById("bulk-count-label").textContent = `${n} machine(s) sélectionnée(s)`;
}

async function sendMachineCmd(machineId, command) {
  try {
    await api(`/api/machines/${machineId}/commands`, {
      method: "POST",
      body: JSON.stringify({ command }),
    });
    showToast(`Commande '${command}' envoyée à l’agent !`);
  } catch (err) {
    showToast("Erreur : " + err.message);
  }
}
window.sendMachineCmd = sendMachineCmd;

async function deleteMachine(machineId, name) {
  const machine = state.machines.find((m) => m.id === machineId);
  name = name || (machine ? machine.name : String(machineId));
  if (!confirm(`Supprimer la machine "${name}" et son historique FIM ?`)) return;
  try {
    await api(`/api/machines/${machineId}`, { method: "DELETE" });
    state.selectedMachines.delete(machineId);
    showToast(`Machine "${name}" supprimée.`);
    refreshAll(true);
  } catch (err) {
    showToast("Erreur : " + err.message);
  }
}
window.deleteMachine = deleteMachine;

/* ---------- View 3: Deploy Wizard ---------- */
function goWizardStep(step) {
  state.wizardStep = step;
  const isFinal = step === 4;
  document.getElementById("wizard-config-card").style.display = isFinal ? "none" : "block";
  document.getElementById("wizard-step-4").style.display = isFinal ? "block" : "none";
  [1, 2, 3].forEach((n) => {
    document.getElementById("wizard-step-" + n).style.display = n === step ? "block" : "none";
  });
  document.querySelectorAll("#deploy-stepper .step-item").forEach((el) => {
    const s = Number(el.dataset.step);
    el.classList.remove("active", "done");
    if (s === step) el.classList.add("active");
    else if (s < step) el.classList.add("done");
  });
}
window.goWizardStep = goWizardStep;

async function generateEnrollmentToken() {
  const os = document.querySelector('input[name="wiz-os"]:checked').value;
  const name = document.getElementById("wiz-name").value.trim() || "agent-01";
  const env = document.getElementById("wiz-env").value;
  const tags = document.getElementById("wiz-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
  const paths = document.getElementById("wiz-paths").value.split(",").map((s) => s.trim()).filter(Boolean);
  const exclusions = document.getElementById("wiz-exclusions").value.split(",").map((s) => s.trim()).filter(Boolean);
  const logFile = document.getElementById("wiz-logfile").value.trim();
  const realtime = document.getElementById("wiz-realtime").checked;

  try {
    const tok = await api("/api/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify({
        machine_name: name,
        os_type: os,
        env,
        tags,
        watched_paths: paths,
        exclusions,
        realtime,
        log_file: logFile,
      }),
    });
    state.activeToken = tok;
    document.getElementById("wiz-token-input").value = tok.token;
    document.getElementById("wiz-token-input").type = "password";
    document.getElementById("wiz-term-title").textContent = os === "windows" ? "PowerShell • Windows" : `bash terminal • root@${tok.machine_name}`;
    document.getElementById("wiz-cmd-text").textContent = os === "windows" ? tok.windows_command : tok.linux_command;
    document.getElementById("wiz-py-cmd-text").textContent = tok.python_direct_command;
    document.getElementById("wiz-download-yaml").href = `/download/config/${tok.token}`;

    document.getElementById("wiz-summary-box").innerHTML = `
      <div><div class="kpi-label">Système hôte</div><strong>${os === "windows" ? "Windows (PowerShell / Python)" : "Linux (Systemd / Python)"}</strong></div>
      <div><div class="kpi-label">Nom de la sonde</div><strong class="mono">${esc(tok.machine_name)}</strong> <span class="chip chip-neutral">${esc(tok.env)}</span></div>
      <div><div class="kpi-label">Chemins FIM</div><div class="mono" style="font-size:12px;">${esc(tok.watched_paths.join(", "))}</div></div>
      <div><div class="kpi-label">Moteur temps réel</div><span class="chip ${tok.realtime ? "chip-healthy" : "chip-neutral"}">${tok.realtime ? "Actif (Watchdog / Inotify)" : "Scan périodique"}</span></div>
      <div><div class="kpi-label">Signature HMAC-SHA256</div><div class="mono" style="font-size:11px;word-break:break-all;color:var(--muted)">${esc(tok.hmac_sig)}</div></div>
    `;
    goWizardStep(4);
    renderWizardHeartbeat();
    showToast("Clé d’enrôlement HMAC générée !");
  } catch (err) {
    showToast("Erreur génération clé : " + err.message);
  }
}

function renderWizardHeartbeat() {
  if (!state.activeToken) return;
  const targetName = state.activeToken.machine_name;
  const found = state.machines.find((m) => m.name === targetName);
  const chip = document.getElementById("wiz-hb-status-chip");
  const box = document.getElementById("wiz-hb-live-box");
  if (found && found.status === "online") {
    chip.className = "chip chip-healthy";
    chip.innerHTML = '<span class="dot dot-green"></span> Agent connecté !';
    box.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">
        <div>
          <strong style="color:var(--healthy-text)">Premier heartbeat reçu de ${esc(found.name)} (${esc(found.ip_address)}) !</strong>
          <div class="mono" style="font-size:12px;color:var(--muted);margin-top:4px;">OS: ${esc(found.os_version)} • ${found.files_count} fichiers audités • Dernier ping : ${formatAgo(found.seconds_since_heartbeat)}</div>
        </div>
        <button class="btn btn-primary btn-sm" onclick="switchView('machines')">Voir la machine →</button>
      </div>
    `;
  } else {
    chip.className = "chip chip-info";
    chip.innerHTML = '<span class="dot dot-amber"></span> En attente du premier ping...';
    box.innerHTML = `
      <div class="mono" style="font-size:12px;color:var(--muted);line-height:1.8;">
        <div>[${esc(location.host)}] Écoute active pour la sonde '<strong>${esc(targetName)}</strong>'...</div>
        <div>[HMAC-SHA256] Clé d’enrôlement prête et enregistrée en base SQLite.</div>
        <div>[Socket] Exécutez la commande ci-dessus sur votre machine cible.</div>
      </div>
    `;
  }
}

/* ---------- View 4: Files & SHA-256 Diff ---------- */
async function loadFiles() {
  const mSel = document.getElementById("f-filter-machine");
  const prevVal = mSel.value;
  mSel.innerHTML = '<option value="">Toutes les machines</option>' +
    state.machines.map((m) => `<option value="${m.id}">${esc(m.name)} (${esc(m.ip_address)})</option>`).join("");
  mSel.value = prevVal;

  const params = new URLSearchParams();
  if (mSel.value) params.set("machine_id", mSel.value);
  const st = document.getElementById("f-filter-status").value;
  if (st !== "all") params.set("status", st);
  const q = document.getElementById("f-filter-search").value.trim();
  if (q) params.set("search", q);

  state.files = await api("/api/files?" + params.toString());
  const tb = document.getElementById("files-tbody");
  if (!state.files.length) {
    tb.innerHTML = `<tr><td colspan="7" class="empty-state">Aucun fichier surveillé correspondant à ces critères.</td></tr>`;
    return;
  }
  tb.innerHTML = state.files.map((f) => `
    <tr>
      <td><strong>${esc(f.machine_name)}</strong></td>
      <td class="mono" style="font-size:12px;word-break:break-all;">${esc(f.path)}</td>
      <td><span class="hash-pill" onclick="openDiffModal(${f.id})">${esc((f.baseline_sha256 || "").slice(0, 14))}…</span></td>
      <td><span class="hash-pill" onclick="openDiffModal(${f.id})">${esc((f.current_sha256 || "").slice(0, 14))}…</span></td>
      <td class="mono" style="font-size:12px;">${esc(f.permissions || "—")} • ${f.file_size} o</td>
      <td>${fileStatusChip(f.status)}</td>
      <td style="white-space:nowrap;">
        <button class="btn btn-secondary btn-sm" onclick="openDiffModal(${f.id})">Diff SHA-256</button>
        ${f.status !== "healthy" && f.status !== "quarantined" ? `<button class="btn btn-danger btn-sm" onclick="quarantineFile(${f.id})">Quarantaine</button>` : ""}
      </td>
    </tr>
  `).join("");
}

function renderCharDiff(baseHash, currHash) {
  const b = String(baseHash || "");
  const c = String(currHash || "");
  let html = "";
  for (let i = 0; i < c.length; i++) {
    const ch = esc(c[i]);
    if (b[i] !== c[i]) html += `<span class="diff-char-changed">${ch}</span>`;
    else html += ch;
  }
  return html;
}

async function openDiffModal(fileId) {
  const f = await api(`/api/files/${fileId}`);
  const body = document.getElementById("diff-modal-body");
  body.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px;">
      <div>
        <div class="kpi-label">Fichier surveillé (${esc(f.machine_name)})</div>
        <div class="mono" style="font-size:13.5px;font-weight:600;color:var(--primary);word-break:break-all;">${esc(f.path)}</div>
      </div>
      ${fileStatusChip(f.status)}
    </div>
    <div class="diff-box">
      <div class="diff-pane">
        <div class="diff-pane-title">Empreinte Baseline SHA-256 (Référence)</div>
        <div class="diff-hash">${esc(f.baseline_sha256)}</div>
      </div>
      <div class="diff-pane">
        <div class="diff-pane-title">Empreinte Actuelle SHA-256 (Diff caractère par caractère)</div>
        <div class="diff-hash">${renderCharDiff(f.baseline_sha256, f.current_sha256)}</div>
      </div>
    </div>
    <div style="margin-top:14px;display:flex;gap:16px;font-size:12px;color:var(--muted);" class="mono">
      <span>Permissions : ${esc(f.permissions || "—")}</span>
      <span>Taille : ${f.file_size} octets</span>
      <span>Dernière vérif : ${shortTime(f.last_checked)}</span>
    </div>
    <div style="margin-top:18px;display:flex;justify-content:flex-end;gap:10px;flex-wrap:wrap;">
      ${f.status !== "healthy" ? `<button class="btn btn-primary" onclick="acceptBaseline(${f.id})">Accepter comme nouvelle baseline</button>` : ""}
      ${f.status !== "quarantined" && f.status !== "deleted" ? `<button class="btn btn-danger" onclick="quarantineFile(${f.id})">Mettre en quarantaine</button>` : ""}
      <button class="btn btn-secondary" onclick="closeDiffModal()">Fermer</button>
    </div>
  `;
  document.getElementById("diff-modal").classList.add("open");
}
window.openDiffModal = openDiffModal;

function closeDiffModal() {
  document.getElementById("diff-modal").classList.remove("open");
}
window.closeDiffModal = closeDiffModal;

async function acceptBaseline(fileId) {
  await api(`/api/files/${fileId}/accept-baseline`, { method: "POST" });
  showToast("Nouvelle baseline SHA-256 validée !");
  closeDiffModal();
  refreshAll(true);
}
window.acceptBaseline = acceptBaseline;

async function quarantineFile(fileId) {
  await api(`/api/files/${fileId}/quarantine`, { method: "POST" });
  showToast("Commande de quarantaine envoyée à l’agent !");
  closeDiffModal();
  refreshAll(true);
}
window.quarantineFile = quarantineFile;

/* ---------- View 5: Events ---------- */
async function loadEvents() {
  const params = new URLSearchParams();
  const cat = document.getElementById("e-filter-category").value;
  const sev = document.getElementById("e-filter-severity").value;
  const q = document.getElementById("e-filter-search").value.trim();
  if (cat !== "all") params.set("category", cat);
  if (sev !== "all") params.set("severity", sev);
  if (q) params.set("search", q);

  state.events = await api("/api/events?" + params.toString());
  const tb = document.getElementById("events-tbody");
  if (!state.events.length) {
    tb.innerHTML = `<tr><td colspan="5" class="empty-state">Aucun événement enregistré.</td></tr>`;
    return;
  }
  tb.innerHTML = state.events.map((ev) => `
    <tr>
      <td class="mono" style="font-size:12px;white-space:nowrap;">${shortTime(ev.created_at)}</td>
      <td><span class="chip chip-neutral">${esc(ev.category.toUpperCase())}</span></td>
      <td>${severityChip(ev.severity)}</td>
      <td class="mono" style="font-size:12px;">${esc(ev.machine_name || "—")}${ev.source_ip ? " • " + esc(ev.source_ip) : ""}</td>
      <td>
        <strong>${esc(ev.title)}</strong>
        ${ev.raw_message ? `<div class="mono" style="font-size:11.5px;color:var(--muted);word-break:break-all;">${esc(ev.raw_message.slice(0, 180))}</div>` : ""}
      </td>
    </tr>
  `).join("");
}

/* ---------- View 6: Alerts & SOAR ---------- */
async function loadAlertsAndSoar() {
  const params = new URLSearchParams();
  const st = document.getElementById("a-filter-status").value;
  const sev = document.getElementById("a-filter-severity").value;
  if (st !== "all") params.set("status", st);
  if (sev !== "all") params.set("severity", sev);

  const [alerts, execs, blocked, incidents] = await Promise.all([
    api("/api/alerts?" + params.toString()),
    api("/api/soar/executions"),
    api("/api/soar/blocked-ips"),
    api("/api/soar/incidents"),
  ]);
  state.alerts = alerts;
  state.soarExecutions = execs;
  state.blockedIps = blocked;
  state.incidents = incidents;

  const atb = document.getElementById("alerts-tbody");
  if (!alerts.length) {
    atb.innerHTML = `<tr><td colspan="6" class="empty-state">Aucune alerte de sécurité.</td></tr>`;
  } else {
    atb.innerHTML = alerts.map((a) => `
      <tr>
        <td class="mono" style="font-size:12px;">#${a.id}<div style="color:var(--muted)">${esc(a.rule_id)}</div></td>
        <td>${severityChip(a.severity)}</td>
        <td>
          <strong>${esc(a.title)}</strong>
          <div style="font-size:12px;color:var(--muted)">${esc(a.description)}</div>
        </td>
        <td class="mono" style="font-size:12px;">${esc(a.machine_name || "—")}${a.source_ip ? "<div>" + esc(a.source_ip) + "</div>" : ""}</td>
        <td>${alertStatusChip(a.status)}</td>
        <td style="white-space:nowrap;">
          ${a.status !== "resolved" ? `<button class="btn btn-secondary btn-sm" onclick="setAlertStatus(${a.id}, 'resolved')">Résoudre</button>` : ""}
          ${a.source_ip ? `<button class="btn btn-danger btn-sm" onclick="blockAlertIp(${a.id})">Bloquer IP</button>` : ""}
          ${a.file_path && a.machine_id ? `<button class="btn btn-danger btn-sm" onclick="quarantineAlertFile(${a.id})">Quarantaine</button>` : ""}
        </td>
      </tr>
    `).join("");
  }

  const stb = document.getElementById("soar-exec-tbody");
  if (!execs.length) {
    stb.innerHTML = `<tr><td colspan="6" class="empty-state">Aucune exécution SOAR enregistrée.</td></tr>`;
  } else {
    stb.innerHTML = execs.map((x) => `
      <tr>
        <td class="mono" style="font-size:12px;white-space:nowrap;">${shortTime(x.created_at)}</td>
        <td><strong>${esc(x.playbook_name)}</strong></td>
        <td class="mono" style="font-size:12px;">${esc(x.action_type)}</td>
        <td class="mono" style="font-size:12px;">${esc(x.target)}</td>
        <td><span class="chip ${x.status === "success" ? "chip-healthy" : x.status === "failed" ? "chip-crit" : "chip-info"}">${esc(x.status)}</span></td>
        <td style="font-size:12px;color:var(--muted)">${esc(x.response_detail)}</td>
      </tr>
    `).join("");
  }

  const btb = document.getElementById("blocked-tbody");
  if (!blocked.length) {
    btb.innerHTML = `<tr><td colspan="5" class="empty-state">Aucune adresse IP dans la blocklist active.</td></tr>`;
  } else {
    btb.innerHTML = blocked.map((b) => `
      <tr>
        <td class="mono"><strong>${esc(b.ip_address)}</strong></td>
        <td>${esc(b.reason)}</td>
        <td><span class="chip chip-neutral">${esc(b.source)}</span></td>
        <td class="mono" style="font-size:12px;">${shortTime(b.created_at)}</td>
        <td><button class="btn btn-secondary btn-sm" onclick="unblockIp(${b.id})">Débloquer</button></td>
      </tr>
    `).join("");
  }

  const itb = document.getElementById("incidents-tbody");
  if (!incidents.length) {
    itb.innerHTML = `<tr><td colspan="5" class="empty-state">Aucun ticket d’incident ouvert.</td></tr>`;
  } else {
    itb.innerHTML = incidents.map((i) => `
      <tr>
        <td class="mono"><strong>${esc(i.ticket_ref)}</strong></td>
        <td>${severityChip(i.severity)}</td>
        <td><strong>${esc(i.title)}</strong><div style="font-size:12px;color:var(--muted)">${esc(i.summary)}</div></td>
        <td><span class="chip chip-warn">${esc(i.status)}</span></td>
        <td class="mono" style="font-size:12px;">${shortTime(i.created_at)}</td>
      </tr>
    `).join("");
  }
}

async function setAlertStatus(id, status) {
  await api(`/api/alerts/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
  showToast(`Alerte #${id} mise à jour (${status}).`);
  refreshAll(true);
}
window.setAlertStatus = setAlertStatus;

async function blockAlertIp(id) {
  await api(`/api/alerts/${id}/block-ip`, { method: "POST" });
  showToast("IP ajoutée à la blocklist SOAR !");
  refreshAll(true);
}
window.blockAlertIp = blockAlertIp;

async function quarantineAlertFile(id) {
  await api(`/api/alerts/${id}/quarantine`, { method: "POST" });
  showToast("Commande de quarantaine envoyée à l’agent !");
  refreshAll(true);
}
window.quarantineAlertFile = quarantineAlertFile;

async function unblockIp(id) {
  await api(`/api/soar/blocked-ips/${id}`, { method: "DELETE" });
  showToast("Adresse IP retirée de la blocklist.");
  refreshAll(true);
}
window.unblockIp = unblockIp;

/* ---------- View 7: Settings ---------- */
async function loadSettings() {
  const s = await api("/api/settings");
  state.settings = s;
  document.getElementById("set-bf-threshold").value = s.bruteforce_threshold;
  document.getElementById("set-bf-window").value = s.bruteforce_window_sec;
  document.getElementById("set-ps-threshold").value = s.portscan_threshold;
  document.getElementById("set-ps-window").value = s.portscan_window_sec;
  document.getElementById("set-critical-paths").value = s.critical_fim_paths;
  document.getElementById("set-pb-block").checked = s.playbook_block_ip_enabled === "true";
  document.getElementById("set-pb-block-mode").value = s.playbook_block_ip_mode;
  document.getElementById("set-pfsense-host").value = s.pfsense_host;
  document.getElementById("set-pfsense-user").value = s.pfsense_ssh_user;
  document.getElementById("set-pb-quarantine").checked = s.playbook_quarantine_enabled === "true";
  document.getElementById("set-pb-ticket").checked = s.playbook_ticket_enabled === "true";
  document.getElementById("set-shuffle-url").value = s.shuffle_webhook_url;
  document.getElementById("set-thehive-url").value = s.thehive_url;
  document.getElementById("set-thehive-key").value = s.thehive_api_key;
}

async function saveSettings() {
  const payload = {
    bruteforce_threshold: document.getElementById("set-bf-threshold").value,
    bruteforce_window_sec: document.getElementById("set-bf-window").value,
    portscan_threshold: document.getElementById("set-ps-threshold").value,
    portscan_window_sec: document.getElementById("set-ps-window").value,
    critical_fim_paths: document.getElementById("set-critical-paths").value,
    playbook_block_ip_enabled: document.getElementById("set-pb-block").checked ? "true" : "false",
    playbook_block_ip_mode: document.getElementById("set-pb-block-mode").value,
    pfsense_host: document.getElementById("set-pfsense-host").value,
    pfsense_ssh_user: document.getElementById("set-pfsense-user").value,
    playbook_quarantine_enabled: document.getElementById("set-pb-quarantine").checked ? "true" : "false",
    playbook_ticket_enabled: document.getElementById("set-pb-ticket").checked ? "true" : "false",
    shuffle_webhook_url: document.getElementById("set-shuffle-url").value.trim(),
    thehive_url: document.getElementById("set-thehive-url").value.trim(),
    thehive_api_key: document.getElementById("set-thehive-key").value.trim(),
  };
  await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
  showToast("Paramètres et règles enregistrés en base SQLite !");
}

/* ---------- Event Listeners ---------- */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("#sidebar-nav .nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.getElementById("btn-top-deploy").addEventListener("click", () => switchView("deploy"));
  document.getElementById("btn-refresh-all").addEventListener("click", () => { refreshAll(true); showToast("Données actualisées."); });

  // Global search jumps to files or events
  document.getElementById("global-search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const q = e.target.value.trim();
      if (!q) return;
      document.getElementById("f-filter-search").value = q;
      switchView("files");
    }
  });

  // Overview Brute-force test button
  document.getElementById("btn-sim-bf").addEventListener("click", async () => {
    const ip = document.getElementById("sim-ip").value.trim() || "185.220.101.42";
    const res = await api("/api/test/simulate-bruteforce", {
      method: "POST",
      body: JSON.stringify({ attacker_ip: ip, username: "root", attempts: 6 }),
    });
    showToast(`Test exécuté : ${res.lines_sent} logs SSH injectés, ${res.alerts_triggered} alerte(s) déclenchée(s) !`);
    refreshAll(true);
  });

  // Machine filters & bulk
  ["m-filter-search", "m-filter-os", "m-filter-status", "m-filter-risk"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => refreshAll(false));
  });
  document.getElementById("m-select-all").addEventListener("change", (e) => {
    state.selectedMachines.clear();
    if (e.target.checked) state.machines.forEach((m) => state.selectedMachines.add(m.id));
    refreshAll(false);
  });
  document.getElementById("btn-bulk-clear").addEventListener("click", () => {
    state.selectedMachines.clear();
    document.getElementById("m-select-all").checked = false;
    refreshAll(false);
  });
  document.getElementById("btn-bulk-scan").addEventListener("click", async () => {
    for (const id of state.selectedMachines) await sendMachineCmd(id, "scan_now");
  });
  document.getElementById("btn-bulk-baseline").addEventListener("click", async () => {
    for (const id of state.selectedMachines) await sendMachineCmd(id, "create_baseline");
  });

  // Wizard
  document.querySelectorAll('input[name="wiz-os"]').forEach((radio) => {
    radio.addEventListener("change", () => {
      const windows = document.querySelector('input[name="wiz-os"]:checked').value === "windows";
      document.getElementById("wiz-paths").value = windows
        ? "C:\\Windows\\System32\\drivers\\etc,C:\\Users\\Public"
        : "/etc, /var/www";
      document.getElementById("wiz-logfile").value = windows ? "" : "/var/log/auth.log";
    });
  });
  document.getElementById("btn-generate-token").addEventListener("click", generateEnrollmentToken);
  document.getElementById("btn-toggle-token").addEventListener("click", () => {
    const inp = document.getElementById("wiz-token-input");
    inp.type = inp.type === "password" ? "text" : "password";
  });
  document.getElementById("btn-copy-token").addEventListener("click", () => copyText(document.getElementById("wiz-token-input").value, "Clé HMAC copiée !"));
  document.getElementById("btn-copy-cmd").addEventListener("click", () => copyText(document.getElementById("wiz-cmd-text").textContent, "Commande d’installation copiée !"));
  document.getElementById("btn-copy-py-cmd").addEventListener("click", () => copyText(document.getElementById("wiz-py-cmd-text").textContent, "Commande Python copiée !"));

  // Files & Events & Alerts filters
  ["f-filter-search", "f-filter-machine", "f-filter-status"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadFiles());
  });
  ["e-filter-search", "e-filter-category", "e-filter-severity"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadEvents());
  });
  ["a-filter-status", "a-filter-severity"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadAlertsAndSoar());
  });

  // Alerts tabs
  document.querySelectorAll("#alerts-tabs .tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#alerts-tabs .tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll("#view-alerts .tab-pane").forEach((p) => (p.style.display = "none"));
      document.getElementById(btn.dataset.tab).style.display = "block";
    });
  });

  // Manual block IP
  document.getElementById("btn-manual-block").addEventListener("click", async () => {
    const ip = document.getElementById("manual-block-ip").value.trim();
    const reason = document.getElementById("manual-block-reason").value.trim() || "Blocage manuel SOC";
    if (!ip) return;
    await api("/api/soar/blocked-ips", { method: "POST", body: JSON.stringify({ ip_address: ip, reason }) });
    document.getElementById("manual-block-ip").value = "";
    showToast(`IP ${ip} ajoutée à la blocklist active.`);
    loadAlertsAndSoar();
  });

  // Settings
  document.getElementById("btn-save-settings").addEventListener("click", saveSettings);
  document.getElementById("btn-test-webhook").addEventListener("click", async () => {
    const url = document.getElementById("set-shuffle-url").value.trim();
    if (!url) { showToast("Saisissez d’abord une URL Webhook Shuffle."); return; }
    try {
      const r = await api("/api/soar/test-webhook", { method: "POST", body: JSON.stringify({ url }) });
      showToast(`Test Webhook (${r.status}) : ${r.response_detail}`);
    } catch (err) {
      showToast("Erreur Webhook : " + err.message);
    }
  });

  // Support URL hash deep-linking (#overview, #machines, #deploy, #files, #events, #alerts, #settings)
  const h = (location.hash || "").replace(/^#/, "");
  if (h && document.getElementById("view-" + h)) {
    switchView(h);
  } else {
    refreshAll(true);
  }
  setInterval(() => refreshAll(false), 4000);
});
