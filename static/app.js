// Dashboard de descubrimiento de dispositivos — cliente SSE.

// --- Navegación por pestañas ---
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
    tab.classList.add("active");
    document.getElementById("view-" + tab.dataset.view).classList.remove("hidden");
    if (tab.dataset.view === "telemetry" && window.onTelemetryTabShown) {
      window.onTelemetryTabShown();
    }
  });
});

const scanBtn = document.getElementById("scan-btn");
const progressFill = document.getElementById("progress-fill");
const progressText = document.getElementById("progress-text");
const foundCounter = document.getElementById("found-counter");
const tbody = document.getElementById("devices-body");
const alertBar = document.getElementById("alert-bar");

let devices = new Map(); // ip -> elemento <tr>
let newCount = 0;
let eventSource = null;

// Cargar info de la red al abrir.
loadNetworkInfo();

async function loadNetworkInfo() {
  try {
    const res = await fetch("/api/network");
    if (!res.ok) throw new Error(await res.text());
    const n = await res.json();
    document.getElementById("net-cidr").textContent = `${n.network}/${n.prefix}`;
    document.getElementById("net-iface").textContent = n.interface;
    document.getElementById("net-localip").textContent = n.local_ip;
    document.getElementById("net-hosts").textContent = n.host_count;
  } catch (e) {
    document.getElementById("net-cidr").textContent = "no detectada";
    console.error("Error al detectar la red:", e);
  }
}

scanBtn.addEventListener("click", startScan);

function startScan() {
  if (eventSource) eventSource.close();
  devices.clear();
  newCount = 0;
  tbody.innerHTML = "";
  alertBar.classList.add("hidden");
  alertBar.textContent = "";
  foundCounter.textContent = "0 dispositivos";
  progressFill.style.width = "0%";
  progressText.textContent = "Iniciando barrido ICMP + mDNS…";
  scanBtn.disabled = true;

  eventSource = new EventSource("/api/scan");

  eventSource.onmessage = (msg) => {
    const ev = JSON.parse(msg.data);
    switch (ev.type) {
      case "progress": handleProgress(ev); break;
      case "device": addDevice(ev); break;
      case "done": finishScan(ev); break;
      case "error":
        progressText.textContent = "Error: " + ev.message;
        scanBtn.disabled = false;
        eventSource.close();
        break;
    }
  };

  eventSource.onerror = () => {
    scanBtn.disabled = false;
    if (eventSource) eventSource.close();
  };
}

function handleProgress(ev) {
  const pct = ev.total ? Math.round((ev.scanned / ev.total) * 100) : 0;
  progressFill.style.width = pct + "%";
  progressText.textContent = `Barriendo… ${ev.scanned}/${ev.total} (${pct}%)`;
}

function addDevice(d) {
  const tr = document.createElement("tr");
  if (d.is_new && !d.is_self) {
    tr.classList.add("row-new");
    newCount++;
  }

  // Estado
  const statusClass = d.responded_ping ? "ping" : "arp";
  const statusLabel = d.responded_ping ? "Activo (ping)" : "Visto (ARP)";
  const newBadge = d.is_new && !d.is_self ? '<span class="badge new">NUEVO</span>' : "";

  // Fabricante / privacidad / este equipo
  let vendorCell;
  if (d.is_self) {
    vendorCell = '<span class="vendor-tag self">★ Este equipo</span>';
  } else if (d.vendor) {
    vendorCell = `<span class="vendor-tag">${escapeHtml(d.vendor)}</span>`;
  } else if (d.randomized_mac) {
    vendorCell = '<span class="vendor-tag random">🔒 MAC aleatoria</span>';
  } else {
    vendorCell = '<span class="muted">desconocido</span>';
  }

  // Etiqueta editable
  const labelText = d.label ? escapeHtml(d.label) : "";
  const labelCell = `<span class="label-edit" data-key="${escapeHtml(d.key)}"
      title="Clic para editar">${labelText || '<span class="muted">+ etiqueta</span>'}</span>`;

  tr.innerHTML = `
    <td><span class="dot ${statusClass}"></span><span class="status-label">${statusLabel}</span>${newBadge}</td>
    <td>${labelCell}</td>
    <td class="mono">${d.ip}</td>
    <td class="mono">${d.mac || '<span class="muted">—</span>'}</td>
    <td>${vendorCell}</td>
    <td>${d.hostname ? escapeHtml(d.hostname) : '<span class="muted">—</span>'}</td>
    <td class="mono">${d.rtt_ms != null ? d.rtt_ms + " ms" : '<span class="muted">—</span>'}</td>
    <td><button class="ports-btn" data-ip="${d.ip}">Escanear</button></td>
  `;

  tr.querySelector(".label-edit").addEventListener("click", (e) => editLabel(e.target.closest(".label-edit"), d));
  tr.querySelector(".ports-btn").addEventListener("click", (e) => scanPorts(e.target, d.ip, tr));

  devices.set(d.ip, tr);
  insertSorted(tr, d.ip);
  foundCounter.textContent = `${devices.size} dispositivo${devices.size === 1 ? "" : "s"}`;
  refreshAlert();
}

function refreshAlert() {
  if (newCount > 0) {
    alertBar.classList.remove("hidden");
    alertBar.textContent = `⚠️ ${newCount} dispositivo(s) NUEVO(s) detectado(s) por primera vez. Revísalos: pueden ser intrusos.`;
  }
}

async function editLabel(span, d) {
  const current = d.label || "";
  const input = document.createElement("input");
  input.type = "text";
  input.value = current;
  input.className = "label-input";
  input.placeholder = "p. ej. TV salón";
  span.replaceWith(input);
  input.focus();

  const commit = async () => {
    const value = input.value.trim();
    try {
      await fetch("/api/label", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: d.key, label: value || null }),
      });
      d.label = value;
    } catch (e) { console.error(e); }
    const newSpan = document.createElement("span");
    newSpan.className = "label-edit";
    newSpan.dataset.key = d.key;
    newSpan.title = "Clic para editar";
    newSpan.innerHTML = value ? escapeHtml(value) : '<span class="muted">+ etiqueta</span>';
    newSpan.addEventListener("click", () => editLabel(newSpan, d));
    input.replaceWith(newSpan);
  };

  input.addEventListener("keydown", (e) => { if (e.key === "Enter") input.blur(); if (e.key === "Escape") { input.value = current; input.blur(); } });
  input.addEventListener("blur", commit);
}

async function scanPorts(btn, ip, tr) {
  btn.disabled = true;
  btn.textContent = "Escaneando…";
  // Quitar fila de resultados previa.
  const existing = tr.nextElementSibling;
  if (existing && existing.classList.contains("ports-row")) existing.remove();

  try {
    const res = await fetch(`/api/ports/${ip}`);
    const ports = await res.json();
    const row = document.createElement("tr");
    row.className = "ports-row";
    const cell = document.createElement("td");
    cell.colSpan = 8;
    if (ports.length === 0) {
      cell.innerHTML = `<span class="muted">Sin puertos abiertos comunes en ${ip}.</span>`;
    } else {
      cell.innerHTML = `<strong>Puertos abiertos en ${ip}:</strong> ` +
        ports.map(p => `<span class="port-chip">${p.port} · ${escapeHtml(p.service)}</span>`).join(" ");
    }
    row.appendChild(cell);
    tr.after(row);
  } catch (e) {
    console.error(e);
  } finally {
    btn.disabled = false;
    btn.textContent = "Escanear";
  }
}

function insertSorted(tr, ip) {
  const key = ipKey(ip);
  let inserted = false;
  for (const row of tbody.children) {
    if (row.dataset.ipkey && Number(row.dataset.ipkey) > key) {
      tbody.insertBefore(tr, row);
      inserted = true;
      break;
    }
  }
  if (!inserted) tbody.appendChild(tr);
  tr.dataset.ipkey = key;
}

function ipKey(ip) {
  return ip.split(".").reduce((acc, o) => acc * 256 + Number(o), 0);
}

function finishScan(ev) {
  progressFill.style.width = "100%";
  progressText.textContent = `Escaneo completado — ${ev.found} dispositivo(s) encontrados`;
  scanBtn.disabled = false;
  if (eventSource) eventSource.close();
  if (devices.size === 0) {
    tbody.innerHTML = '<tr class="empty"><td colspan="8">No se encontraron dispositivos.</td></tr>';
  }
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
