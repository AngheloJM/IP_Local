// Vista de telemetría — captura de conexiones externas en vivo.

const ifaceSelect = document.getElementById("iface-select");
const startBtn = document.getElementById("capture-start");
const stopBtn = document.getElementById("capture-stop");
const capStatus = document.getElementById("cap-status");
const telBody = document.getElementById("telemetry-body");
const telCounter = document.getElementById("tel-counter");
const filterTelemetry = document.getElementById("filter-telemetry");
const filterPlain = document.getElementById("filter-plain");

let refreshTimer = null;
let interfacesLoaded = false;

const targetSelect = document.getElementById("target-select");
const mitmStartBtn = document.getElementById("mitm-start");
const mitmStatus = document.getElementById("mitm-status");

// Cargar interfaces y objetivos la primera vez que se abre la pestaña.
window.onTelemetryTabShown = () => {
  if (!interfacesLoaded) {
    loadInterfaces();
    loadTargets();
  }
};

async function loadTargets() {
  try {
    const res = await fetch("/api/history");
    const devs = await res.json();
    devs.sort((a, b) => ipKeyOf(a.last_ip) - ipKeyOf(b.last_ip));
    targetSelect.innerHTML = '<option value="">Elige un dispositivo…</option>';
    for (const d of devs) {
      if (!d.last_ip || !d.last_ip.includes(".")) continue;
      const opt = document.createElement("option");
      opt.value = d.last_ip;
      const name = d.label || d.last_mac || "";
      opt.textContent = name ? `${d.last_ip} — ${name}` : d.last_ip;
      targetSelect.appendChild(opt);
    }
  } catch (e) {
    console.error(e);
  }
}

function ipKeyOf(ip) {
  if (!ip) return 0;
  return ip.split(".").reduce((a, o) => a * 256 + (Number(o) || 0), 0);
}

mitmStartBtn.addEventListener("click", async () => {
  const target = targetSelect.value;
  if (!target) {
    alert("Elige primero un dispositivo objetivo.");
    return;
  }
  const ok = confirm(
    `Vas a redirigir el tráfico de ${target} a través de este PC (ARP spoofing).\n\n` +
      `• Requiere que IP_Local se esté ejecutando como ADMINISTRADOR.\n` +
      `• Puede ralentizar ese dispositivo mientras dure.\n` +
      `• Al detener, se restaura el ARP automáticamente.\n\n` +
      `Úsalo solo en tu propia red. ¿Continuar?`
  );
  if (!ok) return;

  mitmStartBtn.disabled = true;
  mitmStatus.textContent = "Iniciando MITM…";
  try {
    const res = await fetch("/api/mitm/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_ip: target }),
    });
    if (!res.ok) throw new Error(await res.text());
    const info = await res.json();
    mitmStatus.textContent = `🎯 MITM activo → ${info.target_ip} (${info.target_mac})`;
    mitmStatus.className = "cap-status active";
    capStatus.textContent = "Capturando (MITM)…";
    capStatus.className = "cap-status active";
    stopBtn.disabled = false;
    startBtn.disabled = true;
    startRefresh();
  } catch (e) {
    mitmStatus.textContent = "Error: " + e.message;
    console.error(e);
  } finally {
    mitmStartBtn.disabled = false;
  }
});

async function loadInterfaces() {
  try {
    const res = await fetch("/api/interfaces");
    const ifaces = await res.json();
    ifaceSelect.innerHTML = "";
    // Ordenar: las que tienen dirección IPv4 privada primero (suelen ser la activa).
    ifaces.sort((a, b) => scoreIface(b) - scoreIface(a));
    for (const i of ifaces) {
      const opt = document.createElement("option");
      opt.value = i.name;
      const desc = i.description || i.name;
      const addrs = i.addresses.filter((a) => a.includes(".")).join(", ");
      opt.textContent = addrs ? `${desc} — ${addrs}` : desc;
      ifaceSelect.appendChild(opt);
    }
    interfacesLoaded = true;
  } catch (e) {
    ifaceSelect.innerHTML = "<option>Error al listar interfaces</option>";
    console.error(e);
  }
}

function scoreIface(i) {
  const v4 = i.addresses.find((a) => a.includes("."));
  if (!v4) return 0;
  if (v4.startsWith("192.168.") || v4.startsWith("10.") || v4.startsWith("172.")) return 2;
  return 1;
}

startBtn.addEventListener("click", async () => {
  const iface = ifaceSelect.value;
  if (!iface) return;
  startBtn.disabled = true;
  try {
    const res = await fetch("/api/capture/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ iface }),
    });
    if (!res.ok) throw new Error(await res.text());
    stopBtn.disabled = false;
    capStatus.textContent = "Capturando…";
    capStatus.className = "cap-status active";
    startRefresh();
  } catch (e) {
    startBtn.disabled = false;
    capStatus.textContent = "Error: " + e.message;
    console.error(e);
  }
});

stopBtn.addEventListener("click", async () => {
  await fetch("/api/capture/stop", { method: "POST" });
  stopBtn.disabled = true;
  startBtn.disabled = false;
  capStatus.textContent = "Detenida";
  capStatus.className = "cap-status";
  mitmStatus.textContent = "ARP restaurado";
  mitmStatus.className = "cap-status";
  stopRefresh();
  refreshData(); // un último refresco
});

function startRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshData();
  refreshTimer = setInterval(refreshData, 2000);
}
function stopRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = null;
}

[filterTelemetry, filterPlain].forEach((c) => c.addEventListener("change", refreshData));

let lastData = [];

async function refreshData() {
  try {
    const [statusRes, dataRes] = await Promise.all([
      fetch("/api/telemetry/status"),
      fetch("/api/telemetry"),
    ]);
    const status = await statusRes.json();
    lastData = await dataRes.json();
    capStatus.textContent = status.capturing
      ? `Capturando — ${status.packets} paquetes`
      : "Detenida";
    render();
  } catch (e) {
    console.error(e);
  }
}

function render() {
  let data = lastData;
  if (filterTelemetry.checked) data = data.filter((d) => d.is_telemetry);
  if (filterPlain.checked) data = data.filter((d) => d.encrypted === false);

  telCounter.textContent = `${data.length} conexion${data.length === 1 ? "" : "es"}`;

  if (data.length === 0) {
    telBody.innerHTML = '<tr class="empty"><td colspan="8">Sin conexiones que mostrar todavía…</td></tr>';
    return;
  }

  telBody.innerHTML = "";
  for (const d of data) {
    const tr = document.createElement("tr");
    if (d.is_telemetry) tr.classList.add("row-telemetry");

    const dest = d.domain
      ? `<strong>${escapeHtml(d.domain)}</strong><br><span class="muted mono">${d.remote_ip}</span>`
      : `<span class="mono">${d.remote_ip}</span>`;

    let enc;
    if (d.encrypted === true) enc = '<span class="enc yes">🔒 Cifrado</span>';
    else if (d.encrypted === false) enc = '<span class="enc no">⚠️ Texto plano</span>';
    else enc = '<span class="muted">?</span>';

    const tipo = d.is_telemetry
      ? '<span class="tag-tel">📡 Telemetría</span>'
      : '<span class="muted">normal</span>';

    const sample = d.plaintext_sample
      ? `<div class="sample">${escapeHtml(d.plaintext_sample)}</div>`
      : "";

    tr.innerHTML = `
      <td class="mono">${d.local_ip}</td>
      <td>${dest}${sample}</td>
      <td class="mono">${d.remote_port}/${d.proto}</td>
      <td>${enc}</td>
      <td>${tipo}</td>
      <td class="mono">${formatBytes(d.bytes)}</td>
      <td class="mono">${d.packets}</td>
      <td class="mono">${timeAgo(d.last_seen)}</td>
    `;
    telBody.appendChild(tr);
  }
}

function formatBytes(b) {
  if (b < 1024) return b + " B";
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
  return (b / 1024 / 1024).toFixed(2) + " MB";
}

function timeAgo(epoch) {
  const secs = Math.floor(Date.now() / 1000) - epoch;
  if (secs < 5) return "ahora";
  if (secs < 60) return secs + "s";
  if (secs < 3600) return Math.floor(secs / 60) + "min";
  return Math.floor(secs / 3600) + "h";
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
