//! Estado compartido y análisis de telemetría (Módulo 3).
//!
//! Mantiene en memoria las conexiones externas observadas por la captura, con
//! el dominio asociado (vía DNS/SNI/Host), si va cifrado o en texto plano, y si
//! parece tráfico de telemetría/rastreo.

use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Una conexión agregada: dispositivo local -> destino externo.
#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub local_ip: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub proto: String,
    /// Dominio asociado al destino (de DNS, SNI o cabecera Host).
    pub domain: Option<String>,
    /// true cifrado (TLS/443), false texto plano (HTTP/80...), None desconocido.
    pub encrypted: Option<bool>,
    /// true si el dominio/destino parece telemetría o rastreo.
    pub is_telemetry: bool,
    /// Muestra de contenido en texto plano (primera línea HTTP), si la hubo.
    pub plaintext_sample: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

/// Estado de la captura, para el panel.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureStatus {
    pub capturing: bool,
    pub interface: Option<String>,
    pub packets: u64,
    pub endpoints: usize,
    pub started: u64,
}

struct Inner {
    flows: HashMap<String, Endpoint>,
    /// Caché IP -> dominio descubierto por DNS.
    dns: HashMap<Ipv4Addr, String>,
    capturing: bool,
    interface: Option<String>,
    packets: u64,
    started: u64,
}

pub struct TelemetryState {
    inner: Mutex<Inner>,
}

impl TelemetryState {
    pub fn new() -> Self {
        TelemetryState {
            inner: Mutex::new(Inner {
                flows: HashMap::new(),
                dns: HashMap::new(),
                capturing: false,
                interface: None,
                packets: 0,
                started: 0,
            }),
        }
    }

    pub fn mark_started(&self, interface: &str) {
        let mut g = self.inner.lock().unwrap();
        g.capturing = true;
        g.interface = Some(interface.to_string());
        g.packets = 0;
        g.started = now();
        g.flows.clear();
    }

    pub fn mark_stopped(&self) {
        self.inner.lock().unwrap().capturing = false;
    }

    pub fn status(&self) -> CaptureStatus {
        let g = self.inner.lock().unwrap();
        CaptureStatus {
            capturing: g.capturing,
            interface: g.interface.clone(),
            packets: g.packets,
            endpoints: g.flows.len(),
            started: g.started,
        }
    }

    /// Registra un dominio descubierto por DNS para una IP.
    pub fn record_dns(&self, ip: Ipv4Addr, domain: String) {
        let mut g = self.inner.lock().unwrap();
        // Si ya hay flujos hacia esa IP sin dominio, etiquetarlos.
        let is_tel = is_telemetry_domain(&domain);
        for ep in g.flows.values_mut() {
            if ep.remote_ip == ip.to_string() && ep.domain.is_none() {
                ep.domain = Some(domain.clone());
                ep.is_telemetry = ep.is_telemetry || is_tel;
            }
        }
        g.dns.insert(ip, domain);
    }

    /// Registra un paquete observado entre `local` y `remote`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_flow(
        &self,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        remote_port: u16,
        proto: &str,
        bytes: u64,
        sni: Option<String>,
        http_host: Option<String>,
        http_sample: Option<String>,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.packets += 1;

        let known_domain = g.dns.get(&remote).cloned();
        let key = format!("{local}|{remote}|{remote_port}|{proto}");
        let n = now();

        // Resolver el dominio: SNI > Host HTTP > DNS previo.
        let domain = sni.clone().or_else(|| http_host.clone()).or(known_domain);

        let encrypted = match remote_port {
            443 | 8443 | 993 | 995 | 465 | 8883 | 853 => Some(true),
            80 | 8080 | 21 | 23 | 25 | 110 | 143 | 1883 | 554 => Some(false),
            _ => sni.as_ref().map(|_| true),
        };

        let entry = g.flows.entry(key).or_insert_with(|| Endpoint {
            local_ip: local.to_string(),
            remote_ip: remote.to_string(),
            remote_port,
            proto: proto.to_string(),
            domain: domain.clone(),
            encrypted,
            is_telemetry: false,
            plaintext_sample: None,
            bytes: 0,
            packets: 0,
            first_seen: n,
            last_seen: n,
        });

        entry.bytes += bytes;
        entry.packets += 1;
        entry.last_seen = n;
        if entry.domain.is_none() {
            entry.domain = domain;
        }
        if let Some(e) = encrypted {
            entry.encrypted = Some(e);
        }
        if http_sample.is_some() && entry.plaintext_sample.is_none() {
            entry.plaintext_sample = http_sample;
            entry.encrypted = Some(false);
        }
        if let Some(d) = &entry.domain {
            if is_telemetry_domain(d) {
                entry.is_telemetry = true;
            }
        }
    }

    /// Devuelve la lista de conexiones ordenadas por última actividad.
    pub fn snapshot(&self) -> Vec<Endpoint> {
        let g = self.inner.lock().unwrap();
        let mut list: Vec<Endpoint> = g.flows.values().cloned().collect();
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        list
    }
}

/// Subcadenas de dominios típicos de telemetría, analítica, publicidad y rastreo.
const TELEMETRY_MARKERS: &[&str] = &[
    "telemetry",
    "metrics",
    "analytics",
    "tracking",
    "tracker",
    "doubleclick",
    "googlesyndication",
    "googleadservices",
    "google-analytics",
    "googleads",
    "app-measurement",
    "firebaselogging",
    "crashlytics",
    "amplitude",
    "segment.io",
    "mixpanel",
    "sentry.io",
    "scorecardresearch",
    "adjust.com",
    "appsflyer",
    "branch.io",
    "flurry",
    "adservice",
    "advertising",
    "ads.",
    ".ads",
    "adsystem",
    "beacon",
    "collect",
    "logs.",
    "stats.",
    "samsungads",
    "samsungacr",
    "nielsen",
    "criteo",
    "taboola",
    "outbrain",
    "bugsnag",
    "datadog",
    "newrelic",
    "optimizely",
];

/// Indica si un dominio parece de telemetría/rastreo.
pub fn is_telemetry_domain(domain: &str) -> bool {
    let d = domain.to_lowercase();
    TELEMETRY_MARKERS.iter().any(|m| d.contains(m))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ----------------------------------------------------------------------------
// Parsers de protocolos (sin romper el cifrado: sólo metadatos).
// ----------------------------------------------------------------------------

/// Extrae el SNI (nombre de servidor) de un ClientHello TLS, si lo es.
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    // Registro TLS: type(1)=22, version(2), length(2)
    if payload.len() < 6 || payload[0] != 0x16 {
        return None;
    }
    let mut p = 5usize; // saltar cabecera de registro
    // Handshake: type(1)=1 ClientHello, length(3)
    if payload.len() < p + 4 || payload[p] != 0x01 {
        return None;
    }
    p += 4;
    // version(2) + random(32)
    p += 2 + 32;
    if p >= payload.len() {
        return None;
    }
    // session_id
    let sid_len = *payload.get(p)? as usize;
    p += 1 + sid_len;
    // cipher_suites
    let cs_len = read_u16(payload, p)? as usize;
    p += 2 + cs_len;
    // compression_methods
    let cm_len = *payload.get(p)? as usize;
    p += 1 + cm_len;
    // extensions
    let _ext_total = read_u16(payload, p)? as usize;
    p += 2;
    while p + 4 <= payload.len() {
        let ext_type = read_u16(payload, p)?;
        let ext_len = read_u16(payload, p + 2)? as usize;
        p += 4;
        if ext_type == 0x0000 {
            // server_name extension
            // server_name_list_len(2), name_type(1)=0, name_len(2), name
            let list_len = read_u16(payload, p)? as usize;
            let mut q = p + 2;
            let end = (p + 2 + list_len).min(payload.len());
            while q + 3 <= end {
                let name_type = payload[q];
                let name_len = read_u16(payload, q + 1)? as usize;
                q += 3;
                if name_type == 0 && q + name_len <= payload.len() {
                    return String::from_utf8(payload[q..q + name_len].to_vec()).ok();
                }
                q += name_len;
            }
            return None;
        }
        p += ext_len;
    }
    None
}

/// Si el payload es una petición HTTP, devuelve (host, primera_línea).
pub fn parse_http(payload: &[u8]) -> Option<(Option<String>, String)> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let text = String::from_utf8_lossy(&payload[..payload.len().min(2048)]);
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?.to_string();
    let mut host = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.to_lowercase().strip_prefix("host:") {
            host = Some(rest.trim().to_string());
            break;
        }
    }
    Some((host, request_line))
}

/// Parsea una respuesta DNS y devuelve los pares (IPv4, dominio) de registros A.
pub fn parse_dns_answers(data: &[u8]) -> Vec<(Ipv4Addr, String)> {
    let mut out = Vec::new();
    if data.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12;

    // Saltar preguntas.
    for _ in 0..qd {
        let (_n, np) = match read_name(data, pos) {
            Some(v) => v,
            None => return out,
        };
        pos = np + 4; // qtype(2) + qclass(2)
        if pos > data.len() {
            return out;
        }
    }

    // Respuestas.
    for _ in 0..an {
        let (name, np) = match read_name(data, pos) {
            Some(v) => v,
            None => return out,
        };
        pos = np;
        if pos + 10 > data.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            return out;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
            out.push((ip, name));
        }
        pos += rdlen;
    }
    out
}

/// Lee un nombre DNS (con compresión) desde `pos`. Devuelve (nombre, pos_final).
fn read_name(data: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = pos;
    let mut guard = 0;

    loop {
        guard += 1;
        if guard > 128 || pos >= data.len() {
            return None;
        }
        let len = data[pos] as usize;
        if len == 0 {
            pos += 1;
            if !jumped {
                end_pos = pos;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Puntero de compresión.
            if pos + 1 >= data.len() {
                return None;
            }
            let ptr = (((len & 0x3F) << 8) | data[pos + 1] as usize) as usize;
            if !jumped {
                end_pos = pos + 2;
            }
            pos = ptr;
            jumped = true;
        } else {
            pos += 1;
            if pos + len > data.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&data[pos..pos + len]).to_string());
            pos += len;
        }
    }
    Some((labels.join("."), end_pos))
}

fn read_u16(data: &[u8], pos: usize) -> Option<u16> {
    if pos + 2 <= data.len() {
        Some(u16::from_be_bytes([data[pos], data[pos + 1]]))
    } else {
        None
    }
}
