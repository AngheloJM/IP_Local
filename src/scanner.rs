//! Motor de descubrimiento: barrido ICMP concurrente + lectura de la caché ARP.
//!
//! No requiere privilegios de administrador ni Npcap: el barrido de ping
//! rellena la caché ARP del sistema, que luego leemos con `arp -a` para
//! obtener las direcciones MAC.

use crate::hostname;
use crate::model::{Device, NetworkInfo};
use crate::names;
use crate::net;
use crate::oui;
use crate::store::{device_key, Store};

use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Semaphore};

/// Eventos emitidos durante un escaneo, enviados al cliente vía SSE.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    /// Progreso del barrido de ping.
    Progress { scanned: usize, total: usize },
    /// Un dispositivo descubierto y enriquecido.
    Device(Device),
    /// Escaneo finalizado.
    Done { found: usize },
    /// Error fatal durante el escaneo.
    Error { message: String },
}

const PING_TIMEOUT_MS: u32 = 600;
const PING_CONCURRENCY: usize = 64;
const DNS_CONCURRENCY: usize = 32;

/// Ejecuta un escaneo completo de la subred indicada, enviando eventos por `tx`.
pub async fn run_scan(info: NetworkInfo, store: Arc<Store>, tx: mpsc::Sender<ScanEvent>) {
    let local_ip = info.local_ip;
    let hosts = match net::host_addresses(&info) {
        Ok(h) => h,
        Err(e) => {
            let _ = tx.send(ScanEvent::Error { message: e }).await;
            return;
        }
    };
    let total = hosts.len();

    // --- Descubrimiento mDNS en paralelo al barrido ---
    let mdns_handle =
        tokio::task::spawn_blocking(|| names::discover_mdns(std::time::Duration::from_secs(3)));

    // --- Fase 1: barrido ICMP concurrente ---
    let sem = Arc::new(Semaphore::new(PING_CONCURRENCY));
    let scanned = Arc::new(AtomicUsize::new(0));
    let mut ping_tasks = Vec::with_capacity(total);

    for ip in hosts {
        let permit_sem = sem.clone();
        let scanned = scanned.clone();
        let tx = tx.clone();
        ping_tasks.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire().await.expect("semáforo cerrado");
            let rtt = tokio::task::spawn_blocking(move || ping_once(ip))
                .await
                .unwrap_or(None);

            let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
            // Emitir progreso cada 8 hosts para no saturar el canal.
            if done % 8 == 0 || done == total {
                let _ = tx
                    .send(ScanEvent::Progress {
                        scanned: done,
                        total,
                    })
                    .await;
            }
            (ip, rtt)
        }));
    }

    let mut responders: BTreeMap<Ipv4Addr, Option<u32>> = BTreeMap::new();
    for task in ping_tasks {
        if let Ok((ip, rtt)) = task.await {
            if rtt.is_some() {
                responders.insert(ip, rtt);
            }
        }
    }

    // --- Fase 2: leer caché ARP para obtener las MAC ---
    let arp = read_arp_table();

    // Unir los que respondieron al ping con los que sólo aparecen en ARP.
    let mut all_ips: BTreeMap<Ipv4Addr, ()> = BTreeMap::new();
    for ip in responders.keys() {
        all_ips.insert(*ip, ());
    }
    for ip in arp.keys() {
        // Sólo IPs dentro de la subred escaneada.
        if in_subnet(*ip, &info) {
            all_ips.insert(*ip, ());
        }
    }

    // Recoger los nombres mDNS descubiertos (ya tuvo tiempo durante el ping).
    let mdns_names = Arc::new(mdns_handle.await.unwrap_or_default());

    // --- Fase 3: enriquecer (MAC -> fabricante, DNS inverso/mDNS) y emitir ---
    let dns_sem = Arc::new(Semaphore::new(DNS_CONCURRENCY));
    let mut enrich_tasks = Vec::new();

    for (ip, _) in all_ips {
        let mac = arp.get(&ip).cloned();
        let rtt = responders.get(&ip).copied().flatten();
        let responded_ping = responders.contains_key(&ip);
        let vendor = mac.as_deref().and_then(oui::lookup);
        let randomized_mac = mac.as_deref().map(is_locally_administered).unwrap_or(false);
        let dns_sem = dns_sem.clone();
        let tx = tx.clone();
        let store = store.clone();
        let mdns_names = mdns_names.clone();

        enrich_tasks.push(tokio::spawn(async move {
            let _permit = dns_sem.acquire().await.expect("semáforo cerrado");
            let rev = tokio::task::spawn_blocking(move || hostname::reverse_lookup(ip))
                .await
                .unwrap_or(None);
            // Preferir el nombre amigable de mDNS sobre el DNS inverso.
            let hostname = mdns_names.get(&ip).cloned().or(rev);

            // Registrar el avistamiento: detecta dispositivos nuevos y recupera etiqueta.
            let ip_str = ip.to_string();
            let key = device_key(&ip_str, mac.as_deref());
            let (is_new, rec) = store.record_sighting(&key, &ip_str, mac.as_deref());
            let is_self = ip == local_ip;

            let device = Device {
                ip,
                mac,
                vendor,
                randomized_mac,
                hostname,
                rtt_ms: rtt,
                responded_ping,
                key: rec.key,
                label: rec.label,
                is_new,
                trusted: rec.trusted,
                first_seen: rec.first_seen,
                is_self,
            };
            let _ = tx.send(ScanEvent::Device(device)).await;
        }));
    }

    let mut found = 0usize;
    for task in enrich_tasks {
        if task.await.is_ok() {
            found += 1;
        }
    }

    // Guardar el historial actualizado en disco.
    store.save();

    let _ = tx.send(ScanEvent::Done { found }).await;
}

/// Envía un único ping ICMP a la IP indicada usando la API de Windows
/// (no requiere admin). Devuelve el RTT en ms si respondió.
fn ping_once(ip: Ipv4Addr) -> Option<u32> {
    use winping::{Buffer, Pinger};

    let mut pinger = match Pinger::new() {
        Ok(p) => p,
        Err(_) => return None,
    };
    pinger.set_timeout(PING_TIMEOUT_MS);
    let mut buffer = Buffer::new();
    match pinger.send(IpAddr::V4(ip), &mut buffer) {
        Ok(rtt) => Some(rtt),
        Err(_) => None,
    }
}

/// Lee la caché ARP del sistema ejecutando `arp -a` y la parsea.
/// Devuelve un mapa IP -> MAC en formato "aa:bb:cc:dd:ee:ff".
fn read_arp_table() -> BTreeMap<Ipv4Addr, String> {
    let mut table = BTreeMap::new();

    let output = match std::process::Command::new("arp").arg("-a").output() {
        Ok(o) => o,
        Err(_) => return table,
    };
    let text = String::from_utf8_lossy(&output.stdout);

    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        // Buscar un token que sea IPv4 y otro que parezca MAC en la misma línea.
        let ip = parts.iter().find_map(|t| t.parse::<Ipv4Addr>().ok());
        let mac = parts.iter().find_map(|t| parse_mac(t));
        if let (Some(ip), Some(mac)) = (ip, mac) {
            // Ignorar entradas multicast/broadcast.
            if !ip.is_multicast() && !ip.is_broadcast() && ip != Ipv4Addr::UNSPECIFIED {
                table.insert(ip, mac);
            }
        }
    }
    table
}

/// Reconoce una MAC con separadores '-' (Windows) o ':' y la normaliza a ':'.
fn parse_mac(token: &str) -> Option<String> {
    let sep = if token.contains('-') {
        '-'
    } else if token.contains(':') {
        ':'
    } else {
        return None;
    };
    let octets: Vec<&str> = token.split(sep).collect();
    if octets.len() != 6 {
        return None;
    }
    for o in &octets {
        if o.len() != 2 || !o.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
    }
    // Descartar la MAC nula y la de broadcast.
    let normalized = octets.join(":").to_lowercase();
    if normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(normalized)
}

/// Detecta si una MAC es "localmente administrada" (bit U/L del primer octeto),
/// indicio de MAC aleatoria de privacidad usada por móviles/portátiles.
fn is_locally_administered(mac: &str) -> bool {
    let first = mac.split(':').next().unwrap_or("");
    match u8::from_str_radix(first, 16) {
        Ok(octet) => (octet & 0x02) != 0,
        Err(_) => false,
    }
}

fn in_subnet(ip: Ipv4Addr, info: &NetworkInfo) -> bool {
    let mask = u32::from(info.netmask);
    (u32::from(ip) & mask) == u32::from(info.network)
}
