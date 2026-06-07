//! Descubrimiento de nombres "amigables" mediante mDNS (Bonjour/Zeroconf).
//!
//! Muchos dispositivos modernos (Smart TVs, Chromecast, AirPlay, impresoras,
//! algunos IoT) anuncian su nombre por mDNS. Esto da nombres mucho más legibles
//! que el DNS inverso (p. ej. "TV del salón" en vez de una IP).

use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Tipos de servicio mDNS habituales en una red doméstica.
const SERVICE_TYPES: &[&str] = &[
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_workstation._tcp.local.",
    "_device-info._tcp.local.",
    "_companion-link._tcp.local.",
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_printer._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_smb._tcp.local.",
    "_homekit._tcp.local.",
    "_hap._tcp.local.",
    "_amzn-wplay._tcp.local.",
];

/// Explora la red por mDNS durante `total` y devuelve un mapa IP -> nombre amigable.
///
/// Es una función bloqueante (espera respuestas); llamar dentro de
/// `tokio::task::spawn_blocking`.
pub fn discover_mdns(total: Duration) -> HashMap<Ipv4Addr, String> {
    let mut names = HashMap::new();

    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(_) => return names,
    };

    let mut receivers = Vec::new();
    for st in SERVICE_TYPES {
        if let Ok(rx) = daemon.browse(st) {
            receivers.push(rx);
        }
    }

    // Dar tiempo a que lleguen las respuestas multicast.
    std::thread::sleep(total);

    // Vaciar todos los eventos resueltos.
    for rx in &receivers {
        while let Ok(event) = rx.try_recv() {
            if let ServiceEvent::ServiceResolved(info) = event {
                let friendly = instance_name(info.get_fullname());
                if friendly.is_empty() {
                    continue;
                }
                for ip in info.get_addresses_v4() {
                    names.entry(ip).or_insert_with(|| friendly.clone());
                }
            }
        }
    }

    let _ = daemon.shutdown();
    names
}

/// Extrae el nombre de instancia legible del nombre completo mDNS.
/// "TV del salón._googlecast._tcp.local." -> "TV del salón".
fn instance_name(fullname: &str) -> String {
    let name = match fullname.find("._") {
        Some(idx) => &fullname[..idx],
        None => fullname,
    };
    // mDNS escapa algunos caracteres (p. ej. "\032" = espacio); normalizar básico.
    name.replace("\\032", " ").replace("\\ ", " ").trim().to_string()
}
