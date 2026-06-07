//! Resolución de nombres de host por DNS inverso.

use std::net::{IpAddr, Ipv4Addr};

/// Intenta resolver el nombre de host de una IP mediante DNS inverso (PTR).
///
/// Es una operación bloqueante del sistema, por lo que debe llamarse dentro
/// de `tokio::task::spawn_blocking`. Devuelve None si no hay registro PTR.
pub fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
    match dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
        Ok(name) => {
            // getnameinfo a veces devuelve la propia IP si no hay PTR.
            if name == ip.to_string() {
                None
            } else {
                Some(name)
            }
        }
        Err(_) => None,
    }
}
