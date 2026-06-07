//! Detección de la interfaz e información de la subred local.

use crate::model::NetworkInfo;
use std::net::Ipv4Addr;

/// Detecta la interfaz local activa más probable y calcula su subred.
///
/// Estrategia: elige la primera interfaz IPv4 que no sea loopback ni
/// link-local (169.254.x.x), prefiriendo redes privadas habituales.
pub fn detect_network() -> Result<NetworkInfo, String> {
    let ifaces = if_addrs::get_if_addrs().map_err(|e| e.to_string())?;

    let mut best: Option<NetworkInfo> = None;

    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        // En if-addrs 0.15 la IP y la máscara viven en el campo `addr`.
        let v4 = match &iface.addr {
            if_addrs::IfAddr::V4(v4) => v4,
            _ => continue,
        };
        let ip = v4.ip;
        // Ignorar APIPA / link-local.
        if ip.octets()[0] == 169 && ip.octets()[1] == 254 {
            continue;
        }
        let netmask = v4.netmask;

        let prefix = mask_to_prefix(netmask);
        let network = apply_mask(ip, netmask);
        let host_count = if prefix >= 31 {
            0
        } else {
            (1u32 << (32 - prefix)) - 2
        };

        let info = NetworkInfo {
            interface: iface.name.clone(),
            local_ip: ip,
            netmask,
            network,
            prefix,
            host_count,
        };

        // Preferir redes privadas (192.168/16, 10/8, 172.16/12).
        if is_private(ip) {
            return Ok(info);
        }
        if best.is_none() {
            best = Some(info);
        }
    }

    best.ok_or_else(|| "No se encontró ninguna interfaz IPv4 activa".to_string())
}

/// Devuelve todas las IPs de host utilizables de la subred (excluye red y broadcast).
///
/// Por seguridad se limita a subredes de hasta /16 (65.534 hosts) para evitar
/// barridos enormes accidentales.
pub fn host_addresses(info: &NetworkInfo) -> Result<Vec<Ipv4Addr>, String> {
    if info.prefix < 16 {
        return Err(format!(
            "Subred demasiado grande (/{}) para un barrido seguro; usa /16 o menor",
            info.prefix
        ));
    }
    let base = u32::from(info.network);
    let total = 1u32 << (32 - info.prefix);
    let mut hosts = Vec::new();
    // Saltar la dirección de red (0) y la de broadcast (total-1).
    for offset in 1..(total - 1) {
        hosts.push(Ipv4Addr::from(base + offset));
    }
    Ok(hosts)
}

fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

fn apply_mask(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & u32::from(mask))
}

fn mask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}
