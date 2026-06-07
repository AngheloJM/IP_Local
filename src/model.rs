//! Estructuras de datos compartidas del módulo de descubrimiento.

use serde::Serialize;
use std::net::Ipv4Addr;

/// Un dispositivo descubierto en la red local.
#[derive(Debug, Clone, Serialize)]
pub struct Device {
    /// Dirección IPv4 del dispositivo.
    pub ip: Ipv4Addr,
    /// Dirección MAC en formato "aa:bb:cc:dd:ee:ff", si se pudo obtener de la caché ARP.
    pub mac: Option<String>,
    /// Fabricante derivado del prefijo OUI de la MAC.
    pub vendor: Option<String>,
    /// true si la MAC es localmente administrada (aleatoria de privacidad),
    /// típico de móviles/portátiles que ocultan su MAC real.
    pub randomized_mac: bool,
    /// Nombre de host resuelto por DNS inverso, si existe.
    pub hostname: Option<String>,
    /// Latencia del ping en milisegundos (None si respondió sólo por ARP).
    pub rtt_ms: Option<u32>,
    /// true si respondió al ping ICMP; puede ser false aunque aparezca en ARP.
    pub responded_ping: bool,
    /// Clave estable del dispositivo (MAC o IP) para etiquetas/historial.
    pub key: String,
    /// Etiqueta personalizada guardada por el usuario.
    pub label: Option<String>,
    /// true si es la primera vez que se ve este dispositivo (posible intruso).
    pub is_new: bool,
    /// true si el usuario lo marcó como de confianza.
    pub trusted: bool,
    /// Primera vez que se vio (epoch en segundos).
    pub first_seen: u64,
    /// true si es este mismo equipo.
    pub is_self: bool,
}

/// Información de la red local detectada.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    /// Nombre de la interfaz (p. ej. "Wi-Fi", "Ethernet").
    pub interface: String,
    /// IP local de esta máquina.
    pub local_ip: Ipv4Addr,
    /// Máscara de red.
    pub netmask: Ipv4Addr,
    /// Dirección de red (base de la subred).
    pub network: Ipv4Addr,
    /// Prefijo CIDR (p. ej. 24).
    pub prefix: u8,
    /// Número total de hosts utilizables que se escanearán.
    pub host_count: u32,
}
