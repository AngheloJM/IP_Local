//! Escaneo de puertos TCP por dispositivo (connect scan).
//!
//! Comprueba qué servicios expone un dispositivo. Útil para la auditoría de
//! seguridad: una cámara con telnet/RTSP abierto, un router con admin web, etc.

use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// Puerto abierto detectado.
#[derive(Debug, Clone, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
}

const CONNECT_TIMEOUT_MS: u64 = 700;

/// Puertos comunes a comprobar, con su servicio habitual.
/// Incluye puertos típicos de IoT/cámaras (RTSP, MQTT, etc.).
const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet (inseguro)"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP (web)"),
    (110, "POP3"),
    (139, "NetBIOS"),
    (143, "IMAP"),
    (443, "HTTPS (web segura)"),
    (445, "SMB (archivos)"),
    (515, "Impresora (LPD)"),
    (548, "AFP (Apple)"),
    (554, "RTSP (cámara/vídeo)"),
    (631, "IPP (impresora)"),
    (993, "IMAPS"),
    (1883, "MQTT (IoT)"),
    (3389, "Escritorio remoto (RDP)"),
    (5000, "UPnP / API"),
    (5353, "mDNS"),
    (7000, "AirPlay"),
    (8008, "Chromecast"),
    (8080, "HTTP alternativo"),
    (8443, "HTTPS alternativo"),
    (8883, "MQTT seguro (IoT)"),
    (9000, "API / PHP-FPM"),
    (9100, "Impresora (RAW)"),
    (32400, "Plex"),
];

/// Escanea los puertos comunes de una IP y devuelve los abiertos.
pub async fn scan_ports(ip: Ipv4Addr) -> Vec<OpenPort> {
    let mut handles = Vec::with_capacity(COMMON_PORTS.len());

    for &(port, service) in COMMON_PORTS {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        handles.push(tokio::spawn(async move {
            let attempt =
                tokio::time::timeout(Duration::from_millis(CONNECT_TIMEOUT_MS), TcpStream::connect(addr))
                    .await;
            match attempt {
                Ok(Ok(_stream)) => Some(OpenPort {
                    port,
                    service: service.to_string(),
                }),
                _ => None,
            }
        }));
    }

    let mut open = Vec::new();
    for h in handles {
        if let Ok(Some(p)) = h.await {
            open.push(p);
        }
    }
    open.sort_by_key(|p| p.port);
    open
}
