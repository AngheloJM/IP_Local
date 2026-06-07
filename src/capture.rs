//! Módulo 3 (telemetría): captura de paquetes con Npcap y análisis en vivo.
//!
//! Fase 1: captura el tráfico visible en la interfaz (en una red con switch,
//! esencialmente el de ESTE equipo) y extrae los destinos externos, dominios
//! (DNS/SNI/Host), cifrado vs texto plano y posible telemetría.

use crate::model::NetworkInfo;
use crate::telemetry::{self, TelemetryState};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// Interfaz de captura disponible.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureIface {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<String>,
}

/// Lista las interfaces que Npcap expone para captura.
pub fn list_interfaces() -> Result<Vec<CaptureIface>, String> {
    let devices = pcap::Device::list().map_err(|e| e.to_string())?;
    Ok(devices
        .into_iter()
        .map(|d| CaptureIface {
            name: d.name,
            description: d.desc,
            addresses: d.addresses.iter().map(|a| a.addr.to_string()).collect(),
        })
        .collect())
}

/// Maneja un hilo de captura activo; al soltarlo (drop) se detiene.
pub struct CaptureController {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CaptureController {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CaptureController {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Inicia la captura en la interfaz indicada. Devuelve el controlador o un error
/// si no se pudo abrir el dispositivo.
pub fn start_capture(
    iface: String,
    state: Arc<TelemetryState>,
    info: NetworkInfo,
) -> Result<CaptureController, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();

    let handle = std::thread::spawn(move || {
        let cap = match open_capture(&iface) {
            Ok(c) => {
                let _ = tx.send(Ok(()));
                c
            }
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        };
        state.mark_started(&iface);
        capture_loop(cap, &state, &info, &stop_thread);
        state.mark_stopped();
    });

    match rx.recv() {
        Ok(Ok(())) => Ok(CaptureController {
            stop,
            handle: Some(handle),
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("el hilo de captura terminó inesperadamente".to_string()),
    }
}

fn open_capture(iface: &str) -> Result<pcap::Capture<pcap::Active>, String> {
    pcap::Capture::from_device(iface)
        .map_err(|e| e.to_string())?
        .promisc(true)
        .immediate_mode(true)
        .snaplen(65535)
        .timeout(250)
        .open()
        .map_err(|e| e.to_string())
}

fn capture_loop(
    mut cap: pcap::Capture<pcap::Active>,
    state: &Arc<TelemetryState>,
    info: &NetworkInfo,
    stop: &Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        match cap.next_packet() {
            Ok(packet) => analyze_packet(packet.data, state, info),
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(_) => break,
        }
    }
}

/// Analiza un paquete capturado y actualiza el estado de telemetría.
/// Público para que el motor MITM reutilice el mismo análisis.
pub fn analyze_packet(data: &[u8], state: &Arc<TelemetryState>, info: &NetworkInfo) {
    let sliced = match SlicedPacket::from_ethernet(data) {
        Ok(s) => s,
        Err(_) => return,
    };

    let ipv4 = match &sliced.net {
        Some(NetSlice::Ipv4(ip)) => ip,
        _ => return,
    };
    let src = ipv4.header().source_addr();
    let dst = ipv4.header().destination_addr();

    // Determinar qué extremo es local (privado de la subred) y cuál externo.
    let (local, remote, outbound) = if in_subnet(src, info) && !in_subnet(dst, info) {
        (src, dst, true)
    } else if in_subnet(dst, info) && !in_subnet(src, info) {
        (dst, src, false)
    } else {
        return; // tráfico interno o irrelevante
    };

    // Ignorar destinos privados/reservados (no son "servidores externos").
    if !is_public(remote) {
        return;
    }

    let total = data.len() as u64;

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let (sport, dport) = (tcp.source_port(), tcp.destination_port());
            let remote_port = if outbound { dport } else { sport };
            let payload = tcp.payload();

            let mut sni = None;
            let mut http_host = None;
            let mut http_sample = None;

            if !payload.is_empty() {
                sni = telemetry::parse_tls_sni(payload);
                if sni.is_none() {
                    if let Some((host, line)) = telemetry::parse_http(payload) {
                        http_host = host;
                        http_sample = Some(line);
                    }
                }
            }

            state.record_flow(
                local,
                remote,
                remote_port,
                "TCP",
                total,
                sni,
                http_host,
                http_sample,
            );
        }
        Some(TransportSlice::Udp(udp)) => {
            let (sport, dport) = (udp.source_port(), udp.destination_port());
            let remote_port = if outbound { dport } else { sport };

            // Respuestas DNS: mapear IP -> dominio.
            if sport == 53 || dport == 53 {
                for (ip, domain) in telemetry::parse_dns_answers(udp.payload()) {
                    if is_public(ip) {
                        state.record_dns(ip, domain);
                    }
                }
            }

            state.record_flow(local, remote, remote_port, "UDP", total, None, None, None);
        }
        _ => {}
    }
}

fn in_subnet(ip: Ipv4Addr, info: &NetworkInfo) -> bool {
    let mask = u32::from(info.netmask);
    (u32::from(ip) & mask) == u32::from(info.network)
}

/// true si la IP es enrutable públicamente (no privada/reservada).
fn is_public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || o[0] == 127
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || o[0] >= 224)
}
