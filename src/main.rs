//! IP_Local — Suite de análisis de red doméstica.
//! Módulo 1: Descubrimiento de dispositivos.
//! Módulo 3 (Fase 1): Telemetría — captura y análisis de conexiones externas.

mod capture;
mod hostname;
mod mitm;
mod model;
mod names;
mod net;
mod oui;
mod ports;
mod scanner;
mod store;
mod telemetry;

use axum::{
    extract::{Path, State},
    response::sse::{Event, Sse},
    routing::{get, post},
    Json, Router,
};
use capture::CaptureController;
use futures::stream::Stream;
use serde::Deserialize;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use store::Store;
use telemetry::TelemetryState;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;

/// Estado compartido de la aplicación.
struct App {
    store: Arc<Store>,
    telemetry: Arc<TelemetryState>,
    capture: Mutex<Option<CaptureController>>,
    mitm: Mutex<Option<mitm::MitmController>>,
}
type AppState = Arc<App>;

#[tokio::main]
async fn main() {
    let addr: SocketAddr = ([127, 0, 0, 1], 8088).into();
    let state: AppState = Arc::new(App {
        store: Arc::new(Store::load()),
        telemetry: Arc::new(TelemetryState::new()),
        capture: Mutex::new(None),
        mitm: Mutex::new(None),
    });

    println!("IP_Local — descubrimiento y telemetría");
    println!("Base OUI cargada: {} fabricantes", oui::entry_count());
    println!("Dispositivos en historial: {}", state.store.all().len());
    match capture::list_interfaces() {
        Ok(ifaces) => println!("Captura Npcap OK: {} interfaces disponibles", ifaces.len()),
        Err(e) => println!("Captura Npcap no disponible: {e}"),
    }
    match net::detect_network() {
        Ok(info) => println!(
            "Red detectada: {}/{} en interfaz '{}' ({} hosts a escanear)",
            info.network, info.prefix, info.interface, info.host_count
        ),
        Err(e) => println!("Aviso: no se detectó red automáticamente: {e}"),
    }

    let app = Router::new()
        .route("/api/network", get(network_handler))
        .route("/api/scan", get(scan_handler))
        .route("/api/label", post(label_handler))
        .route("/api/trust", post(trust_handler))
        .route("/api/ports/{ip}", get(ports_handler))
        .route("/api/history", get(history_handler))
        .route("/api/interfaces", get(interfaces_handler))
        .route("/api/capture/start", post(capture_start_handler))
        .route("/api/capture/stop", post(capture_stop_handler))
        .route("/api/mitm/start", post(mitm_start_handler))
        .route("/api/telemetry", get(telemetry_handler))
        .route("/api/telemetry/status", get(telemetry_status_handler))
        .with_state(state)
        .fallback_service(ServeDir::new("static").append_index_html_on_directories(true))
        .layer(CorsLayer::permissive());

    println!("\nDashboard disponible en: http://{addr}\n");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("no se pudo abrir el puerto 8088");
    axum::serve(listener, app)
        .await
        .expect("error en el servidor");
}

// ---------------------------------------------------------------------------
// Módulo 1: descubrimiento
// ---------------------------------------------------------------------------

async fn network_handler() -> Result<Json<model::NetworkInfo>, (axum::http::StatusCode, String)> {
    net::detect_network()
        .map(Json)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))
}

async fn scan_handler(
    State(app): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = mpsc::channel::<scanner::ScanEvent>(256);
    let store = app.store.clone();

    tokio::spawn(async move {
        match net::detect_network() {
            Ok(info) => scanner::run_scan(info, store, tx).await,
            Err(e) => {
                let _ = tx.send(scanner::ScanEvent::Error { message: e }).await;
            }
        }
    });

    let stream = ReceiverStream::new(rx).map(|event| {
        let json = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
        Ok(Event::default().data(json))
    });

    Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default())
}

#[derive(Deserialize)]
struct LabelReq {
    key: String,
    label: Option<String>,
}

async fn label_handler(
    State(app): State<AppState>,
    Json(req): Json<LabelReq>,
) -> axum::http::StatusCode {
    let ok = app.store.set_label(&req.key, req.label);
    app.store.save();
    if ok {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::NOT_FOUND
    }
}

#[derive(Deserialize)]
struct TrustReq {
    key: String,
    trusted: bool,
}

async fn trust_handler(
    State(app): State<AppState>,
    Json(req): Json<TrustReq>,
) -> axum::http::StatusCode {
    let ok = app.store.set_trusted(&req.key, req.trusted);
    app.store.save();
    if ok {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::NOT_FOUND
    }
}

async fn ports_handler(
    Path(ip): Path<String>,
) -> Result<Json<Vec<ports::OpenPort>>, (axum::http::StatusCode, String)> {
    let ip: Ipv4Addr = ip
        .parse()
        .map_err(|_| (axum::http::StatusCode::BAD_REQUEST, "IP inválida".to_string()))?;
    Ok(Json(ports::scan_ports(ip).await))
}

async fn history_handler(State(app): State<AppState>) -> Json<Vec<store::StoredDevice>> {
    Json(app.store.all())
}

// ---------------------------------------------------------------------------
// Módulo 3: telemetría / captura
// ---------------------------------------------------------------------------

async fn interfaces_handler() -> Result<Json<Vec<capture::CaptureIface>>, (axum::http::StatusCode, String)>
{
    capture::list_interfaces()
        .map(Json)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))
}

#[derive(Deserialize)]
struct CaptureStartReq {
    iface: String,
}

async fn capture_start_handler(
    State(app): State<AppState>,
    Json(req): Json<CaptureStartReq>,
) -> Result<Json<telemetry::CaptureStatus>, (axum::http::StatusCode, String)> {
    let info = net::detect_network().map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Detener cualquier captura o MITM previo.
    if let Some(mut c) = app.mitm.lock().unwrap().take() {
        c.stop();
    }
    let mut guard = app.capture.lock().unwrap();
    if let Some(mut c) = guard.take() {
        c.stop();
    }
    let controller = capture::start_capture(req.iface, app.telemetry.clone(), info)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
    *guard = Some(controller);
    drop(guard);

    Ok(Json(app.telemetry.status()))
}

async fn capture_stop_handler(State(app): State<AppState>) -> Json<telemetry::CaptureStatus> {
    if let Some(mut c) = app.capture.lock().unwrap().take() {
        c.stop();
    }
    if let Some(mut c) = app.mitm.lock().unwrap().take() {
        c.stop();
    }
    app.telemetry.mark_stopped();
    Json(app.telemetry.status())
}

#[derive(Deserialize)]
struct MitmStartReq {
    target_ip: String,
}

async fn mitm_start_handler(
    State(app): State<AppState>,
    Json(req): Json<MitmStartReq>,
) -> Result<Json<mitm::MitmInfo>, (axum::http::StatusCode, String)> {
    let info = net::detect_network().map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let target: Ipv4Addr = req
        .target_ip
        .parse()
        .map_err(|_| (axum::http::StatusCode::BAD_REQUEST, "IP objetivo inválida".to_string()))?;

    // Detener captura/MITM previos.
    if let Some(mut c) = app.capture.lock().unwrap().take() {
        c.stop();
    }
    let mut guard = app.mitm.lock().unwrap();
    if let Some(mut c) = guard.take() {
        c.stop();
    }

    let controller = mitm::start_mitm(target, app.telemetry.clone(), info)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let view = controller.info.clone();
    *guard = Some(controller);
    drop(guard);

    Ok(Json(view))
}

async fn telemetry_handler(State(app): State<AppState>) -> Json<Vec<telemetry::Endpoint>> {
    Json(app.telemetry.snapshot())
}

async fn telemetry_status_handler(State(app): State<AppState>) -> Json<telemetry::CaptureStatus> {
    Json(app.telemetry.status())
}
