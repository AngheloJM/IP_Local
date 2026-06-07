//! Persistencia de dispositivos conocidos e historial.
//!
//! Guarda en `data/devices.json` lo que hemos visto antes: permite detectar
//! dispositivos NUEVOS (posibles intrusos) y recordar etiquetas personalizadas.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Registro persistente de un dispositivo (identificado por su clave estable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDevice {
    /// Clave estable: la MAC si existe, si no la IP.
    pub key: String,
    /// Etiqueta puesta por el usuario (p. ej. "TV salón").
    pub label: Option<String>,
    /// Marca de si el usuario lo considera de confianza.
    pub trusted: bool,
    /// Primera vez que se vio (epoch en segundos).
    pub first_seen: u64,
    /// Última vez que se vio (epoch en segundos).
    pub last_seen: u64,
    /// Última IP conocida.
    pub last_ip: String,
    /// Última MAC conocida.
    pub last_mac: Option<String>,
}

/// Almacén en memoria + persistencia en disco.
pub struct Store {
    path: PathBuf,
    map: Mutex<HashMap<String, StoredDevice>>,
}

impl Store {
    /// Carga el almacén desde `data/devices.json` (o crea uno vacío).
    pub fn load() -> Self {
        let path = PathBuf::from("data/devices.json");
        let map = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, StoredDevice>>(&s).ok())
            .unwrap_or_default();
        Store {
            path,
            map: Mutex::new(map),
        }
    }

    /// Registra que se ha visto un dispositivo. Devuelve `(is_new, registro)`.
    pub fn record_sighting(
        &self,
        key: &str,
        ip: &str,
        mac: Option<&str>,
    ) -> (bool, StoredDevice) {
        let now = now_epoch();
        let mut map = self.map.lock().unwrap();
        let is_new = !map.contains_key(key);
        let entry = map.entry(key.to_string()).or_insert_with(|| StoredDevice {
            key: key.to_string(),
            label: None,
            trusted: false,
            first_seen: now,
            last_seen: now,
            last_ip: ip.to_string(),
            last_mac: mac.map(|m| m.to_string()),
        });
        entry.last_seen = now;
        entry.last_ip = ip.to_string();
        if mac.is_some() {
            entry.last_mac = mac.map(|m| m.to_string());
        }
        (is_new, entry.clone())
    }

    /// Establece (o borra) la etiqueta de un dispositivo. Devuelve true si existía.
    pub fn set_label(&self, key: &str, label: Option<String>) -> bool {
        let mut map = self.map.lock().unwrap();
        if let Some(entry) = map.get_mut(key) {
            entry.label = label.filter(|s| !s.trim().is_empty());
            true
        } else {
            false
        }
    }

    /// Marca/desmarca un dispositivo como de confianza.
    pub fn set_trusted(&self, key: &str, trusted: bool) -> bool {
        let mut map = self.map.lock().unwrap();
        if let Some(entry) = map.get_mut(key) {
            entry.trusted = trusted;
            true
        } else {
            false
        }
    }

    /// Devuelve todos los registros conocidos.
    pub fn all(&self) -> Vec<StoredDevice> {
        self.map.lock().unwrap().values().cloned().collect()
    }

    /// Persiste el estado actual a disco.
    pub fn save(&self) {
        let map = self.map.lock().unwrap();
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&*map) {
            let _ = std::fs::write(&self.path, json);
        }
    }
}

/// Devuelve la clave estable de un dispositivo: la MAC si existe, si no la IP.
pub fn device_key(ip: &str, mac: Option<&str>) -> String {
    match mac {
        Some(m) => m.to_lowercase(),
        None => ip.to_string(),
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
