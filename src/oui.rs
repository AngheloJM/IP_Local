//! Identificación de fabricante a partir del prefijo OUI (primeros 3 bytes de la MAC).
//!
//! Usa una base embebida con fabricantes habituales. Si existe el archivo
//! `data/oui.csv` (formato "AABBCC,Nombre" por línea, p. ej. el de IEEE o
//! Wireshark normalizado), se carga y amplía/sobrescribe la base embebida.

use std::collections::HashMap;
use std::sync::OnceLock;

static OUI_DB: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Fabricantes habituales en redes domésticas (incluye routers, móviles, IoT).
/// Prefijo OUI normalizado en mayúsculas sin separadores -> nombre.
const EMBEDDED: &[(&str, &str)] = &[
    // Apple
    ("3C0754", "Apple"),
    ("F0DBE2", "Apple"),
    ("A4D1D2", "Apple"),
    ("DCA904", "Apple"),
    // Samsung
    ("FCA13E", "Samsung"),
    ("8425DB", "Samsung"),
    ("5CF5DA", "Samsung"),
    // Google / Nest
    ("F4F5D8", "Google"),
    ("F88FCA", "Google (Nest)"),
    ("1844B4", "Google"),
    // Amazon (Echo, Fire TV)
    ("FC65DE", "Amazon"),
    ("44650D", "Amazon"),
    ("68F728", "Amazon"),
    // Espressif (ESP8266/ESP32: base de muchísimos dispositivos IoT DIY)
    ("240AC4", "Espressif (ESP32/IoT)"),
    ("3C71BF", "Espressif (ESP32/IoT)"),
    ("A4CF12", "Espressif (ESP32/IoT)"),
    ("DC4F22", "Espressif (ESP32/IoT)"),
    // Tuya / Smart Life (enchufes y focos inteligentes)
    ("D81F12", "Tuya Smart"),
    ("105172", "Tuya Smart"),
    // TP-Link
    ("50C7BF", "TP-Link"),
    ("C006C3", "TP-Link"),
    ("AC84C6", "TP-Link"),
    // Xiaomi
    ("286C07", "Xiaomi"),
    ("78110F", "Xiaomi"),
    ("F8A45F", "Xiaomi"),
    // Raspberry Pi
    ("B827EB", "Raspberry Pi"),
    ("DCA632", "Raspberry Pi"),
    ("E45F01", "Raspberry Pi"),
    // Routers / fabricantes de red comunes
    ("0018E7", "Cameo (router)"),
    ("001018", "Broadcom"),
    ("00156D", "Ubiquiti"),
    ("245A4C", "Ubiquiti"),
    ("D021F9", "Ubiquiti"),
    ("E063DA", "Ubiquiti"),
    ("F09FC2", "Ubiquiti"),
    // Intel (tarjetas Wi-Fi de muchos PCs)
    ("3CA9F4", "Intel"),
    ("8C1645", "Intel"),
    ("A0A8CD", "Intel"),
    // Cámaras IP comunes
    ("BCAD28", "Hangzhou Hikvision"),
    ("C0561D", "Hangzhou Hikvision"),
    ("4C11BF", "Hangzhou Hikvision"),
    ("002618", "Dahua (cámaras)"),
];

/// Inicializa (una sola vez) la base de datos OUI.
fn db() -> &'static HashMap<String, String> {
    OUI_DB.get_or_init(|| {
        let mut map: HashMap<String, String> = HashMap::new();
        for (prefix, name) in EMBEDDED {
            map.insert((*prefix).to_string(), (*name).to_string());
        }
        // Ampliar con archivo externo si está disponible.
        if let Ok(contents) = std::fs::read_to_string("data/oui.csv") {
            for line in contents.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let sep = line.find(',').or_else(|| line.find('\t'));
                if let Some(idx) = sep {
                    let prefix = normalize_prefix(&line[..idx]);
                    let name = line[idx + 1..].trim().trim_matches('"').to_string();
                    if prefix.len() == 6 && !name.is_empty() {
                        map.insert(prefix, name);
                    }
                }
            }
        }
        map
    })
}

/// Normaliza un prefijo o MAC a hex en mayúsculas sin separadores.
fn normalize_prefix(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .collect::<String>()
        .to_uppercase()
}

/// Devuelve el fabricante para una MAC dada ("aa:bb:cc:..."), si se conoce.
pub fn lookup(mac: &str) -> Option<String> {
    let prefix = normalize_prefix(mac);
    if prefix.len() < 6 {
        return None;
    }
    db().get(&prefix).cloned()
}

/// Número de entradas cargadas (útil para diagnóstico en el arranque).
pub fn entry_count() -> usize {
    db().len()
}
