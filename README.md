# IP_Local — Suite de análisis de red doméstica

Herramienta de auditoría y diagnóstico **para tu propia red local**. Construida en
Rust con un dashboard web. Este repositorio implementa el primer módulo de una suite
más amplia.

> ⚠️ Uso responsable: analiza únicamente redes y dispositivos de tu propiedad o sobre
> los que tengas autorización explícita.

## Módulos

- [x] **1. Descubrimiento de dispositivos**
- [ ] 2. Monitoreo de rendimiento (ancho de banda, latencia, pérdida de paquetes)
- [x] **3. Telemetría — Fase 1** (conexiones externas de este equipo)
- [x] **3. Telemetría — Fase 2** (MITM por ARP para auditar un IoT/TV concreto)
- [ ] 4. Inspección de tráfico (captura y desglose TCP/IP, HTTP/HTTPS)

## Módulo 1: Descubrimiento de dispositivos

Descubre todos los dispositivos de tu subred local sin requerir privilegios de
administrador ni Npcap:

1. **Barrido ICMP** concurrente a toda la subred (API de ping de Windows).
2. Lectura de la **caché ARP** del sistema (`arp -a`) para obtener las MAC,
   incluyendo dispositivos que no responden a ping.
3. **Identificación de fabricante** por prefijo OUI de la MAC (base IEEE completa).
4. Detección de **MAC aleatorias** (privacidad) de móviles/portátiles.
5. **Resolución de nombres** por mDNS (nombres amigables) y DNS inverso.
6. **Historial persistente** (`data/devices.json`): detecta dispositivos
   **NUEVOS** (posibles intrusos) comparando con lo visto antes.
7. **Etiquetas personalizadas** por dispositivo (p. ej. "TV salón").
8. **Escaneo de puertos** TCP por dispositivo (auditoría de servicios expuestos).

Resultados en vivo (streaming SSE) sobre un dashboard web.

## Módulo 3: Telemetría (Fase 1)

Captura el tráfico de la interfaz (con Npcap) y analiza las **conexiones externas**:

- Destino externo por dispositivo local (IP pública).
- **Dominio** asociado vía SNI de TLS, cabecera Host de HTTP y respuestas DNS,
  **sin romper el cifrado** (sólo metadatos).
- Clasificación **cifrado (TLS) vs texto plano (HTTP)**.
- Marcado de **telemetría/rastreo** por lista de dominios conocidos.
- Pestaña "Telemetría" con tabla en vivo, filtros y estado de captura.

> En una red con switch la captura normal sólo ve el tráfico de **este equipo**.

Gracias a `AdminOnly=0` en la instalación de Npcap, la captura normal funciona
**sin privilegios de administrador** en este equipo.

### Fase 2: MITM por ARP (auditar un dispositivo concreto)

Para ver el tráfico de un Smart TV/IoT concreto, el panel "Telemetría" incluye un
**modo avanzado**: envenena el ARP del objetivo y del router para que su tráfico
pase por este PC, lo analiza y lo **reenvía** (para no cortarle internet). Al
detener, **restaura** las tablas ARP automáticamente.

- Requiere ejecutar **como administrador**: usa `run-admin.ps1` (se auto-eleva).
- Selecciona el dispositivo objetivo, pulsa "Auditar dispositivo" y confirma.
- Sigues viendo sólo **metadatos** (dominios vía SNI/DNS), no contenido cifrado.
- Úsalo **sólo en tu propia red**.

## Requisitos

- Rust con el toolchain **GNU** (`stable-x86_64-pc-windows-gnu`).
- **mingw-w64** en el PATH (aporta `dlltool`/`gcc`/`gendef`). Instalado vía:
  `winget install BrechtSanders.WinLibs.POSIX.UCRT --scope user`
- **Npcap** instalado (las DLLs viven en `C:\Windows\System32\Npcap`).
- Librerías de enlace de Npcap generadas en `npcap_lib/` desde las DLLs con
  `gendef` + `dlltool` (ver más abajo). `.cargo/config.toml` apunta ahí con
  `LIBPCAP_LIBDIR`.

El proyecto fija el toolchain en `rust-toolchain.toml`. El script `run.ps1` añade
mingw-w64 y Npcap al PATH automáticamente.

### Regenerar las librerías de enlace de Npcap (si hiciera falta)

```powershell
mkdir npcap_lib; cd npcap_lib
gendef C:\Windows\System32\Npcap\wpcap.dll
gendef C:\Windows\System32\Npcap\Packet.dll
dlltool -d wpcap.def  -l libwpcap.a  -D wpcap.dll
dlltool -d Packet.def -l libPacket.a -D Packet.dll
```

## Uso

```powershell
# Compilar y ejecutar
.\run.ps1

# Luego abre el dashboard:
# http://127.0.0.1:8088
```

## API

- `GET /api/network` — información de la subred detectada (JSON).
- `GET /api/scan` — inicia un escaneo y transmite eventos SSE
  (`progress`, `device`, `done`, `error`).
- `POST /api/label` — `{ "key": "<mac|ip>", "label": "<texto>|null" }` etiqueta.
- `POST /api/trust` — `{ "key": "<mac|ip>", "trusted": true|false }`.
- `GET /api/ports/{ip}` — escanea puertos TCP comunes de una IP.
- `GET /api/history` — historial completo de dispositivos conocidos.
- `GET /api/interfaces` — interfaces de captura disponibles (Npcap).
- `POST /api/capture/start` — `{ "iface": "<nombre>" }` inicia la captura.
- `POST /api/capture/stop` — detiene la captura.
- `GET /api/telemetry` — conexiones externas observadas.
- `GET /api/telemetry/status` — estado de la captura.

## Estructura

```text
src/
  main.rs       Servidor axum: API + SSE + sirve el dashboard
  net.rs        Detección de interfaz y cálculo de subred
  scanner.rs    Motor: barrido ICMP + lectura ARP + enriquecimiento
  oui.rs        Lookup de fabricante por MAC (base embebida + data/oui.csv)
  hostname.rs   DNS inverso
  model.rs      Estructuras Device / NetworkInfo
static/         Dashboard web (HTML/CSS/JS)
data/oui.csv    (Opcional) Base IEEE completa de fabricantes
```

## Licencia y aviso legal

Distribuido bajo licencia [MIT](LICENSE).

⚠️ **Aviso**: las funciones de captura y, en especial, el MITM por ARP spoofing
deben usarse **únicamente en redes de tu propiedad o con autorización explícita**.
Interceptar tráfico de redes ajenas es ilegal en la mayoría de jurisdicciones. El
autor no se responsabiliza de un uso indebido.

## Ampliar la base de fabricantes

La base embebida cubre marcas comunes. Para identificar **todos** los fabricantes,
coloca la base completa de IEEE en `data/oui.csv` con el formato `AABBCC,Nombre`
por línea. Se carga automáticamente al arrancar.
