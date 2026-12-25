---
name: analizando-forense-del-navegador-con-hindsight
description: Analiza bases de datos de navegadores basados en Chromium con Hindsight para extraer y correlacionar historial de navegación, descargas, cookies, contenido cacheado, datos de autocompletado, contraseñas guardadas y extensiones desde Chrome, Edge, Brave, Opera y Vivaldi en una línea de tiempo unificada (salida XLSX, JSON o SQLite). Úsalo durante respuesta a incidentes, investigaciones de amenazas internas o casos penales cuando necesites reconstruir la actividad web de un usuario desde un perfil del navegador.
domain: cybersecurity
subdomain: digital-forensics
tags:
- browser-forensics
- hindsight
- chrome-forensics
- chromium
- edge
- browsing-history
- cookies
- downloads
- cache
- web-artifacts
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1217
- T1539
- T1555.003
- T1185
---
# Análisis forense del navegador en retrospectiva

## Descripción general

Hindsight es una herramienta forense de navegador de código abierto diseñada para analizar artefactos de Google Chrome y otros navegadores basados ​​en Chromium (Microsoft Edge, Brave, Opera, Vivaldi). Extrae y correlaciona datos de múltiples archivos de bases de datos del navegador para crear una línea de tiempo unificada de la actividad web. Hindsight puede analizar URL, historial de descargas, registros de caché, marcadores, registros de autocompletar, contraseñas guardadas, preferencias, extensiones del navegador, cookies HTTP, almacenamiento local (cookies HTML5), datos de inicio de sesión e información de sesión/pestaña. La herramienta produce líneas de tiempo cronológicas en múltiples formatos de salida (XLSX, JSON, SQLite) que permiten a los investigadores reconstruir la actividad web de los usuarios para responder a incidentes, investigaciones de amenazas internas y casos penales.

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieren un análisis forense del navegador en retrospectiva
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.8+ con Hindsight instalado (` pip install pyhindsight `)
- Acceso a directorios de perfiles del navegador desde imágenes forenses.
- Datos del perfil del navegador (no cifrados con cifrado de nivel OS-)
- Timeline Explorer o aplicación de hoja de cálculo para análisis

## Ubicaciones del perfil del navegador

| Navegador | Ruta del perfil de Windows |
|---------|---------------------|
| Cromo | %LOCALAPPDATA%\Google\Chrome\Datos de usuario\Default\ |
| Borde | %LOCALAPPDATA%\Microsoft\Edge\Datos de usuario\Default\ |
| Valiente | %LOCALAPPDATA%\BraveSoftware\Brave-Browser\Datos de usuario\Default\ |
| Ópera | %APPDATA%\Opera Software\Opera Stable\ |
| Vivaldi | %LOCALAPPDATA%\Vivaldi\Datos de usuario\Default\ |
| Cromo (macOS) | ~/Biblioteca/Soporte de aplicaciones/Google/Chrome/Predeterminado/ |
| Cromo (Linux) | ~/.config/google-chrome/Default/ |

## Archivos de artefactos clave

| Archivo | Contenidos |
|------|----------|
| Historia | URL visitas, descargas, búsquedas de palabras clave |
| Galletas | Cookies HTTP con dominio, caducidad, valores |
| Datos web | Entradas de autocompletar, tarjetas de crédito guardadas |
| Datos de inicio de sesión | Nombres de usuario/contraseñas guardados (cifrados) |
| Marcadores | Árbol de marcadores JSON |
| Preferencias | Configuración y extensiones del navegador |
| Almacenamiento local/ | HTML5 Almacenamiento local por dominio |
| Almacenamiento de sesiones/ | Almacenamiento específico de sesión por dominio |
| Predictor de acción de red | URL escritas previamente |
| Atajos | Atajos y predicciones del omnibox |
| Sitios principales | Sitios visitados frecuentemente |

## Corriendo en retrospectiva

### Línea de comando

```bash
# Basic analysis of a Chrome profile
hindsight.exe -i "C:\Evidence\Users\suspect\AppData\Local\Google\Chrome\User Data\Default" -o C:\Output\chrome_analysis

# Specify browser type
hindsight.exe -i "/path/to/profile" -o /output/analysis -b Chrome

# JSON output format
hindsight.exe -i "C:\Evidence\Chrome\Default" -o C:\Output\chrome --format jsonl

# With cache parsing (slower but more complete)
hindsight.exe -i "C:\Evidence\Chrome\Default" -o C:\Output\chrome --cache
```
### Interfaz de usuario web

```bash
# Start Hindsight web interface
hindsight_gui.exe
# Navigate to http://localhost:8080
# Upload or point to browser profile directory
# Configure output format and analysis options
# Generate and download report
```
## Detalles del análisis de artefactos

### URL Historia y Visitas

```sql
-- Chrome History database schema (key tables)
-- urls table: id, url, title, visit_count, typed_count, last_visit_time
-- visits table: id, url, visit_time, from_visit, transition, segment_id

-- Timestamps are Chrome/WebKit format: microseconds since 1601-01-01
-- Convert: datetime((visit_time/1000000)-11644473600, 'unixepoch')
```
### Historial de descargas

```sql
-- downloads table: id, current_path, target_path, start_time, end_time,
--   received_bytes, total_bytes, state, danger_type, interrupt_reason,
--   url, referrer, tab_url, mime_type, original_mime_type
```
### Análisis de cookies

```sql
-- cookies table: creation_utc, host_key, name, value, encrypted_value,
--   path, expires_utc, is_secure, is_httponly, last_access_utc,
--   has_expires, is_persistent, priority, samesite
```
## Secuencia de comandos de análisis de Python

```python
import sqlite3
import os
import json
import sys
from datetime import datetime, timedelta


CHROME_EPOCH = datetime(1601, 1, 1)


def chrome_time_to_datetime(chrome_ts: int):
    """Convert Chrome timestamp to datetime."""
    if chrome_ts == 0:
        return None
    try:
        return CHROME_EPOCH + timedelta(microseconds=chrome_ts)
    except (OverflowError, OSError):
        return None


def analyze_chrome_history(profile_path: str, output_dir: str) -> dict:
    """Analyze Chrome History database for forensic evidence."""
    history_db = os.path.join(profile_path, "History")
    if not os.path.exists(history_db):
        return {"error": "History database not found"}

    os.makedirs(output_dir, exist_ok=True)
    conn = sqlite3.connect(f"file:{history_db}?mode=ro", uri=True)

    # URL visits with timestamps
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.url, u.title, v.visit_time, u.visit_count,
               v.transition & 0xFF as transition_type
        FROM visits v JOIN urls u ON v.url = u.id
        ORDER BY v.visit_time DESC LIMIT 5000
    """)
    visits = [{
        "url": r[0], "title": r[1],
        "visit_time": str(chrome_time_to_datetime(r[2])),
        "total_visits": r[3], "transition": r[4]
    } for r in cursor.fetchall()]

    # Downloads
    cursor.execute("""
        SELECT target_path, tab_url, start_time, end_time,
               received_bytes, total_bytes, mime_type, state
        FROM downloads ORDER BY start_time DESC LIMIT 1000
    """)
    downloads = [{
        "path": r[0], "source_url": r[1],
        "start_time": str(chrome_time_to_datetime(r[2])),
        "end_time": str(chrome_time_to_datetime(r[3])),
        "received_bytes": r[4], "total_bytes": r[5],
        "mime_type": r[6], "state": r[7]
    } for r in cursor.fetchall()]

    # Keyword searches
    cursor.execute("""
        SELECT k.term, u.url, k.url_id
        FROM keyword_search_terms k JOIN urls u ON k.url_id = u.id
        ORDER BY u.last_visit_time DESC LIMIT 1000
    """)
    searches = [{"term": r[0], "url": r[1]} for r in cursor.fetchall()]

    conn.close()

    report = {
        "analysis_timestamp": datetime.now().isoformat(),
        "profile_path": profile_path,
        "total_visits": len(visits),
        "total_downloads": len(downloads),
        "total_searches": len(searches),
        "visits": visits,
        "downloads": downloads,
        "searches": searches
    }

    report_path = os.path.join(output_dir, "browser_forensics.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    return report


def main():
    if len(sys.argv) < 3:
        print("Usage: python process.py <chrome_profile_path> <output_dir>")
        sys.exit(1)
    analyze_chrome_history(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    main()
```
## Referencias

- GitHub en retrospectiva: https://github.com/obsidianforensics/hindsight
- Guía forense de Chrome: https://allenace.medium.com/hindsight-chrome-forensics-made-simple-425db99fa5ed
- Herramientas forenses del navegador: https://www.cyberforensicacademy.com/blog/browser-forensics-tools-how-to-extract-user-activity
- Fuente de cromo (Historial): https://source.chromium.org/chromium/chromium/src/+/main:components/history/

## Salida de ejemplo

```text
$ python hindsight.py -i /evidence/chrome-profile -o /analysis/hindsight_output

Hindsight v2024.01 - Chrome/Chromium Browser Forensic Analysis
================================================================

Profile: /evidence/chrome-profile (Chrome 120.0.6099.130)
OS: Windows 10

[+] Parsing History database...
    URL records:          12,456
    Download records:     234
    Search terms:         567

[+] Parsing Cookies database...
    Cookie records:       8,923
    Encrypted cookies:    6,712

[+] Parsing Web Data (Autofill)...
    Autofill entries:     1,234
    Credit card entries:  2 (encrypted)

[+] Parsing Login Data...
    Saved credentials:    45 (encrypted)

[+] Parsing Bookmarks...
    Bookmark entries:     189

--- Browsing History (Last 10 Entries) ---
Timestamp (UTC)          | URL                                          | Title                        | Visit Count
2024-01-15 14:32:05.123  | https://mail.corporate.com/inbox             | Corporate Mail                | 45
2024-01-15 14:33:12.456  | https://drive.google.com/file/d/1aBcDe...    | Q4_Financial_Report.xlsx     | 1
2024-01-15 14:35:44.789  | https://mega.nz/folder/xYz123               | MEGA - Secure Cloud          | 3
2024-01-15 14:36:01.234  | https://mega.nz/folder/xYz123#upload        | MEGA - Upload                | 8
2024-01-15 14:42:15.567  | https://pastebin.com/raw/kL9mN2pQ           | Pastebin (raw)               | 1
2024-01-15 15:01:33.890  | https://192.168.1.50:8443/admin              | Admin Panel                  | 12
2024-01-15 15:15:22.111  | https://transfer.sh/upload                  | transfer.sh                  | 2
2024-01-15 15:30:45.222  | https://vpn-gateway.corporate.com            | VPN Login                    | 5
2024-01-15 16:00:00.333  | https://whatismyipaddress.com                 | What Is My IP                | 1
2024-01-15 16:05:12.444  | https://protonmail.com/inbox                 | ProtonMail                   | 3

--- Downloads (Suspicious) ---
Timestamp (UTC)          | Filename                    | URL Source                               | Size
2024-01-15 14:33:15.000  | Q4_Financial_Report.xlsm   | https://phish-domain.com/docs/report     | 245 KB
2024-01-15 14:34:02.000  | update_client.exe          | https://cdn.evil-updates.com/client.exe  | 1.2 MB

--- Cookies (Session Tokens) ---
Domain                   | Name              | Expires            | Secure | HttpOnly
.corporate.com           | SESSION_ID        | 2024-01-16 14:32   | Yes    | Yes
.mega.nz                 | session           | Session            | Yes    | Yes
.protonmail.com          | AUTH-TOKEN        | 2024-02-15 00:00   | Yes    | Yes

Report saved to: /analysis/hindsight_output/Hindsight_Report.xlsx
```