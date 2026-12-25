---
name: extracting-browser-history-artifacts
description: Extrae y analiza historial de navegación, cookies, caché, descargas y
  marcadores de Chrome, Firefox y Edge mediante sqlite3, DB Browser for SQLite,
  Hindsight y herramientas de NirSoft (BrowsingHistoryView, ChromeCacheView, MZCacheView).
  Úselo al realizar informática forense digital o respuesta a incidentes sobre una imagen de disco o
  un sistema en vivo cuando necesite evidencia de línea de tiempo de la actividad web de un usuario.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- browser-forensics
- chrome
- firefox
- edge
- web-history
- artifact-extraction
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1059
---

# Extracción de artefactos del historial del navegador

## Cuándo usar
- Al investigar la actividad web de un usuario como parte de un examen forense
- Durante investigaciones de amenazas internas para establecer patrones de exfiltración de datos
- Al rastrear visitas de usuarios a sitios web maliciosos o que infringen las políticas
- Para correlacionar la actividad del navegador con otros artefactos forenses y líneas de tiempo
- Al investigar ataques de phishing para identificar en qué enlaces se hizo clic

## Requisitos previos
- Imagen forense o acceso a los directorios de perfil de usuario
- SQLite3 para consultar bases de datos del navegador
- Hindsight, BrowsingHistoryView o DB Browser for SQLite
- Conocimiento de las ubicaciones de los archivos de artefactos del navegador por sistema operativo
- Python 3 con el módulo sqlite3 para extracción automatizada
- Comprensión de los formatos de almacenamiento de Chrome, Firefox y Edge

## Flujo de trabajo

### Paso 1: Localizar los archivos de artefactos del navegador

```bash
# Mount forensic image
mount -o ro,loop,offset=$((2048*512)) /cases/case-2024-001/images/evidence.dd /mnt/evidence

# Chrome artifact locations (Windows)
CHROME_WIN="/mnt/evidence/Users/suspect/AppData/Local/Google/Chrome/User Data/Default"
# Key files: History, Cookies, Login Data, Web Data, Bookmarks, Preferences,
#            Cache/, GPUCache/, Local Storage/, Session Storage/, IndexedDB/

# Firefox artifact locations (Windows)
FIREFOX_WIN="/mnt/evidence/Users/suspect/AppData/Roaming/Mozilla/Firefox/Profiles/*.default-release"
# Key files: places.sqlite, cookies.sqlite, formhistory.sqlite, logins.json,
#            key4.db, sessionstore.jsonlz4, webappsstore.sqlite

# Edge (Chromium) artifact locations (Windows)
EDGE_WIN="/mnt/evidence/Users/suspect/AppData/Local/Microsoft/Edge/User Data/Default"

# Copy artifacts to working directory
mkdir -p /cases/case-2024-001/browser/{chrome,firefox,edge}
cp -r "$CHROME_WIN"/{History,Cookies,Downloads,"Login Data","Web Data",Bookmarks} \
   /cases/case-2024-001/browser/chrome/ 2>/dev/null
cp -r $FIREFOX_WIN/{places.sqlite,cookies.sqlite,formhistory.sqlite,logins.json} \
   /cases/case-2024-001/browser/firefox/ 2>/dev/null
cp -r "$EDGE_WIN"/{History,Cookies,Downloads} \
   /cases/case-2024-001/browser/edge/ 2>/dev/null

# Hash artifacts for integrity
find /cases/case-2024-001/browser/ -type f -exec sha256sum {} \; \
   > /cases/case-2024-001/browser/artifact_hashes.txt
```

### Paso 2: Extraer historial de navegación y descargas de Chrome

```bash
# Query Chrome History database
sqlite3 /cases/case-2024-001/browser/chrome/History << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/chrome_history.csv

SELECT
    urls.url,
    urls.title,
    datetime(urls.last_visit_time/1000000-11644473600, 'unixepoch') AS last_visit,
    urls.visit_count,
    urls.typed_count,
    visits.transition & 0xFF AS transition_type
FROM urls
LEFT JOIN visits ON urls.id = visits.url
ORDER BY urls.last_visit_time DESC;
SQL

# Extract Chrome downloads
sqlite3 /cases/case-2024-001/browser/chrome/History << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/chrome_downloads.csv

SELECT
    current_path,
    tab_url AS source_url,
    total_bytes,
    datetime(start_time/1000000-11644473600, 'unixepoch') AS start_time,
    datetime(end_time/1000000-11644473600, 'unixepoch') AS end_time,
    state,
    danger_type,
    mime_type
FROM downloads
ORDER BY start_time DESC;
SQL

# Extract Chrome search terms
sqlite3 /cases/case-2024-001/browser/chrome/History << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/chrome_searches.csv

SELECT
    term,
    urls.url,
    datetime(urls.last_visit_time/1000000-11644473600, 'unixepoch') AS search_time
FROM keyword_search_terms
JOIN urls ON keyword_search_terms.url_id = urls.id
ORDER BY urls.last_visit_time DESC;
SQL
```

### Paso 3: Extraer historial de navegación de Firefox

```bash
# Query Firefox places.sqlite for history
sqlite3 /cases/case-2024-001/browser/firefox/places.sqlite << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/firefox_history.csv

SELECT
    moz_places.url,
    moz_places.title,
    datetime(moz_historyvisits.visit_date/1000000, 'unixepoch') AS visit_date,
    moz_places.visit_count,
    moz_historyvisits.visit_type
FROM moz_places
JOIN moz_historyvisits ON moz_places.id = moz_historyvisits.place_id
ORDER BY moz_historyvisits.visit_date DESC;
SQL

# Extract Firefox bookmarks
sqlite3 /cases/case-2024-001/browser/firefox/places.sqlite << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/firefox_bookmarks.csv

SELECT
    moz_bookmarks.title,
    moz_places.url,
    datetime(moz_bookmarks.dateAdded/1000000, 'unixepoch') AS date_added,
    datetime(moz_bookmarks.lastModified/1000000, 'unixepoch') AS last_modified
FROM moz_bookmarks
JOIN moz_places ON moz_bookmarks.fk = moz_places.id
WHERE moz_bookmarks.type = 1
ORDER BY moz_bookmarks.dateAdded DESC;
SQL

# Extract Firefox form history (search terms, form fills)
sqlite3 /cases/case-2024-001/browser/firefox/formhistory.sqlite << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/firefox_forms.csv

SELECT
    fieldname,
    value,
    timesUsed,
    datetime(firstUsed/1000000, 'unixepoch') AS first_used,
    datetime(lastUsed/1000000, 'unixepoch') AS last_used
FROM moz_formhistory
ORDER BY lastUsed DESC;
SQL
```

### Paso 4: Extraer cookies y credenciales almacenadas

```bash
# Extract Chrome cookies
sqlite3 /cases/case-2024-001/browser/chrome/Cookies << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/chrome_cookies.csv

SELECT
    host_key,
    name,
    path,
    datetime(creation_utc/1000000-11644473600, 'unixepoch') AS created,
    datetime(expires_utc/1000000-11644473600, 'unixepoch') AS expires,
    datetime(last_access_utc/1000000-11644473600, 'unixepoch') AS last_access,
    is_secure,
    is_httponly,
    is_persistent
FROM cookies
ORDER BY last_access_utc DESC;
SQL

# Extract Firefox cookies
sqlite3 /cases/case-2024-001/browser/firefox/cookies.sqlite << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/firefox_cookies.csv

SELECT
    host,
    name,
    path,
    datetime(creationTime/1000000, 'unixepoch') AS created,
    datetime(expiry, 'unixepoch') AS expires,
    datetime(lastAccessed/1000000, 'unixepoch') AS last_access,
    isSecure,
    isHttpOnly
FROM moz_cookies
ORDER BY lastAccessed DESC;
SQL

# Note: Chrome Login Data is encrypted with DPAPI (Windows) or keychain (Mac)
# Extract stored login URLs (passwords are encrypted)
sqlite3 /cases/case-2024-001/browser/chrome/"Login Data" << 'SQL'
.headers on
.mode csv
.output /cases/case-2024-001/analysis/chrome_logins.csv

SELECT
    origin_url,
    action_url,
    username_value,
    datetime(date_created/1000000-11644473600, 'unixepoch') AS date_created,
    datetime(date_last_used/1000000-11644473600, 'unixepoch') AS date_last_used,
    times_used
FROM logins
ORDER BY date_last_used DESC;
SQL
```

### Paso 5: Usar Hindsight para un análisis exhaustivo de Chrome

```bash
# Install Hindsight
pip install pyhindsight

# Run Hindsight against Chrome profile
hindsight -i "/cases/case-2024-001/browser/chrome/" \
   -o /cases/case-2024-001/analysis/hindsight_report \
   -f xlsx

# Hindsight automatically extracts:
# - Browsing history with timestamps
# - Downloads with source URLs
# - Cookies with decryption (where possible)
# - Cache records
# - Local Storage entries
# - Autofill data
# - Saved passwords (encrypted)
# - Preferences and extensions
# - Session/tab recovery data

# For JSONL output (easier to parse)
hindsight -i "/cases/case-2024-001/browser/chrome/" \
   -o /cases/case-2024-001/analysis/hindsight_report \
   -f jsonl
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Marca de tiempo de Chrome | Microsegundos desde el 1 de enero de 1601 (época WebKit/Chrome) |
| Marca de tiempo de Firefox | Microsegundos desde el 1 de enero de 1970 (época Unix en microsegundos) |
| Tipos de transición | Cómo se accedió a una URL: escrita (1), enlace (0), marcador (1), redirección (5/6) |
| Cifrado DPAPI | API de protección de datos de Windows que cifra contraseñas y cookies almacenadas |
| places.sqlite | Base de datos combinada de historial y marcadores de Firefox |
| SQLite WAL | Registro de escritura anticipada (Write-Ahead Log) que puede contener registros del navegador eliminados recientemente |
| Restauración de sesión | Datos del navegador que preservan las pestañas abiertas entre reinicios |
| IndexedDB | Base de datos del navegador que puede contener datos de aplicaciones web |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Hindsight | Herramienta integral de análisis forense para Chrome/Chromium |
| sqlite3 | Herramienta de línea de comandos para consultar bases de datos SQLite |
| DB Browser for SQLite | Herramienta gráfica (GUI) para explorar bases de datos SQLite |
| BrowsingHistoryView | Herramienta de NirSoft para ver el historial de todos los navegadores |
| ChromeCacheView | Herramienta de NirSoft para examinar el contenido de la caché de Chrome |
| MZCacheView | Herramienta de NirSoft para el análisis de la caché de Firefox |
| KAPE | Recolección automatizada de artefactos, incluidos datos del navegador |
| Autopsy | Plataforma forense completa con módulos de ingesta de artefactos del navegador |

## Escenarios comunes

**Escenario 1: Investigación de phishing**
Extraiga el historial del navegador alrededor del periodo de phishing reportado, identifique la URL de phishing visitada, revise las descargas en busca de adjuntos maliciosos, examine las cookies para detectar tokens de sesión que puedan haber sido robados y correlacione con el análisis de encabezados de correo.

**Escenario 2: Exfiltración de datos mediante servicios en la nube**
Busque en el historial URLs de almacenamiento en la nube (Dropbox, Google Drive, OneDrive, Mega), examine descargas y cargas, verifique el historial de formularios para detectar nombres de archivos ingresados y revise las cookies para identificar sesiones activas de servicios en la nube durante el periodo de investigación.

**Escenario 3: Investigación de infracción de políticas**
Extraiga el historial de navegación completo del periodo investigado, categorice los sitios visitados, identifique el acceso a categorías de contenido prohibido, documente marcas de tiempo y duración de las visitas, y correlacione con registros de proxy de red para su verificación.

**Escenario 4: Análisis del vector de entrega de malware**
Rastree la cadena de redirecciones que llevó a una descarga oculta (drive-by download), examine la base de datos de descargas para identificar la carga útil del malware, revise la caché en busca de páginas de destino de kits de exploits e identifique la URL de referencia inicial que comenzó la cadena de infección.

## Formato de salida

```
Browser Forensics Summary:
  User Profile: suspect (Windows 10)
  Browsers Found: Chrome 120, Firefox 121, Edge 120

  Chrome Analysis:
    History Entries:    12,456
    Downloads:          234
    Saved Passwords:    67 sites (encrypted)
    Cookies:            3,456
    Bookmarks:          89

  Firefox Analysis:
    History Entries:    5,678
    Form Entries:       234
    Bookmarks:          45
    Cookies:            1,234

  Suspicious Findings:
    - Visited known phishing URL at 2024-01-15 14:32 UTC
    - Downloaded "invoice_update.exe" from suspicious domain
    - Cloud storage (mega.nz) accessed 15 times in 2-hour window
    - Search queries: "how to encrypt files", "secure file transfer"

  Reports:
    Chrome History:   /analysis/chrome_history.csv
    Firefox History:  /analysis/firefox_history.csv
    Full Report:      /analysis/hindsight_report.xlsx
```
