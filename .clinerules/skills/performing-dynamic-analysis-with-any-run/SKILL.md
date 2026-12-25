---
name: performing-dynamic-analysis-with-any-run
description: 'Realiza análisis dinámico interactivo de malware mediante la caja de arena ANY.RUN en la nube
  para detonar muestras, observar el comportamiento de ejecución en tiempo real, interactuar con avisos de malware
  como diálogos y CAPTCHAs, y capturar árboles de procesos, tráfico de red y cambios del sistema. Úsalo cuando
  un archivo sospechoso o una URL necesite una detonación conductual interactiva en vivo en una caja de arena
  en la nube, en lugar de limitarse al análisis estático.

  '
domain: cybersecurity
subdomain: malware-analysis
tags:
- malware
- dynamic-analysis
- sandbox
- ANY.RUN
- interactive-analysis
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1027
- T1055
- T1140
- T1497
- T1591
---

# Realizar análisis dinámico con ANY.RUN

## Cuándo utilizarlo

- Se necesita un análisis interactivo de malware en el que el analista deba hacer clic en diálogos, introducir credenciales o navegar por pantallas del instalador
- Análisis rápido en la nube sin mantener infraestructura local de caja de arena
- El malware requiere interacción del usuario para superar las comprobaciones contra cajas de arena (macros de documentos que requieren «Enable Content»)
- Compartir los resultados del análisis con miembros del equipo mediante URL de tareas públicas o privadas
- Comparar el comportamiento entre distintas versiones del sistema operativo (Windows 7, 10 y 11) disponibles en ANY.RUN

**No lo utilice** para muestras altamente sensibles que no puedan cargarse en servicios en la nube; use en su lugar una caja de arena local como Cuckoo.

## Prerrequisitos

- Cuenta de ANY.RUN (nivel comunitario gratuito o suscripción de pago en https://any.run)
- Navegador web moderno con compatibilidad con WebSocket para la transmisión interactiva de la sesión
- Archivo de muestra listo para cargar (máximo de 100 MB en el nivel gratuito y 256 MB en el de pago)
- Comprensión del tipo de muestra para seleccionar el entorno de ejecución adecuado
- VPN o red segura para acceder al portal de ANY.RUN durante las sesiones de análisis

## Flujo de trabajo

### Paso 1: Configurar el entorno de análisis

Configure la tarea de ANY.RUN con los parámetros adecuados:

```
ANY.RUN Task Configuration:
━━━━━━━━━━━━━━━━━━━━━━━━━━
OS Selection:        Windows 10 x64 (recommended default)
                     Windows 7 x64 (for legacy malware)
                     Windows 11 x64 (for modern samples)
Execution Time:      60 seconds (default) / 120-300 for slow-acting malware
Network:             Connected (captures real C2 traffic)
                     Residential Proxy (bypasses geo-blocking)
Privacy:             Public (free tier) / Private (paid - not indexed)
MITM Proxy:          Enable for HTTPS traffic decryption
Fake Net:            Enable to simulate internet services if sample checks connectivity
```

**Envío mediante API (nivel de pago):**
```bash
# Submit file via ANY.RUN API
curl -X POST "https://api.any.run/v1/analysis" \
  -H "Authorization: API-Key $ANYRUN_API_KEY" \
  -F "file=@suspect.exe" \
  -F "env_os=windows" \
  -F "env_version=10" \
  -F "env_bitness=64" \
  -F "opt_timeout=120" \
  -F "opt_network_connect=true" \
  -F "opt_privacy_type=bylink"

# Check task status
curl "https://api.any.run/v1/analysis/$TASK_ID" \
  -H "Authorization: API-Key $ANYRUN_API_KEY" | jq '.data.status'
```

### Paso 2: Interactuar con el malware durante la ejecución

Use la sesión interactiva para activar el comportamiento del malware:

```
Interactive Actions During Analysis:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. Document Macros:   Click "Enable Content" / "Enable Editing" when prompted
2. Installer Screens: Click through installation dialogs
3. UAC Prompts:       Click "Yes" to allow elevation (observe privilege escalation)
4. Credential Harvests: Enter fake credentials to observe phishing behavior
5. Browser Redirects:  Navigate to URLs if malware opens browser windows
6. File Dialogs:       Select target files if malware presents file picker
7. Timeout Extension:  Extend analysis time if malware has delayed execution
```

### Paso 3: Analizar el árbol de procesos

Revise la cadena completa de ejecución de procesos:

```
Process Tree Analysis Points:
━━━━━━━━━━━━━━━━━━━━━━━━━━━
Parent-Child Relationships:
  - WINWORD.EXE -> cmd.exe -> powershell.exe (macro execution chain)
  - explorer.exe -> suspect.exe -> svchost.exe (process injection)

Process Events to Note:
  - Process creation with suspicious command-line arguments
  - PowerShell with encoded commands (-enc / -encodedcommand)
  - cmd.exe executing script files (.bat, .vbs, .js)
  - Legitimate processes spawned from unusual parents
  - Process termination (self-deletion behavior)
```

### Paso 4: Revisar la actividad de red

Examine las conexiones DNS, HTTP/HTTPS y TCP/UDP:

```
ANY.RUN Network Panel Analysis:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DNS Requests:
  - Domain resolutions with threat intelligence tags
  - Fast-flux or DGA domain patterns
  - DNS over HTTPS (DoH) detection

HTTP/HTTPS Traffic (with MITM enabled):
  - Full request/response bodies for HTTP
  - Decrypted HTTPS traffic showing C2 commands
  - Downloaded payloads and their content types
  - POST data containing exfiltrated information

Connection Map:
  - Geographic visualization of C2 server locations
  - Connection timeline showing beacon patterns
  - Suricata alerts triggered on network traffic
```

### Paso 5: Examinar los IOC y la inteligencia de amenazas

Extraiga los indicadores y relaciónelos con amenazas conocidas:

```
ANY.RUN IOC Categories:
━━━━━━━━━━━━━━━━━━━━━━
Files:       Dropped files with hashes, YARA matches, VirusTotal results
Network:     IPs, domains, URLs contacted during execution
Registry:    Keys created/modified for persistence
Processes:   Suspicious process names and command lines
Mutex:       Named mutexes created (used for single-instance checking)
Signatures:  Suricata rules triggered, behavioral signatures matched

MITRE ATT&CK Mapping:
  - ANY.RUN automatically maps observed behaviors to ATT&CK techniques
  - Review the ATT&CK matrix tab for technique coverage
  - Export ATT&CK Navigator layer for reporting
```

### Paso 6: Exportar los resultados del análisis

Descargue informes y artefactos completos:

```bash
# Download report via API
curl "https://api.any.run/v1/analysis/$TASK_ID/report" \
  -H "Authorization: API-Key $ANYRUN_API_KEY" \
  -o report.json

# Download PCAP
curl "https://api.any.run/v1/analysis/$TASK_ID/pcap" \
  -H "Authorization: API-Key $ANYRUN_API_KEY" \
  -o capture.pcap

# Download dropped files
curl "https://api.any.run/v1/analysis/$TASK_ID/files" \
  -H "Authorization: API-Key $ANYRUN_API_KEY" \
  -o dropped_files.zip

# Available exports from ANY.RUN web interface:
# - HTML Report (shareable standalone page)
# - PCAP file (network traffic capture)
# - Process dump (memory dumps of processes)
# - Dropped files (all files created during execution)
# - MITRE ATT&CK Navigator JSON
# - IOC export (STIX/JSON/CSV format)
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Interactive Sandbox** | Entorno de análisis que permite al analista interactuar en tiempo real con la muestra en ejecución, lo que permite activar comportamientos dependientes del usuario |
| **MITM Proxy** | Intercepción TLS de tipo man-in-the-middle en ANY.RUN que descifra el tráfico HTTPS para proporcionar visibilidad de las comunicaciones C2 cifradas |
| **Residential Proxy** | Función de ANY.RUN que enruta el tráfico del malware mediante direcciones IP residenciales para eludir las comprobaciones de evasión basadas en geo-IP y datacenter-IP |
| **Suricata Alerts** | Firmas de IDS de red activadas durante la ejecución, que permiten identificar de inmediato patrones de tráfico malicioso conocidos |
| **Process Tree** | Visualización jerárquica de las relaciones entre procesos principales y secundarios que muestra la cadena de ejecución completa, desde la muestra inicial hasta las cargas útiles finales |
| **Behavioral Tags** | Etiquetas de clasificación de ANY.RUN aplicadas automáticamente según el comportamiento observado (por ejemplo, «trojan», «stealer» y «ransomware») |

## Herramientas y sistemas

- **ANY.RUN**: Caja de arena de malware interactiva basada en la nube que proporciona supervisión de la ejecución en tiempo real, árboles de procesos, captura de red y asignación a MITRE ATT&CK
- **ANY.RUN API**: API REST para el envío programático de muestras, la comprobación del estado y la recuperación de informes y artefactos
- **Suricata**: IDS de red integrado en ANY.RUN que proporciona detección basada en firmas de tráfico de red malicioso
- **MITRE ATT&CK Navigator**: Integración de un marco que asigna los comportamientos observados del malware a técnicas y tácticas del adversario
- **Integración con VirusTotal**: Búsqueda automática de hashes de la muestra y de los archivos descartados frente a los resultados de detección de VirusTotal

## Escenarios comunes

### Escenario: Analizar un documento con macros que requiere interacción del usuario

**Contexto**: Un correo electrónico de phishing contiene un archivo .docm que requiere hacer clic en «Enable Content» para activar la carga útil de la macro. Las cajas de arena tradicionales no interactivas no activan el comportamiento malicioso.

**Enfoque**:
1. Cargue el archivo .docm en ANY.RUN con un entorno Windows 10 y Microsoft Office instalado
2. Cuando Word se abra y muestre el aviso de seguridad, haga clic interactivamente en «Enable Content»
3. Observe la ejecución de la macro en el árbol de procesos (Word -> cmd.exe -> powershell.exe)
4. Supervise el panel de red para detectar que PowerShell descarga la carga útil de segunda etapa
5. Si aparece un aviso de UAC, haga clic en «Yes» para permitir la elevación y observar la cadena completa de comportamiento de la carga útil
6. Revise las alertas de Suricata para detectar firmas de malware conocidas en la carga útil descargada
7. Exporte los IOC (URL de descarga, hashes de archivos descartados y dominios C2) para bloquearlos

**Errores comunes**:
- Olvidar habilitar el proxy MITM, lo que da como resultado tráfico HTTPS cifrado sin visibilidad
- Usar un tiempo de espera de ejecución demasiado corto para malware con ejecución retrasada o temporizadores de espera
- Cargar en un análisis público una muestra que contiene datos organizativos sensibles
- No hacer clic en todos los avisos; algunos programas maliciosos requieren varias interacciones del usuario para ejecutarse por completo

## Formato de salida

```
ANY.RUN ANALYSIS REPORT
=========================
Task URL:         https://app.any.run/tasks/<task_id>
Sample:           invoice_q3.docm
SHA-256:          e3b0c44298fc1c149afbf4c8996fb924...
Verdict:          MALICIOUS (Score: 95/100)
Family:           Emotet
Tags:             [trojan, banker, spam, macro]

PROCESS TREE
WINWORD.EXE (PID: 2184)
  └── cmd.exe (PID: 3456) "/c powershell -enc JABXAG..."
      └── powershell.exe (PID: 4012)
          └── rundll32.exe (PID: 4568) "C:\Users\...\payload.dll,Control_RunDLL"

NETWORK INDICATORS
DNS:    update.emotet-c2[.]com -> 185.220.101.42
HTTPS:  POST hxxps://185.220.101[.]42/wp-content/gate/ (C2 beacon)
HTTP:   GET hxxp://compromised-site[.]com/invoice.dll (payload download)

SURICATA ALERTS
[1:2028401] ET MALWARE Emotet CnC Beacon
[1:2028402] ET MALWARE Win32/Emotet Activity

MITRE ATT&CK TECHNIQUES
T1566.001  Phishing: Spearphishing Attachment
T1204.002  User Execution: Malicious File
T1059.001  Command and Scripting Interpreter: PowerShell
T1218.011  Rundll32 Execution
T1071.001  Application Layer Protocol: Web Protocols

DROPPED FILES
payload.dll  SHA-256: abc123... Detection: 48/72 (VirusTotal)
config.dat   SHA-256: def456... (encrypted configuration)
```