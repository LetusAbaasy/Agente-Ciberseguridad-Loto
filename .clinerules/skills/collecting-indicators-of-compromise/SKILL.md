---`r`n---
name: recopilacion-de-indicadores-de-compromiso
description: 'Recopila sistemáticamente, categoriza y distribuye indicadores de compromiso (IOCs) durante y después de incidentes de seguridad para habilitar la detección, bloqueo y compartimiento de inteligencia de amenazas. Cubre indicadores de red, host, correo electrónico y comportamiento utilizando formatos STIX/TAXII y plataformas de inteligencia de amenazas. Se activa ante solicitudes que involucren recopilación de IOCs, extracción de indicadores, compartimiento de indicadores de amenaza, indicadores de compromiso, exportación en formato STIX o enriquecimiento de IOCs.

  '
domain: ciberseguridad
subdomain: respuesta-a-incidencias
tags:
- recopilacion-de-ioc
- inteligencia-de-amenazas
- stix-taxii
- misp
- compartimiento-de-inteligencia
mitre_attack:
- T1071.001
- T1071.004
- T1053.005
- T1547.001
- T1059.001
- T1041
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---`r`n# Recopilación de Indicadores de Compromiso

## Cuándo Usar

- Durante la respuesta activa a incidentes para identificar y bloquear infraestructura del adversario
- Post-incidente para documentar todos los artefactos observados del adversario para detección futura
- Cuando compartir inteligencia de amenazas con ISACs, socios sectoriales o autoridades policiales
- Al construir reglas de detección en SIEM, EDR u otras herramientas de seguridad de red
- Al enriquecer IOCs con contexto de inteligencia para puntuación de riesgo

**No usar** para análisis de comportamiento TTP sin indicadores técnicos acompañantes; utilizar mapeo MITRE ATT&CK para caracterización conductual.

## Requisitos Previos

- Acceso a fuentes de evidencias del incidente: registros de SIEM, telemetría EDR, capturas de memoria, imágenes de disco, capturas de red
- Plataforma de inteligencia de amenazas (MISP, OpenCTI, ThreatConnect) para gestión y compartimiento de IOCs
- Herramientas de enriquecimiento de IOCs: VirusTotal, OTX (AlienVault Open Threat Exchange), Shodan, DomainTools
- Conocimientos de STIX 2.1 para representación estructurada de indicadores
- Acuerdos de compartimiento con ISACs relevantes (FS-ISAC, H-ISAC, IT-ISAC) o socios sectoriales

## Flujo de Trabajo

### Paso 1: Identificar Categorías de IOCs

Recopilar indicadores en todas las categorías desde evidencias del incidente:

**Indicadores de Red:**
- Direcciones IP (servidores C2, servidores de staging, destinos de exfiltración)
- Nombres de dominio (dominios C2, dominios de phishing, dominios generados dinámicamente)
- URLs (descargas de malware, puntos de verificación C2, endpoints de exfiltración)
- Hashes JA3/JA3S (huellas de clientes/servidores TLS)
- Strings User-Agent (cabeceras HTTP personalizadas o inusuales)
- Patrones de consultas DNS (firmas de túneles, patrones DGA)

**Indicadores de Host:**
- Hashes de archivos (MD5, SHA-1, SHA-256 de malware, herramientas, scripts)
- Rutas de archivo (directorios conocidos de instalación de malware)
- Claves del registro (mecanismos de persistencia, almacenamiento de configuraciones)
- Tareas programadas y nombres de servicios (persistencia)
- Nombres de mutex/eventos (sincronización de instancias de malware)
- Pipes nombrados (canal de comunicación C2, ej. Cobalt Strike)

**Indicadores de Correo:**
- Direcciones y dominios de remitente (falsificados o controlados por el atacante)
- Patrones en líneas del asunto y contenido del cuerpo
- Nombres e hashes de adjuntos
- URLs incrustadas
- Anomalías en encabezados de correo (fallas SPF/DKIM/DMARC)

### Paso 2: Extraer IOCs desde Fuentes de Evidencia

Extraer sistemáticamente indicadores de cada fuente de evidencia:

**Desde SIEM/Análisis de Logs:**
```
# Extract unique destination IPs from firewall logs
index=firewall action=blocked
| stats count by dest_ip
| where count > 100

# Extract domains from DNS query logs
index=dns query=*evil* OR query=*c2*
| stats count by query
```

**Desde Forense de Memoria:**
```bash
# Extract network connections
vol -f memory.raw windows.netscan | grep ESTABLISHED

# Extract strings from suspicious process memory
vol -f memory.raw windows.memmap --pid 3847 --dump
strings -n 8 pid.3847.dmp | grep -E "(http|https)://"
```

**Desde Análisis de Malware:**
```
Sandbox Report IOC Extraction:
- Dropped files:      3 (hashes extracted)
- DNS queries:        update.evil[.]com, cdn.malware[.]net
- HTTP connections:   POST to https://185.220.101[.]42/gate.php
- Registry modified:  HKCU\Software\Microsoft\Windows\CurrentVersion\Run\svcupdate
- Mutex created:      Global\MTX_0x1234ABCD
- Named pipe:         \\.\pipe\MSSE-1234-server
```

### Paso 3: Enriquecer IOCs con Contexto

Agregar contexto de inteligencia de amenazas a cada indicador:

```
IOC Enrichment Report:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
IP: 185.220.101.42
  VirusTotal:     12/89 vendors flag as malicious
  Shodan:         Open ports: 443, 8443, 80
  Geolocation:    Netherlands, AS208476
  First Seen:     2025-10-01
  Threat Intel:   Associated with Qakbot C2 infrastructure
  Confidence:     High
  TLP:            AMBER

Domain: update.evil[.]com
  Registration:   2025-10-28 (recently registered)
  Registrar:      Namecheap
  WHOIS Privacy:  Yes
  VirusTotal:     8/89 vendors flag as malicious
  DNS History:    Resolved to 185.220.101.42, 91.215.85.17
  Confidence:     High
  TLP:            AMBER
```

### Paso 4: Puntuar y Priorizar IOCs

Asignar puntuaciones de confianza y riesgo a cada indicador:

| Puntuación | Nivel de Confianza | Criterios |
|------------|-------------------|-----------|
| 90-100     | Malicioso Confirmado | Varios fuentes TI confirman, observado en ataque activo |
| 70-89      | Altamente Suspicious | Una fuente TI confirma, análisis conductual lo apoya |
| 50-69      | Suspicious        | Datos de TI limitados, sospechoso contextualmente |
| 30-49      | No Confirmado     | Sin coincidencias en TI, pero anómalo en el entorno |
| 0-29       | Posiblemente Benigno | Indicadores falsos positivos o infraestructura legítima |

### Paso 5: Distribuir IOCs para Detección y Bloqueo

Enviar IOCs a sistemas defensivos para protección inmediata:

- **Firewall/IPS**: Bloquear IPs y dominios C2
- **DNS**: Redirigir (sinkhole) dominios maliciosos
- **EDR**: Agregar hashes de archivos a listas negras, crear listas personalizadas de observación
- **Gateway de Correo**: Bloquear dominios remitentes, hashes de adjuntos, URLs maliciosas
- **SIEM**: Crear búsquedas correlativas para coincidencias de IOCs
- **Proxy Web**: Bloquear URLs y dominios en políticas de filtrado web

### Paso 6: Compartir IOCs con Socios

Empaquetar IOCs en formato STIX 2.1 para compartir:

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "created": "2025-11-15T18:00:00Z",
  "modified": "2025-11-15T18:00:00Z",
  "name": "Qakbot C2 Server IP",
  "indicator_types": ["malicious-activity"],
  "pattern": "[ipv4-addr:value = '185.220.101.42']",
  "pattern_type": "stix",
  "valid_from": "2025-11-15T14:23:00Z",
  "confidence": 95,
  "labels": ["c2", "qakbot"],
  "object_marking_refs": ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"]
}
```

Enviar a MISP, portales de ISAC y servidores TAXII según acuerdos de compartimiento.

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **IOC (Indicador de Compromiso)** | Artefacto técnico observado durante un incidente de seguridad que indica presencia del adversario (hash, IP, dominio, etc.) |
| **TLP (Protocolo de Luz de Tráfico)** | Estándar para clasificar restricciones de compartimiento de inteligencia: WHITE, GREEN, AMBER, AMBER+STRICT, RED |
| **STIX (Expresión Estructurada de Amenazas)** | Lenguaje estándar para representar inteligencia de amenazas en formato estructurado y legible por máquinas |
| **TAXII (Intercambio Automático Confiable de Inteligencia)** | Protocolo de transporte para compartir inteligencia de amenazas en formato STIX entre organizaciones |
| **Puntuación de Confianza** | Calificación numérica (0-100) que indica la certeza del analista de que un indicador es realmente malicioso |
| **Ciclo de Vida del IOC** | Proceso de creación, validación, distribución y eventual retiro de indicadores cuando pierden relevancia |
| **Defanging** | Práctica de modificar URLs y dominios maliciosos en informes para evitar clics accidentales (ej. evil[.]com) |

## Herramientas y Sistemas

- **MISP**: Plataforma abierta de compartimiento de inteligencia de amenazas para gestionar, almacenar y distribuir IOCs
- **VirusTotal**: Plataforma multi-engines de escaneo de malware e inteligencia de amenazas para enriquecimiento de IOCs
- **OpenCTI**: Plataforma abierta de inteligencia de amenazas que soporta nativamente STIX 2.1
- **Yeti**: Plataforma abierta para organizar observables, indicadores y TTPs
- **CyberChef**: Herramienta de transformación de datos GCHQ útil para decodificar, defangear y formatear IOCs

## Escenarios Comunes

### Escenario: Paquete de IOC Post-Incidente para Compartimiento con ISAC

**Contexto**: Después de responder a una infección por Qakbot que llevó a la implementación de Cobalt Strike, el equipo de respuesta debe empaquetar todos los IOCs para compartir con el ISAC de Servicios Financieros (FS-ISAC).

**Enfoque**:
1. Compilar todos los indicadores de red, host y correo desde la investigación
2. Enriquecer cada IOC con datos correlativos de VirusTotal y MISP
3. Asignar puntuaciones de confianza basadas en observación directa vs. correlación secundaria
4. Marcar todos los IOCs con TLP:AMBER para compartir con socios
5. Exportar como paquete STIX 2.1 y enviar al feed TAXII del FS-ISAC
6. Crear un informe resumido de IOC legible por humanos para distribución por correo

**Errores Comunes**:
- Incluir direcciones IP o nombres de host internos en paquetes compartidos (fuga de información)
- Compartir IOCs con TLP:WHITE que deberían estar restringidos a TLP:AMBER
- No defangear URLs y dominios en informes legibles para humanos
- Compartir direcciones IP de CDNs o proveedores cloud legítimos como IOCs maliciosos

## Formato de Salida

```
INDICATOR OF COMPROMISE REPORT
================================
Incident:     INC-2025-1547
Date:         2025-11-15
TLP:          AMBER
Sharing:      FS-ISAC, internal SOC

NETWORK INDICATORS
Type     | Value                    | Confidence | Context
---------|--------------------------|------------|--------
IPv4     | 185.220.101[.]42         | 95         | Qakbot C2 server
IPv4     | 91.215.85[.]17           | 90         | Cobalt Strike C2
Domain   | update.evil[.]com        | 95         | Staging domain
URL      | hxxps://185.220[.]101.42/gate.php | 95  | C2 check-in
JA3      | a0e9f5d64349fb13191bc7...| 80         | Qakbot TLS fingerprint

HOST INDICATORS
Type     | Value                    | Confidence | Context
---------|--------------------------|------------|--------
SHA-256  | a1b2c3d4e5f6...         | 100        | Qakbot dropper
SHA-256  | b2c3d4e5f6a7...         | 100        | Cobalt Strike beacon
FilePath | C:\Users\*\AppData\Local\Temp\update.exe | 85 | Dropper location
RegKey   | HKCU\...\Run\svcupdate  | 90         | Persistence
Mutex    | Global\MTX_0x1234ABCD   | 95         | Qakbot instance lock
Task     | WindowsUpdate           | 90         | Scheduled task persistence

EMAIL INDICATORS
Type     | Value                    | Confidence | Context
---------|--------------------------|------------|--------
Sender   | billing@spoofed[.]com   | 95         | Phishing sender
Subject  | "Invoice-Nov2025"       | 70         | Phishing subject line
Hash     | c3d4e5f6a7b8...         | 100        | Malicious .docm attachment

TOTAL: 14 indicators | HIGH confidence avg: 91
```