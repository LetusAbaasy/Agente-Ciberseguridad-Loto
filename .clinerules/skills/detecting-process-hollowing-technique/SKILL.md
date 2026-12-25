---
name: detección-de-la-técnica-de-process-hollowing
description: Detecta el vaciado de procesos (MITRE T1055.012) analizando secciones
  mapeadas en memoria, indicadores de procesos vaciados y anomalías padre-hijo
  mediante telemetría de EDR, el plugin malfind de Volatility, pe-sieve, Hollows
  Hunter y el Event ID 25 de Sysmon. Úsalo al investigar un proceso aparentemente
  legítimo (svchost.exe, explorer.exe, rundll32.exe) sospechoso de alojar código
  inyectado mediante NtUnmapViewOfSection.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- process-hollowing
- inyección-de-procesos
- edr
- t1055
- detección-proactiva
d3fend_techniques:
- Platform Monitoring
- Process Code Segment Verification
- Segment Address Offset Randomization
- Process Analysis
- Application Hardening
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1055
---

# Detección de la Técnica de Process Hollowing

## Cuándo Usar

- Al investigar sospechas de malware sin archivos o amenazas en memoria
- Tras alertas de EDR por inyección de procesos u operaciones de memoria sospechosas
- Al cazar técnicas de evasión de defensas en un entorno comprometido
- Cuando los informes de inteligencia de amenazas indican process hollowing en campañas activas
- Durante ejercicios de purple team para validar la cobertura de detección de T1055.012

## Requisitos Previos

- EDR con monitoreo de protección de memoria (CrowdStrike, MDE, SentinelOne)
- Sysmon con Event IDs 1 (Process Create), 8 (CreateRemoteThread), 25 (ProcessTampering)
- Proveedores ETW de Windows para process hollowing (Microsoft-Windows-Kernel-Process)
- Capacidades de forense de memoria (Volatility, WinDbg)
- Herramientas de monitoreo de integridad de procesos

## Flujo de Trabajo

1. **Comprender la Mecánica de Hollowing**: El process hollowing implica crear un proceso legítimo en estado suspendido, desmapear su memoria, escribir código malicioso y luego reanudar la ejecución.
2. **Monitorear la Creación de Procesos Suspendidos**: Cazar procesos creados con el indicador CREATE_SUSPENDED seguidos de escrituras en memoria y reanudación de hilos.
3. **Detectar Anomalías en Secciones de Memoria**: Identificar procesos donde la imagen en memoria difiere del binario en disco (desajuste de imagen).
4. **Analizar Árboles de Procesos Padre-Hijo**: Marcar procesos cuyo comportamiento no coincide con el nombre de su binario (por ejemplo, svchost.exe realizando conexiones de red inusuales).
5. **Verificar la Integridad del Proceso**: Comparar las secciones de memoria del proceso con el binario legítimo en disco.
6. **Correlacionar con Actividad de Red**: Los procesos vaciados suelen establecer conexiones C2; correlaciona el comportamiento sospechoso del proceso con los registros de red.
7. **Documentar y Contener**: Reportar hallazgos, aislar los endpoints afectados y actualizar las reglas de detección.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1055.012 | Inyección de Procesos: Process Hollowing |
| T1055 | Inyección de Procesos (técnica principal) |
| T1055.001 | Inyección de DLL |
| T1055.003 | Secuestro de Ejecución de Hilos |
| T1055.004 | Llamada a Procedimiento Asíncrono |
| CREATE_SUSPENDED | Indicador de Windows para crear un proceso en estado suspendido |
| NtUnmapViewOfSection | API para desmapear secciones de memoria de un proceso |
| WriteProcessMemory | API para escribir en la memoria de otro proceso |
| ResumeThread | API para reanudar un hilo suspendido |
| Image Mismatch | El contenido en memoria del proceso difiere del binario en disco |
| Process Doppelganging | Técnica relacionada que usa transacciones NTFS (T1055.013) |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Protección de memoria y detección de hollowing |
| Microsoft Defender for Endpoint | Alertas de ProcessTampering |
| Sysmon v13+ | Detección de ProcessTampering con Event ID 25 |
| Volatility | Forense de memoria - plugin malfind |
| pe-sieve | Escáner de memoria de procesos para procesos vaciados |
| Hollows Hunter | Detección automatizada de procesos vaciados |
| Process Hacker | Inspección de memoria de procesos en vivo |
| API Monitor | Monitoreo de llamadas a NtUnmapViewOfSection |

## Escenarios Comunes

1. **Hollowing de Svchost.exe**: El malware crea svchost.exe suspendido, lo vacía e inyecta código de puerta trasera; el proceso parece legítimo pero se comporta de forma maliciosa.
2. **Hollowing de Explorer.exe**: El atacante vacía explorer.exe para heredar sus permisos de red y su contexto de proceso confiable.
3. **Hollowing de Rundll32**: Un cargador malicioso crea rundll32.exe y reemplaza su memoria con código de implante para beaconing C2.
4. **Hollowing en Múltiples Etapas**: El cargador usa process hollowing como primera etapa y luego realiza inyecciones adicionales en servicios.

## Formato de Salida

```
Hunt ID: TH-HOLLOW-[DATE]-[SEQ]
Technique: T1055.012
Hollowed Process: [Process name and PID]
Original Binary: [Expected on-disk path]
Parent Process: [Parent name and PID]
Memory Mismatch: [Yes/No]
Suspicious APIs: [NtUnmapViewOfSection, WriteProcessMemory, etc.]
Network Activity: [C2 connections if any]
Host: [Hostname]
User: [Account context]
Risk Level: [Critical/High/Medium/Low]
```
