---
name: deteccion-de-ataques-de-carga-lateral-de-dll
description: Detecta carga lateral de DLL (DLL side-loading) y secuestro de orden de búsqueda (MITRE T1574) donde los adversarios colocan DLLs maliciosas para que aplicaciones legítimas firmadas las carguen, analizando eventos Event ID 7 de carga de DLL de Sysmon, verificando firmas/hashes contra versiones legítimas conocidas y marcando anomalías de ruta con herramientas EDR como CrowdStrike, MDE o SentinelOne. Úsese al investigar alertas de EDR sobre DLLs sin firmar, buscar persistencia de APT mediante aplicaciones troyanizadas o clasificar incidentes que involucren secuestro de DLL.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- carga-lateral-dll
- evasion-de-defensas
- t1574
- edr
- deteccion-proactiva
d3fend_techniques:
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
- Platform Hardening
- File Format Verification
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
- T1027
---

# Detección de ataques de carga lateral de DLL

## Cuándo usarlo

- Al investigar posibles secuestros de DLL en entornos empresariales
- Después de alertas de EDR sobre DLLs sin firmar cargadas por aplicaciones firmadas
- Al buscar persistencia de APT mediante envoltorios (wrappers) de aplicaciones legítimas
- Durante la respuesta a incidentes para identificar aplicaciones troyanizadas
- Cuando la inteligencia de amenazas indique campañas de carga lateral de DLL dirigidas a software específico

## Requisitos previos

- EDR con monitoreo de carga de DLL (CrowdStrike, MDE, SentinelOne)
- Sysmon Event ID 7 (Image Loaded) con verificación de hash
- Lista blanca de aplicaciones o monitoreo de integridad de DLL
- Inventario de software de aplicaciones legítimas y rutas esperadas de DLL
- Capacidades de verificación de firma de código

## Flujo de trabajo

1. **Identificar objetivos de carga lateral**: Investigue aplicaciones vulnerables conocidas que cargan DLLs sin calificación de ruta completa (LOLBAS, bases de datos de DLL-sideload).
2. **Monitorear eventos de carga de DLL**: Consulte Sysmon Event ID 7 para cargas de DLL donde la ruta de la DLL difiera del directorio esperado de la aplicación.
3. **Verificar firmas de DLL**: Marque DLLs sin firmar o no confiables cargadas por ejecutables firmados.
4. **Detectar anomalías de ruta**: Identifique ejecutables legítimos que se ejecuten desde ubicaciones inusuales (Temp, AppData, Public) que puedan ser envoltorios señuelo.
5. **Verificación de hash**: Compare los hashes de las DLLs cargadas con versiones legítimas conocidas y feeds de inteligencia de amenazas.
6. **Correlacionar con el comportamiento del proceso**: Verifique si el proceso anfitrión presenta comportamiento inusual (conexiones de red, procesos secundarios) después de cargar la DLL sospechosa.
7. **Documentar y remediar**: Informe los casos de carga lateral, ponga en cuarentena las DLLs maliciosas y actualice las reglas de detección.

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| T1574.002 | DLL Side-Loading |
| T1574.001 | DLL Search Order Hijacking |
| T1574.006 | Dynamic Linker Hijacking |
| T1574.008 | Path Interception by Search Order Hijacking |
| DLL Search Order | Ruta de prioridad de carga de DLL en Windows |
| Side-Loading | Colocar una DLL maliciosa donde una aplicación legítima la carga |
| Phantom DLL | DLL que las aplicaciones legítimas intentan cargar pero que no existe |
| DLL Proxying | DLL maliciosa que reenvía llamadas a la DLL legítima |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Sysmon | Monitoreo de carga de DLL con Event ID 7 |
| CrowdStrike Falcon | Detección de carga de DLL con contexto de proceso |
| Microsoft Defender for Endpoint | Detección de anomalías en la carga de DLL |
| Process Monitor | Rastreo de carga de DLL en tiempo real |
| DLL Export Viewer | Verificar funciones de exportación de DLL |
| Sigcheck | Verificación de firma digital |
| pe-sieve | Análisis de PE para DLLs con proxy |

## Escenarios comunes

1. **Envoltorio de aplicación legítima**: El adversario copia una aplicación firmada (p. ej., actualizador de OneDrive) a una carpeta temporal junto con una DLL maliciosa con el mismo nombre que la dependencia esperada.
2. **Explotación de DLL fantasma (Phantom DLL)**: DLL maliciosa colocada en una ubicación de PATH donde una aplicación legítima busca una DLL inexistente.
3. **Carga proxy de DLL**: Un archivo `version.dll` malicioso actúa como proxy de todas las exportaciones hacia el `version.dll` real mientras ejecuta código malicioso en `DllMain`.
4. **Secuestro de actualización de software**: El atacante reemplaza una DLL en el directorio de preparación de actualizaciones antes de que el actualizador legítimo la cargue.

## Formato de salida

```
Hunt ID: TH-SIDELOAD-[DATE]-[SEQ]
Technique: T1574.002
Host Application: [Legitimate signed executable]
Sideloaded DLL: [Malicious DLL name and path]
Expected DLL Path: [Where DLL should legitimately be]
DLL Signed: [Yes/No]
App Location: [Expected/Anomalous]
Host: [Hostname]
Risk Level: [Critical/High/Medium/Low]
```
