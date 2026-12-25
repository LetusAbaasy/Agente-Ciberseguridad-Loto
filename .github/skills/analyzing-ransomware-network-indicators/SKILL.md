---
name: analizando-indicadores-red-de-ransomware
description: Identificar indicadores red relacionados con ransomware, incluido patrones de beaconing C2, conexiones a nodos de salida TOR, flujos de exfiltración de datos y intercambio de claves de cifrado, mediante el análisis de registros Zeek conn. y datos NetFlow. Utiliza cuando se realiza hunting para actividad red activa de ransomware o durante respuesta a incidentes investigando sospechosa exfiltración previa al cifrado.
domain: cybersecurity
subdomain: threat-hunting
tags:
- ransomware
- c2-beaconing
- zeek
- netflow
- tor
- exfiltration
- network-forensics
d3fend_techniques:
- validación de consistencia de metadatos de archivo
- Análisis de certificados
- Análisis de comandos de protocolo de aplicación
- Conversión de formato de contenido
- Análisis de contenido de archivo
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1071.001
- T1573
- T1048
- T1567.002
- T1486
mitre_f3:
  tactics:
  - positioning
  - monetization
  techniques:
  - id: T1219
    nombre: Herramientas de acceso remoto
    táctica: positioning
    fuente: attack
  - id: F1018
    nombre: Convertir criptomonedas
    táctica: monetization
    fuente: f3
  - id: F1047
    nombre: Transferencia de fondos
    táctica: monetization
    fuente: f3
---
# Análisis de Indicadores Red de Ransomware

## Descripción general

Antes de y durante la ejecución de ransomware, los adversarios establecen canales C2, exfiltra datos y descargan claves de cifrado. Esta habilidad analiza registros Zeek conn. y datos NetFlow para detectar patrones de beaconing (llamadas periódicas), conexiones a nodos conocidos de salida TOR, transferencias grandes de datos hacia fuera, y actividad DNS sospechosa asociada con familias de ransomware.

## Cuándo usarlo

- Cuando se investiga incidentes de seguridad que requieren el análisis de indicadores red relacionados con ransomware
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Archivos de registros Zeek conn. o exportaciones CSV/JSON de NetFlow
- Python 3.8+ con biblioteca estándar
- Lista de nodos de salida TOR (obtenida del Proyecto Tor o feeds de inteligencia de amenazas)
- opcional: lista conocida de IOC C2 de ransomware

## Pasos

1. **Parsear registros de conexión** — Ingesta registros Zeek conn. (TSV) o NetFlow en formato estructurado
2. **Detectar patrones de beaconing** — Calcular estadísticas de intervalo de conexiones (media, desviación estándar, coeficiente de variación) para identificar llamadas periódicas
3. **Verificar conexiones a nodos de salida TOR** — Cruzar IPs de destino contra la lista actual de nodos de salida TOR
4. **Identificar flujos de exfiltración de datos** — Marcar conexiones con ratios inusuales de bytes hacia fuera a IPs externas
5. **Analizar patrones DNS** — Detectar consultas a dominios similares a DGA y subdominios de alta entropía
6. **Puntuar y correlacionar** — Aplicar puntuación compuesta de riesgo sobre todos los tipos de indicadores
7. **Generar informe** — Producir un informe estructurado con cronología y mapeo MITRE ATT&CK

## Salida esperada

- Informe JSON con detecciones de beaconing y estadísticas de intervalos
- Alertas de conexiones a nodos de salida TOR
- Análisis de flujos de exfiltración de datos
- Puntuación compuesta de riesgo de ransomware con mapeo MITRE (T1071, T1573, T1041)