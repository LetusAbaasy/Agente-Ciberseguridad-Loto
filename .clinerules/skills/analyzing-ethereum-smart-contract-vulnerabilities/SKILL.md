---
name: analizar-vulnerabilidades-de-contratos-inteligentes-en-ethereum
description: Realiza análisis estático y simbólico de contratos inteligentes en Solidity mediante
  Slither y Mythril para detectar reentrancia, desbordamiento de enteros, acceso no controlado,
  y otras clases de vulnerabilidades antes del despliegue en la red Ethereum principal.
domain: ciberseguridad
subdomain: seguridad-blockchain
tags:
- ethereum
- solidity
- contrato-inteligente
- slither
- mythril
- blockchain
- defi
- auditar
nist_csf:
- PR.DS-01
- PR.DS-02
- ID.RA-01
mitre_attack:
- T1190
- T1059
---
# Análisis de Vulnerabilidades en Contratos Inteligentes de Ethereum

## Descripción general

Las vulnerabilidades en contratos inteligentes han provocado pérdidas por miles de millones de dólares en protocolos DeFi. A diferencia del software tradicional, los contratos inteligentes desplegados son inmutables y manejan activos financieros reales, lo que hace el análisis de seguridad previo al despliegue crítico. Slither realiza un análisis estático rápido mediante una representación intermedia para detectar más de 90 patrones de vulnerabilidad en segundos, mientras que Mythril utiliza ejecución simbólica y resolución SMT para descubrir vulnerabilidades complejas en caminos de ejecución como la reentrancia y los desbordamientos aritméticos. Esta habilidad cubre el uso de ambas herramientas contra contratos Solidity, interpretación de resultados, triaje de hallazgos por severidad y generación de informes de auditoría.

## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren análisis de vulnerabilidades en contratos inteligentes de Ethereum
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.10+ con pip
- Slither (pip install slither-analyzer) y compilador solc
- Mythril (pip install mythril) con solc-select para gestión de versiones del compilador
- Código fuente en Solidity o bytecode de contrato compilado
- Framework de desarrollo Foundry o Hardhat (opcional, para análisis a nivel de proyecto)

## Pasos

### Paso 1: Ejecuta el Análisis Estático con Slither

Ejecuta Slither contra la base de código del contrato para identificar patrones de vulnerabilidad, oportunidades de optimización y problemas de calidad del código mediante sus más de 90 detectores integrados.

### Paso 2: Ejecuta la Ejecución Simbólica con Mythril

Ejecuta un análisis profundo con Mythril para explorar caminos de ejecución y descubrir vulnerabilidades como reentrancia, llamadas externas no verificadas y problemas aritméticos que requieren análisis sensible al camino.

### Paso 3: Triage y Correlación de Hallazgos

Combina los resultados de ambas herramientas, elimina duplicados, evalúa la severidad basada en explotabilidad e impacto financiero, y filtra falsos positivos.

### Paso 4: Genera el Informe de Auditoría

Produce un informe estructurado de auditoría con descripciones de vulnerabilidades, ubicaciones del código afectadas, escenarios de explotación y recomendaciones de corrección.