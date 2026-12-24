---
name: detection-engineering
description: Diseña y valida detecciones Sigma, YARA, KQL, SPL, EQL, IDS y EDR con cobertura, pruebas, procedencia y métricas.
---

# Ingeniería de detección

Consulta [`references/sigma-yara-workflow.md`](./references/sigma-yara-workflow.md) y usa `scripts/Test-DetectionArtifact.ps1` para comprobaciones locales sin ejecutar reglas ni desplegarlas.

## Método

1. Separar hechos, hipótesis y comportamiento esperado.
2. Definir fuente, esquema, campos, ventana, versión y disponibilidad.
3. Mapear ATT&CK/D3FEND solo con evidencia.
4. Crear regla mínima con severidad, excepciones, procedencia y hash.
5. Probar positivos, negativos, falsos positivos y datos sintéticos.
6. Medir cobertura, precisión operativa, mantenimiento y riesgo de despliegue.
7. Entregar retest y aprobación antes de producción.

## Formatos

Admite Sigma, YARA, YARA-L, KQL, SPL, EQL, Suricata, Snort, WAF y formatos equivalentes cuando exista documentación local verificable. Una regla parseable no equivale a una detección eficaz.

## Límites

No despliegues en SIEM/EDR/WAF/firewall, no cambies producción y no envíes logs internos a servicios externos sin autorización. Usa eventos sintéticos o muestras autorizadas.

## Salida

Regla, contrato de campos, casos de prueba, resultados, cobertura ATT&CK/D3FEND, falsos positivos, limitaciones, hash y aprobación humana. Usa `defensive-validation`, `threat-actor-intelligence` y `data-visualization`.
