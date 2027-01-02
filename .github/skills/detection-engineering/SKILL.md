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

## Versionado y regresión

Usa `loto rule validate` para validación estructural y fixtures. Usa `loto rule register`, `loto rule compare` y `loto rule regression` para mantener el hash, la versión y los resultados de regresión de cada regla. Registra por separado fixtures positivos y benignos; una regla nueva no pasa a producción sin revisión humana y resultados representativos.

## Límites

No despliegues en SIEM/EDR/WAF/firewall, no cambies producción y no envíes logs internos a servicios externos sin autorización. Usa eventos sintéticos o muestras autorizadas.

## Salida

Regla, contrato de campos, casos de prueba, resultados, cobertura ATT&CK/D3FEND, falsos positivos, limitaciones, hash y aprobación humana. Usa `defensive-validation`, `threat-actor-intelligence` y `data-visualization`.


## Integrated Specialized Skills

These source skill packages are preserved below for expanded agent knowledge. Their procedures remain subject to Loto authorization, privacy, execution, and human-approval controls.

- [building-detection-rules-with-sigma](../building-detection-rules-with-sigma/SKILL.md)
- [building-detection-rule-with-splunk-spl](../building-detection-rule-with-splunk-spl/SKILL.md)
- [detecting-anomalous-authentication-patterns](../detecting-anomalous-authentication-patterns/SKILL.md)
- [detecting-lateral-movement-with-zeek](../detecting-lateral-movement-with-zeek/SKILL.md)
- [detecting-network-scanning-with-ids-signatures](../detecting-network-scanning-with-ids-signatures/SKILL.md)
- [detecting-suspicious-powershell-execution](../detecting-suspicious-powershell-execution/SKILL.md)
- [detecting-dns-exfiltration-with-dns-query-analysis](../detecting-dns-exfiltration-with-dns-query-analysis/SKILL.md)
- [detecting-process-injection-techniques](../detecting-process-injection-techniques/SKILL.md)
- [detecting-ransomware-encryption-behavior](../detecting-ransomware-encryption-behavior/SKILL.md)



