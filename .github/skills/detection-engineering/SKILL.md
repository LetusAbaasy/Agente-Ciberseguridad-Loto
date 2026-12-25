---
name: detection-engineering
description: DiseÃ±a y valida detecciones Sigma, YARA, KQL, SPL, EQL, IDS y EDR con cobertura, pruebas, procedencia y mÃ©tricas.
---

# IngenierÃ­a de detecciÃ³n

Consulta [`references/sigma-yara-workflow.md`](./references/sigma-yara-workflow.md) y usa `scripts/Test-DetectionArtifact.ps1` para comprobaciones locales sin ejecutar reglas ni desplegarlas.

## MÃ©todo

1. Separar hechos, hipÃ³tesis y comportamiento esperado.
2. Definir fuente, esquema, campos, ventana, versiÃ³n y disponibilidad.
3. Mapear ATT&CK/D3FEND solo con evidencia.
4. Crear regla mÃ­nima con severidad, excepciones, procedencia y hash.
5. Probar positivos, negativos, falsos positivos y datos sintÃ©ticos.
6. Medir cobertura, precisiÃ³n operativa, mantenimiento y riesgo de despliegue.
7. Entregar retest y aprobaciÃ³n antes de producciÃ³n.

## Formatos

Admite Sigma, YARA, YARA-L, KQL, SPL, EQL, Suricata, Snort, WAF y formatos equivalentes cuando exista documentaciÃ³n local verificable. Una regla parseable no equivale a una detecciÃ³n eficaz.

## LÃ­mites

No despliegues en SIEM/EDR/WAF/firewall, no cambies producciÃ³n y no envÃ­es logs internos a servicios externos sin autorizaciÃ³n. Usa eventos sintÃ©ticos o muestras autorizadas.

## Salida

Regla, contrato de campos, casos de prueba, resultados, cobertura ATT&CK/D3FEND, falsos positivos, limitaciones, hash y aprobaciÃ³n humana. Usa `defensive-validation`, `threat-actor-intelligence` y `data-visualization`.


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



