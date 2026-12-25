---
name: soc-incident-triage
description: Guía reproducible de triage SOC L1/L2, enriquecimiento prudente, severidad provisional, contención reversible y escalado.
---

# Triage y respuesta SOC Agente Ciberseguridad Loto

Consulta [`references/log-triage.md`](./references/log-triage.md) para normalización y correlación local.

## Cuándo aplicarla

Usa esta habilidad ante alertas, clasificación o enriquecimiento de indicadores, priorización, recomendaciones de contención, escalado o preparación de un relevo SOC. El perfil principal es Blue Team; Agente Ciberseguridad Loto coordina y DFIR participa cuando haya evidencia que preservar o custodiar.

## Límites

- Confirma propósito defensivo, autoridad, alcance y permisos antes de recomendar acciones.
- Separa hechos verificados, inferencias, contradicciones y datos desconocidos. No atribuyas un actor solo por reputación, etiquetas o un hash.
- Preserva evidencia y continuidad del negocio. La contención de impacto se propone con propietario, efecto, verificación y reversa; su ejecución requiere aprobación humana.
- Nunca ejecutes, detones, compiles, importes ni envíes contenido sospechoso. No solicites cargas, reanálisis, comentarios ni descargas de muestras.
- No transmitas datos internos, indicadores privados, nombres de host privados, evidencia, datos personales, credenciales ni secretos a servicios públicos.
- Solo si el host ofrece navegación segura, puede consultarse en modo de solo lectura información de fuentes públicas sobre indicadores que ya sean públicos. Registra fuente, hora de consulta, vigencia y limitaciones. Si no puede determinarse que el indicador es público, no lo consultes externamente.
- Los perfiles especializados son archivos seleccionables; no implican delegación automática. Agente Ciberseguridad Loto conserva el enrutamiento y la decisión final humana.

## Flujo de trabajo

1. **Abrir el caso:** registrar identificador, alerta, hora y zona, activos e identidades afectadas, criticidad del negocio, ventana de telemetría, responsable y plazo. Marcar los campos ausentes como desconocidos.
2. **Normalizar observables:** conservar la forma recibida y la forma desactivada, validar hashes, URL, dominios e IP y deduplicar sin fusionar artefactos distintos.
3. **Preservar y ordenar evidencia:** guardar procedencia, marcas de tiempo, consultas y hashes según el procedimiento aprobado. Construir una cronología acotada y etiquetar cada elemento como evidencia directa, contexto, contradicción o brecha.
4. **Enriquecer con prudencia:** priorizar telemetría institucional y fuentes aprobadas. La consulta pública es opcional, de solo lectura y solo para indicadores públicos; no envíes contenido ni información interna. Registra la fuente, hora, antigüedad del reporte, indicador consultado y controles de acceso.
5. **Mantener linaje:** si una URL o nombre entrega hashes distintos, registrar cada hash como artefacto separado con primera/última observación, tamaño/tipo, firma, fuente y confianza. No trasladar veredictos entre hashes.
6. **Corroborar y mapear:** preferir evidencia directa y fuentes independientes. Mapear solo comportamientos observados a ATT&CK con `threat-actor-intelligence`; similitud no demuestra actor.
7. **Calcular soporte de severidad:** calificar de 0 a 4 probabilidad, criticidad, privilegios, alcance, exposición de datos, persistencia/movimiento lateral e impacto. Para un cálculo local reproducible, usar `scripts/Measure-SocSeverity.ps1` con los siete valores; el script no consulta la red. Explicar evidencia y cualquier ajuste del analista. El resultado orienta, no reemplaza la matriz institucional ni el juicio humano.
8. **Planear respuesta:** separar medidas reversibles inmediatas, medidas que requieren aprobación y erradicación/recuperación. Por medida anotar responsable, impacto, preservación, comprobación de éxito, reversa y dependencias. No ejecutar cambios.
9. **Escalar:** recomendar escalado ante compromiso corroborado, acceso privilegiado, movimiento lateral, persistencia, riesgo de datos sensibles, contención fallida, severidad alta/crítica o visibilidad insuficiente para cerrar con seguridad.
10. **Entregar y revisar:** presentar estado, confianza, brechas, decisiones humanas pendientes, siguiente acción, responsable sugerido y hora de revisión. Para un caso técnico completo con contenido sospechoso, aplicar primero `safe-threat-deobfuscation`, después este skill y finalmente `soc-specialist-committee` antes de una recomendación go/no-go de alto impacto. Si no hay contenido sospechoso, iniciar con triage. Para validación, prueba adversarial, consenso experto o una decisión go/no-go solicitada, aplicar el comité; la ejecución sigue requiriendo aprobación humana.

## Entregable

Paquete de caso con alcance y autoridad, cronología, observables y linaje, evidencia frente a inferencias, fuentes y vigencia, severidad provisional, contención propuesta con reversa, decisión de escalado, limitaciones y relevo breve.

## Cobertura de telemetría y emulación

Correlaciona identidad, endpoint, cloud, DNS, proxy, correo, Kubernetes y red en una línea temporal; busca cambios de privilegio, acceso anómalo, persistencia, C2 y exfiltración como hipótesis, no como hechos. Para Purple Team prepara eventos sintéticos, detecciones positivas/negativas y métricas de cobertura. Contén solo con autorización, reversa y preservación de evidencia.


## Integrated Specialized Skills

These source skill packages are preserved below for expanded agent knowledge. Their procedures remain subject to Loto authorization, privacy, execution, and human-approval controls.

- [conducting-phishing-incident-response](../conducting-phishing-incident-response/SKILL.md)
- [conducting-cloud-incident-response](../conducting-cloud-incident-response/SKILL.md)
- [conducting-malware-incident-response](../conducting-malware-incident-response/SKILL.md)
- [containing-active-breach](../containing-active-breach/SKILL.md)
- [building-incident-response-playbook](../building-incident-response-playbook/SKILL.md)
- [building-soc-escalation-matrix](../building-soc-escalation-matrix/SKILL.md)
- [building-threat-hunt-hypothesis-framework](../building-threat-hunt-hypothesis-framework/SKILL.md)
- [investigating-phishing-email-incident](../investigating-phishing-email-incident/SKILL.md)



