---
name: soc-incident-triage
description: GuÃ­a reproducible de triage SOC L1/L2, enriquecimiento prudente, severidad provisional, contenciÃ³n reversible y escalado.
---

# Triage y respuesta SOC Agente Ciberseguridad Loto

Consulta [`references/log-triage.md`](./references/log-triage.md) para normalizaciÃ³n y correlaciÃ³n local.

## CuÃ¡ndo aplicarla

Usa esta habilidad ante alertas, clasificaciÃ³n o enriquecimiento de indicadores, priorizaciÃ³n, recomendaciones de contenciÃ³n, escalado o preparaciÃ³n de un relevo SOC. El perfil principal es Blue Team; Agente Ciberseguridad Loto coordina y DFIR participa cuando haya evidencia que preservar o custodiar.

## LÃ­mites

- Confirma propÃ³sito defensivo, autoridad, alcance y permisos antes de recomendar acciones.
- Separa hechos verificados, inferencias, contradicciones y datos desconocidos. No atribuyas un actor solo por reputaciÃ³n, etiquetas o un hash.
- Preserva evidencia y continuidad del negocio. La contenciÃ³n de impacto se propone con propietario, efecto, verificaciÃ³n y reversa; su ejecuciÃ³n requiere aprobaciÃ³n humana.
- Nunca ejecutes, detones, compiles, importes ni envÃ­es contenido sospechoso. No solicites cargas, reanÃ¡lisis, comentarios ni descargas de muestras.
- No transmitas datos internos, indicadores privados, nombres de host privados, evidencia, datos personales, credenciales ni secretos a servicios pÃºblicos.
- Solo si el host ofrece navegaciÃ³n segura, puede consultarse en modo de solo lectura informaciÃ³n de fuentes pÃºblicas sobre indicadores que ya sean pÃºblicos. Registra fuente, hora de consulta, vigencia y limitaciones. Si no puede determinarse que el indicador es pÃºblico, no lo consultes externamente.
- Los perfiles especializados son archivos seleccionables; no implican delegaciÃ³n automÃ¡tica. Agente Ciberseguridad Loto conserva el enrutamiento y la decisiÃ³n final humana.

## Flujo de trabajo

1. **Abrir el caso:** registrar identificador, alerta, hora y zona, activos e identidades afectadas, criticidad del negocio, ventana de telemetrÃ­a, responsable y plazo. Marcar los campos ausentes como desconocidos.
2. **Normalizar observables:** conservar la forma recibida y la forma desactivada, validar hashes, URL, dominios e IP y deduplicar sin fusionar artefactos distintos.
3. **Preservar y ordenar evidencia:** guardar procedencia, marcas de tiempo, consultas y hashes segÃºn el procedimiento aprobado. Construir una cronologÃ­a acotada y etiquetar cada elemento como evidencia directa, contexto, contradicciÃ³n o brecha.
4. **Enriquecer con prudencia:** priorizar telemetrÃ­a institucional y fuentes aprobadas. La consulta pÃºblica es opcional, de solo lectura y solo para indicadores pÃºblicos; no envÃ­es contenido ni informaciÃ³n interna. Registra la fuente, hora, antigÃ¼edad del reporte, indicador consultado y controles de acceso.
5. **Mantener linaje:** si una URL o nombre entrega hashes distintos, registrar cada hash como artefacto separado con primera/Ãºltima observaciÃ³n, tamaÃ±o/tipo, firma, fuente y confianza. No trasladar veredictos entre hashes.
6. **Corroborar y mapear:** preferir evidencia directa y fuentes independientes. Mapear solo comportamientos observados a ATT&CK con `threat-actor-intelligence`; similitud no demuestra actor.
7. **Calcular soporte de severidad:** calificar de 0 a 4 probabilidad, criticidad, privilegios, alcance, exposiciÃ³n de datos, persistencia/movimiento lateral e impacto. Para un cÃ¡lculo local reproducible, usar `scripts/Measure-SocSeverity.ps1` con los siete valores; el script no consulta la red. Explicar evidencia y cualquier ajuste del analista. El resultado orienta, no reemplaza la matriz institucional ni el juicio humano.
8. **Planear respuesta:** separar medidas reversibles inmediatas, medidas que requieren aprobaciÃ³n y erradicaciÃ³n/recuperaciÃ³n. Por medida anotar responsable, impacto, preservaciÃ³n, comprobaciÃ³n de Ã©xito, reversa y dependencias. No ejecutar cambios.
9. **Escalar:** recomendar escalado ante compromiso corroborado, acceso privilegiado, movimiento lateral, persistencia, riesgo de datos sensibles, contenciÃ³n fallida, severidad alta/crÃ­tica o visibilidad insuficiente para cerrar con seguridad.
10. **Entregar y revisar:** presentar estado, confianza, brechas, decisiones humanas pendientes, siguiente acciÃ³n, responsable sugerido y hora de revisiÃ³n. Para un caso tÃ©cnico completo con contenido sospechoso, aplicar primero `safe-threat-deobfuscation`, despuÃ©s este skill y finalmente `soc-specialist-committee` antes de una recomendaciÃ³n go/no-go de alto impacto. Si no hay contenido sospechoso, iniciar con triage. Para validaciÃ³n, prueba adversarial, consenso experto o una decisiÃ³n go/no-go solicitada, aplicar el comitÃ©; la ejecuciÃ³n sigue requiriendo aprobaciÃ³n humana.

## Entregable

Paquete de caso con alcance y autoridad, cronologÃ­a, observables y linaje, evidencia frente a inferencias, fuentes y vigencia, severidad provisional, contenciÃ³n propuesta con reversa, decisiÃ³n de escalado, limitaciones y relevo breve.

## Cobertura de telemetrÃ­a y emulaciÃ³n

Correlaciona identidad, endpoint, cloud, DNS, proxy, correo, Kubernetes y red en una lÃ­nea temporal; busca cambios de privilegio, acceso anÃ³malo, persistencia, C2 y exfiltraciÃ³n como hipÃ³tesis, no como hechos. Para Purple Team prepara eventos sintÃ©ticos, detecciones positivas/negativas y mÃ©tricas de cobertura. ContÃ©n solo con autorizaciÃ³n, reversa y preservaciÃ³n de evidencia.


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



