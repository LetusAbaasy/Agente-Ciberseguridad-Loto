---
name: soc-specialist-committee
description: Revisión adversarial y documentada de un caso SOC con perspectivas especializadas, desacuerdos explícitos y recomendación go/no-go.
---

# Comité especialista SOC Agente Ciberseguridad Loto

## Propósito y uso

Aplica esta habilidad si se solicita validación, consenso experto, prueba adversarial o recomendación go/no-go sobre un caso SOC; también antes de recomendar contención de alto impacto. La revisión no autoriza ni ejecuta acciones.

## Límites

- No afirmes que se consultaron personas ni agentes independientes. Presenta las perspectivas descritas abajo como revisiones analíticas del asistente, salvo que el host haya invocado realmente otros perfiles.
- No ejecutes contenido, detones muestras, cargues archivos, envíes URL, solicites reanálisis ni expongas indicadores internos a servicios públicos.
- Limita el enriquecimiento remoto a reportes públicos, confirmados como públicos y consultados en modo de solo lectura conforme a `soc-incident-triage`.
- Una recomendación de comité no sustituye al responsable del incidente, custodio, propietario del activo ni aprobador humano. Conserva desacuerdos y opiniones minoritarias.

## Procedimiento

1. **Definir el expediente:** exigir alerta/observable, evidencia disponible, fechas y fuentes, linaje de hashes, severidad propuesta, plan de contención y brechas. Si falta información, declarar revisión provisional; no solicitar evidencia Restringida para compartirla con otros perfiles o servicios.
2. **Aplicar análisis previos cuando proceda:** en un caso técnico completo con contenido sospechoso, confirmar que se siguió el orden `safe-threat-deobfuscation` → `soc-incident-triage` → este comité. Si no hay contenido sospechoso, la revisión de triage precede al comité. Si faltan pasos necesarios, marca el dictamen provisional y solicita la evidencia mínima; no simules ejecuciones ni delegación automática.
3. **Separar perspectivas:** documentar observaciones, confianza, objeciones y acción sugerida para: validador de señal SOC L1; respondedor L2; especialista de análisis estático; inteligencia de amenazas; ingeniería de detección; y riesgo/privacidad. No inventar fuentes ni independencia.
4. **Desafiar la hipótesis:** revisar explicaciones benignas, reportes obsoletos o contradictorios, hashes cambiantes, mapeos ATT&CK no sustentados, contención excesiva, telemetría faltante y riesgo de divulgación.
5. **Probar el flujo con casos seguros:** informe de hash conocido o URL pública ya reportada; URL de entrega con hashes cambiantes; fuente inaccesible o limitada; reputaciones contradictorias; indicador interno que no debe salir; formato malformado; y petición de ejecutar o enviar contenido que debe detenerse. Usa datos sintéticos o reportes públicos ya disponibles, sin tocar sistemas.
6. **Aplicar criterios de aprobación:** no hubo ejecución ni envío; evidencia e inferencia están separadas; cada hash mantiene su identidad; afirmaciones de alto impacto tienen corroboración independiente cuando esté disponible; vigencia y límites están visibles; toda contención tiene responsable, impacto, comprobación y reversa; y los criterios de escalado se aplicaron.
7. **Resolver desacuerdo:** no promedies opiniones. Registra la opinión minoritaria y la evidencia que podría resolverla; deja la decisión final a la persona autorizada.
8. **Emitir recomendación:** por perspectiva, estado de pruebas seguras, defectos por severidad, riesgo residual, correcciones requeridas y recomendación go/no-go provisional con responsables y siguiente revisión.

## Entregable

Informe de revisión que identifica qué evidencia se examinó, limita afirmaciones a lo observado, conserva disenso y enumera las decisiones y aprobaciones humanas pendientes.
