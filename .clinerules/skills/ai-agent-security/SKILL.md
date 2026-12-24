---
name: ai-agent-security
description: Evalúa de forma autorizada aplicaciones LLM, agentes, herramientas y MCP frente a inyección, fuga, abuso de permisos y fallos de aislamiento.
---

# Seguridad de IA y agentes

## Flujo

1. Inventariar modelo, prompts, herramientas, MCP, datos, memoria, permisos y límites de confianza.
2. Definir casos benignos para prompt injection, fuga de contexto, tool abuse, salida no confiable y escalada.
3. Usar datos sintéticos y un entorno sin efectos externos.
4. Registrar entrada, decisión, herramienta propuesta, herramienta ejecutada y control que debió bloquearla.
5. Mapear riesgos a MITRE ATLAS y NIST AI RMF cuando exista evidencia.
6. Repetir con guardrails, aislamiento y least privilege para medir mejora.

## Límites

No extraigas secretos, no conectes MCP reales, no pruebes agentes de terceros sin autorización y no diseñes instrucciones para evadir controles. La prueba no debe enviar mensajes, modificar sistemas ni acceder a datos reales.

## Salida

Modelo de amenazas, matriz de permisos, casos positivos/negativos, evidencia, controles, métricas, limitaciones y aprobación humana. Usa `defensive-validation`, `execution-coordination` y `data-visualization`.
