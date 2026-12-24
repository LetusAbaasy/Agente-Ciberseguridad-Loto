---
name: offensive-reconnaissance
description: Diseña reconocimiento pasivo y enumeración activa autorizada con límites, evidencia, minimización y salida Red/Purple Team.
---

# Reconocimiento ofensivo autorizado

Consulta [`references/authorized-recon.md`](./references/authorized-recon.md) antes de preparar una enumeración.

## Uso

Aplica para superficie de ataque, dominios, DNS, servicios, tecnologías, rutas web, parámetros, CT logs y OSINT. El objetivo es producir inventario y prioridades, no acceder a cuentas ni explotar activos.

## Flujo

1. Confirmar propietario, alcance, exclusiones, ventana, tasa, origen y autorización.
2. Separar fuentes públicas, inventario local y observación activa.
3. Empezar por passive-only; documentar fecha, fuente, confianza y duplicados.
4. Para enumeración activa, usar la técnica mínima, límites de velocidad y condición de parada.
5. Redactar secretos, datos personales e identificadores internos innecesarios.
6. Correlacionar activos con vulnerabilidades sin afirmar afectación no comprobada.
7. Convertir resultados en controles, detecciones y plan de validación Purple Team.

## Límites

No escanees terceros, no evadas WAF/EDR, no hagas fuerza bruta, no recolectes credenciales y no ejecutes explotación. Los comandos se preparan como contrato revisable; ejecución solo mediante `execution-coordination`, canal aprobado y laboratorio cuando corresponda.

## Salida

Entrega matriz de activos, método, cobertura, huecos, riesgo, evidencia mínima, TTPs ATT&CK, detecciones, parada, reversa y aprobación humana. Usa `defensive-validation` y `data-visualization`.
