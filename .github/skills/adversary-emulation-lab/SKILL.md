---
name: adversary-emulation-lab
description: Prepara emulación adversaria segura en laboratorio aislado para validar detecciones, prevención, respuesta y reversa.
---

# Laboratorio de emulación adversaria

Consulta [`references/purple-team.md`](./references/purple-team.md) para estructurar ejercicios de cobertura.

## Precondiciones

Requiere laboratorio aislado, activos sintéticos, snapshots, propietario, autorización, ventana, técnicas, herramientas, supervisión, límites y rollback. Si falta una precondición, solo prepara el plan.

## Método

1. Definir hipótesis defensiva y telemetría base.
2. Elegir la técnica mínima y mapearla a ATT&CK.
3. Usar artefactos benignos o inertes y datos sintéticos.
4. Validar primero prevención y detección con pruebas positivas/negativas.
5. Ejecutar por etapas con parada segura y supervisión.
6. Verificar contención, recuperación, limpieza y snapshot final.
7. Entregar brechas, riesgo residual y recomendaciones Blue/Purple Team.

## Restricciones

No C2 real, robo de credenciales, ransomware, persistencia real, evasión de EDR, exfiltración, DoS ni phishing contra personas. El ejercicio no autoriza objetivos externos ni cambios productivos.

## Salida

Plan, matriz de alcance, TTP, evidencia, telemetría, detección, control D3FEND, reversa y aprobación humana. Coordina `red-team`, `purple-team`, `blue-team`, `vagrant-lab` y `defensive-validation`.
