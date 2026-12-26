# Guía de referencia ICONTEC / NTC (Colombia)

Esta referencia apoya la evaluación documental y preparación de evidencias cuando una organización en Colombia adopta o evalúa normas técnicas colombianas (**NTC**) publicadas por **ICONTEC** en el ámbito de seguridad de la información, ciberseguridad, continuidad o auditoría.

No reproduzcas textos protegidos por derechos de autor de ICONTEC/NTC, no inventes numerales o requisitos específicos sin verificar la edición vigente en el catálogo oficial ([ICONTEC](https://www.icontec.org/)) y no declares certificaciones ni conformidad normativa.

## Alcance típico y verificación previa

Antes de evaluar cualquier requisito NTC:

1. **Identifica la norma y edición exacta** en el catálogo oficial de ICONTEC (por ejemplo, adopciones nacionales de series ISO/IEC 27000, gestión del riesgo o auditoría) y registra su año de vigencia.
2. **Distingue obligatoriedad de adopción voluntaria:** confirma si el requisito nace de un contrato, regulación sectorial, política interna o buena práctica.
3. **Relaciona el alcance con normativa colombiana aplicable**, verificando vigencia en fuentes oficiales ([SUIN-Juriscol](https://www.suin-juriscol.gov.co/) y [SIC](https://www.sic.gov.co/)) cuando intervengan datos personales (p. ej. Ley 1581 de 2012) o reporte de incidentes.
4. **Prioriza evidencia objetiva:** política aprobada ≠ control operativo eficaz. Registra artefacto, fecha de corte, propietario y estado (`efectivo`, `parcial`, `no verificado`, `no aplicable` con justificación).

## Familias frecuentes de referencia (verificar edición vigente)

| Tema | Marco internacional relacionado | Uso habitual en Loto |
|---|---|---|
| Sistema de gestión de seguridad de la información (SGSI) | ISO/IEC 27001 / 27002 | Matrices de controles, declaración de aplicabilidad y evidencias en `compliance-assessment` |
| Ciberseguridad y sensibilización | ISO/IEC 27032 | Campañas, cultura, prevención de ingeniería social y partes interesadas en `security-awareness-audit` |
| Auditoría de sistemas de gestión | ISO 19011 | Programa, muestreo, entrevistas, hallazgos y seguimiento en `security-awareness-audit` |
| Gestión del riesgo | ISO 31000 / ISO/IEC 27005 | Escenarios, probabilidad/impacto y riesgo residual documentado |
| Continuidad de negocio | ISO 22301 | Planes BCP/DRP, pruebas y criterios de recuperación |

*Nota: los códigos NTC equivalentes y sus fechas de ratificación deben confirmarse directamente en la tienda o catálogo oficial de ICONTEC para el caso evaluado; esta tabla no afirma equivalencia textual ni vigencia automática.*

## Estructura sugerida de lista de verificación (aportada por el usuario)

Cuando el usuario proporcione su propia lista de verificación NTC/ICONTEC licenciada:

```markdown
- Norma y edición verificada:
- Fuente / fecha de consulta en ICONTEC:
- Jurisdicción / contexto sectorial:
- ID de requisito (copiado de la lista autorizada del usuario):
- Objetivo / resumen propio (sin copiar texto licenciado):
- Evidencia objetiva localizada (ruta, fecha, propietario):
- Estado: efectivo | parcial | no verificado | no aplicable
- Brecha u observación:
- Acción de mejora / responsable / fecha objetivo:
- Revisión humana competente: pendiente | aprobada
```

## Límites de uso

- No uses Loto para sustituir auditorías acreditadas de ICONTEC ni conceptos jurídicos.
- No pegues normas completas ni documentos con marca de agua o datos personales de terceros en servicios externos.
- Complementa con [`compliance-assessment`](../SKILL.md) para evaluación de controles y [`security-awareness-audit`](../../security-awareness-audit/SKILL.md) para auditorías internas bajo ISO 19011.
