---`r`n---
name: conducting-gdpr-compliance-assessment
description: >-
  Realice evaluaciones exhaustivas de cumplimiento con el RGPD al evaluar actividades de procesamiento de datos frente a la Regulación Europea 2016/679, incluyendo los registros de procesamiento conforme al Artículo 30, validación de bases legales, implementación de derechos del titular de datos, Evaluaciones de Impacto en Protección de Datos (DPIA) según el Artículo 35, procedimientos de notificación de brechas, salvaguardias para transferencias internacionales (SCC, decisiones de adecuación), y medidas técnicas/organizativas conforme al Artículo 32. Utilice cuando procese datos personales de residentes de la UE, prepare para auditorías de autoridades supervisoras, implemente privacidad por diseño en nuevos sistemas, determine brechas de cumplimiento para due diligence M&A, evalúe proveedores terceros, o responda a solicitudes masivas de acceso al titular de datos. Incorpora orientaciones de 2026 del ICO, EDPB y consideraciones post Ley (Uso y Acceso) de Datos 2025 en el Reino Unido. No use para implementar controles específicos del Artículo 32 — utilice implementing-gdpr-data-protection-controls; ni para automatización de DSAR — utilice implementing-gdpr-data-subject-access-request.
domain: cybersecurity
subdomain: compliance-governance
tags:
- gdpr
- data-protection
- privacy
- compliance
- dpia
- data-subject-rights
- article-30
- controller
- processor
- eu-regulation
- ico
- supervisory-authority
nist_csf:
- GV.OC-02
- GV.PO-01
- GV.RM-04
- PR.DS-01
- PR.DS-02
- ID.AM-05
mitre_attack:
- T1530
- T1567
---`r`n# Realización de Evaluación de Cumplimiento con el RGPD

> **Fecha de Vigencia**: Agosto 2026  
> **Bases Legales**: Regulación Europea 2016/679 (RGPD), RGPD del Reino Unido modificado por la Ley de Protección de Datos 2018 y la Ley (Uso y Acceso) de Datos 2025 (ukpga/2025/18)  
> **Cambios Pendientes**: La propuesta Digital Omnibus (COM(2025) 837) modificaría el umbral del Artículo 30(5) de 250 a 750 empleados y la notificación de brechas del Artículo 33 de 72h a 96h. Aún en fase propuesta; los requisitos actuales siguen vigentes.

## Cuándo Utilizar

- Cuando una organización **procesa datos personales de residentes de la UE** (alcance territorial conforme al Artículo 3)
- Al prepararse para una **auditoría de autoridad supervisora** (ICO, CNIL, BfDI) o responder a consulta formal
- Al implementar **requisitos de privacidad por diseño** (Artículo 25) en nuevos sistemas o flujos de datos
- Al **determinar brechas de cumplimiento** antes de due diligence M&A o negociaciones contractuales con entidades de la UE
- Al responder a **solicitudes de acceso del titular de datos (DSAR)** y descubrir carencias en inventario de datos
- Al evaluar **proveedores terceros** para el cumplimiento RGPD antes de firmar Acuerdos de Procesamiento de Datos (DPAs)
- Después de **incidentes de brechas de datos** para verificar que los procedimientos de notificación cumplan con el plazo de 72 horas (Artículo 33)

**No utilizar** para:
- **Implementación técnica** de controles específicos del RGPD (cifrado, pseudonimización, control de acceso) — utilice **implementing-gdpr-data-protection-controls** para las medidas técnicas/organizativas del Artículo 32
- **Flujos automatizados de procesamiento DSAR** (verificación de identidad, descubrimiento de datos personales, edición, entrega) — utilice **implementing-gdpr-data-subject-access-request** para automatización de DSAR
- Marcos de privacidad no europeos solamente (CCPA, PIPEDA, LGPD); requieren evaluaciones separadas con criterios específicos de jurisdicción
- Esta habilidad es para **evaluación integral de cumplimiento** en todos los artículos del RGPD; utilice las habilidades especializadas para tareas de implementación focalizada

## Requisitos Previos

- Conocimiento de los Artículos 5-32 y definiciones clave
- Acceso a registros de procesamiento conforme al Artículo 30
- Acuerdos de Procesamiento con proveedores terceros
- Políticas de privacidad, formularios de consentimiento, avisos de cookies
- Conocimiento de bases legales (Artículo 6)
- Plan de respuesta a brechas y registro de incidentes
- Lista de transferencias internacionales con salvaguardias

## Flujo de Trabajo

**Para procedimientos detallados, plantillas y ejemplos, vea `references/detailed-workflow.md`**

### Fase 1: Determinar Aplicabilidad Territorial (Artículo 3)

El RGPD se aplica si:
1. La organización tiene establecimiento en la UE
2. Ofrece bienes/servicios a residentes de la UE
3. Monitorea el comportamiento de residentes de la UE

**Verificar**: Oficina en la UE? Sitio web dirigido a la UE? Monitoreo del comportamiento?

### Fase 2: Inventario de Actividades de Procesamiento (Artículo 30)

Documentar para CADA actividad:
- Detalles del controlador/proveedor
- Propósitos del procesamiento (específicos)
- Categorías y categorías especiales de datos (Art. 9)
- Destinatarios y transferencias internacionales
- Períodos de retención
- Medidas de seguridad

**Herramientas**: Utilice `scripts/article30_parser.py`, `article30_validator.py`, `generate_ropa_report.py`

**Brechas comunes**: Falta de períodos de retención (68%), propósitos vagos, transferencias no documentadas

### Fase 3: Validar Base Legal (Artículo 6)

| Base | Caso de Uso | Requisito Clave |
|------|-------------|-----------------|
| **Consentimiento** (6(1)(a)) | Marketing, perfilado | Libre, específico, revocable |
| **Contrato** (6(1)(b)) | Cumplimiento de pedido | Solo necesario estrictamente |
| **Obligación Legal** (6(1)(c)) | Registros fiscales | Cite ley específica |
| **Interés Legítimo** (6(1)(f)) | Prevención de fraude, análisis | Prueba de tres partes + equilibrio |

**Acción**: Asocie cada actividad del Artículo 30 a una base legal. Documente evaluaciones de interés legítimo.

### Fase 4: Evaluar Derechos del Titular de Datos (Artículos 12-23)

Verificar capacidad para:
- **Acceso** (15): Proporcionar copia en formato máquina-legible dentro de un mes
- **Rectificación** (16): Corregir datos inexactos
- **Supresión** (17): "Derecho a ser olvidado" (con excepciones)
- **Portabilidad** (20): Transferir datos en formato estructurado
- **Objeción** (21): Optar por no procesamiento basado en interés legítimo
- **Decisión Automatizada** (22): Revisión humana de decisiones algorítmicas

**Prueba**: Procese una muestra DSAR a través del flujo completo. Utilice `scripts/` para automatización.

### Fase 5: Revisar DPIA (Artículo 35)

El DPIA es **obligatorio** para:
- Profilado en gran escala con decisiones automatizadas
- Procesamiento en gran escala de categorías especiales
- Monitoreo sistemático de áreas públicas (reconocimiento facial)

**Plantilla**: Consulte `references/detailed-workflow.md` para estructura completa del DPIA

**Contenido**: Descripción, necesidad, riesgos, mitigación, consulta (DPO, autoridad supervisora si es procesamiento de alto riesgo novedoso)

### Fase 6: Auditar Notificación de Brechas (Artículos 33-34)

**Regla de 72 horas**: Notificar a la autoridad supervisora dentro de 72 horas de conocer una brecha que pueda afectar los derechos.

**Árbol de decisiones**:
- SSNs no cifrados robados? → NOTIFICAR + notificar a titulares
- Copia cifrada robada (clave segura)? → Documentar solo
- Exposición temporal (2 horas, sin datos financieros)? → NOTIFICAR autoridad, evaluar notificación a titulares

**Contenido**: Naturaleza, categorías/numeros, contacto DPO, consecuencias, mitigación

### Fase 7: Verificar Transferencias Internacionales (Capítulo V)

**Mecanismos**:
- Decisiones de adecuación (Reino Unido, Japón, etc.)
- Cláusulas Contractuales Estándar (SCC) 2021 + Evaluación de Impacto de Transferencia
- Reglas Corporativas Binding (BCRs)
- Derogaciones (Artículo 49 - limitadas)

**Post-Schrems II**: Evaluar leyes de vigilancia del país destino, implementar medidas suplementarias (cifrado con claves mantenidas en la UE)

### Fase 8: Evaluar Medidas de Seguridad (Artículo 32)

"Seguridad adecuada al riesgo":
- **Bajo riesgo**: TLS 1.2+, hash de contraseñas, registros de acceso, parches
- **Medio riesgo**: Cifrado AES-256, MFA, RBAC, pruebas de penetración, SOC 2
- **Alto riesgo**: HSMs, rotación de claves, SIEM, bug bounty, ISO 27001

**Pseudonimización** vs. **Anonimización**: Pseudo = reversible (sigue siendo dato personal); Anon = irreversible (ya no es RGPD)

### Fase 9: Compilar Hallazgos y Plan de Remediar

Generar informe de cumplimiento:
- Resumen ejecutivo (estado general, brechas prioritarias)
- Hallazgos por artículo
- Plan de remediar priorizado según riesgo (Crítico/Alto/Medio/Bajo)
- Estimaciones de costos y cronogramas
- Responsables (DPO, IT, Legal, Negocio)

**Formato**: Consulte la sección Formato de Salida a continuación

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Controlador** | Determina propósitos y medios del procesamiento (Artículo 4(7)) |
| **Proveedor** | Procesa en nombre del controlador (Artículo 4(8); requiere DPA conforme Artículo 28) |
| **Datos Personales** | Cualquier información relativa a persona natural identificada o identificable (Artículo 4(1)) |
| **Categorías Especiales** | Salud, biométricos, genéticos, raciales, políticos, religiosos, sindicales, vida sexual (Artículo 9; protección elevada) |
| **Consentimiento** | Indicación libre, específica, informada y unívoca de voluntad (Artículo 4(11)) |
| **Interés Legítimo** | Base legal que requiere prueba de tres partes: propósito, necesidad, equilibrio (Preámbulo 47) |
| **DPIA** | Evaluación de Impacto en Protección de Datos para procesamiento de alto riesgo (Artículo 35) |
| **DPO** | Oficial de Protección de Datos (Artículo 37; obligatorio para autoridades públicas, monitoreo a gran escala o categorías especiales) |
| **SCC** | Cláusulas Contractuales Estándar para transferencias internacionales (Decisión Implementadora de la Comisión 2021/914) |
| **Autoridad Supervisora** | Regulador nacional de protección de datos (ICO para el Reino Unido, CNIL para Francia, BfDI para Alemania) |

## Herramientas y Sistemas

- **Autoevaluación ICO**: https://ico.org.uk/for-organisations/sme-web-hub/checklists/gdpr-check-list/
- **Guías EDPB**: https://edpb.europa.eu/our-work-tools/general-guidance_en
- **OneTrust / TrustArc**: Plataformas comerciales de GRC con módulos DPIA, Artículo 30, consentimiento de cookies
- **Scripts del Artículo 30**: `article30_parser.py`, `article30_validator.py` (incluidos)
- **SCC (2021)**: https://commission.europa.eu/law/law-topic/data-protection/international-dimension-data-protection/standard-contractual-clauses-scc_en
- **Certificación DPO**: IAPP CIPP/E (Certified Information Privacy Professional/Europe)

## Escenarios Comunes

### Escenario: Due Diligence M&A

**Contexto**: Adquisición de una empresa SaaS con 50K clientes en la UE. Necesidad de evaluación de cumplimiento dentro de 2 semanas.

**Enfoque**:
1. Solicitar registros del Artículo 30 + DPAs con proveedores (AWS, Stripe, Mailchimp)
2. Validar base legal: Consentimiento para marketing, Contrato para entrega de servicios
3. Revisar procedimientos de notificación de brechas (Artículo 33): No encontrados → RIESGO ALTO
4. Revisar transferencias internacionales: AWS US-East-1 sin SCCs → BLOQUEANTE
5. Entrega: Análisis de brechas con costos de remediar ($120K para SCCs + contratación DPO + procedimientos de brecha)

### Escenario: Auditoría de Autoridad Supervisora

**Contexto**: Consulta formal del ICO tras queja de consumidor sobre el botón "unsubscribe" no funcionando.

**Respuesta**:
1. Producir registros del Artículo 30 dentro de 7 días
2. Demostrar registros de consentimiento (timestamp, versión, alcance)
3. Mostrar mecanismo de retirada (enlace funcional, procesado en 48h)
4. Proporcionar logs de solicitudes DSAR/eliminación
5. Resultado: Advertencia + orden correctiva de 3 meses (sin multa por cooperación)

## Formato de Salida

```
GDPR COMPLIANCE ASSESSMENT REPORT
===================================
Organization: XYZ Corp | Assessment Date: 2026-08-24
Assessor: Jane Smith, CIPP/E | DPO: dpo@xyzcorp.com

EXECUTIVE SUMMARY
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Overall Status: PARTIAL COMPLIANCE (67/100)
Critical Gaps: 3 | High: 5 | Medium: 8 | Low: 12

CRITICAL FINDINGS
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. Article 33: No breach notification procedures (72-hour deadline unmet)
2. Chapter V: International transfers to US without SCCs (Schrems II violation)
3. Article 30: Records incomplete (retention periods missing for 40% of activities)

ARTICLE-BY-ARTICLE STATUS
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
âœ… Article 3: Applicability confirmed (EU establishment)
âš ï¸  Article 6: Lawful basis documented but 3 activities use invalid bundled consent
âœ… Article 15-23: DSAR procedures operational (18-day avg response time)
âŒ Article 28: 40% of processors lack signed DPAs
âš ï¸  Article 32: Encryption at rest implemented but no MFA on admin accounts
âŒ Article 33/34: No breach notification procedures
âš ï¸  Article 35: DPIA completed for profiling but not reviewed in 18 months
âŒ Chapter V: US transfers without SCCs

REMEDIATION ROADMAP
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Priority 1 (0-30 days, $50K):
  - Implement breach notification procedures + incident register
  - Execute SCCs with AWS, Stripe (Module 2)
  - Complete Article 30 records (retention periods, security measures)

Priority 2 (1-3 months, $80K):
  - Execute DPAs with remaining 8 processors
  - Deploy MFA on all admin accounts
  - Conduct legitimate interest assessments for analytics

Priority 3 (3-6 months, $40K):
  - Review and update DPIA
  - Automated DSAR response workflow
  - Annual GDPR training for staff

COMPLIANCE SCORE: 67/100 â†’ Target 90/100 (6 months post-remediation)
```

## Lista de Verificación

- [ ] Determinación de aplicabilidad del Artículo 3 documentada
- [ ] Registros del Artículo 30 completos para todas las actividades (roles de controlador y proveedor)
- [ ] Base legal identificada y documentada para cada actividad
- [ ] Evaluaciones de interés legítimo documentadas con prueba de equilibrio
- [ ] Mecanismo de consentimiento granular, revocable y registrado
- [ ] Procedimientos de derechos del titular de datos operativos (tiempo de respuesta de 1 mes)
- [ ] DPIA completado para procesamiento de alto riesgo (profilado, categorías especiales, monitoreo)
- [ ] Procedimientos de notificación de brechas documentados (cronograma de 72 horas)
- [ ] DPAs ejecutados con todos los proveedores (requisitos del Artículo 28 cumplidos)
- [ ] Transferencias internacionales utilizan SCCs 2021 + Evaluación de Impacto de Transferencia
- [ ] Medidas de seguridad adecuadas al riesgo (cifrado, MFA, registro, pruebas)
- [ ] Períodos de retención definidos y eliminación automática implementada
- [ ] Política de privacidad publicada y actualizada dentro de 12 meses
- [ ] DPO designado si es requerido (criterios del Artículo 37 cumplidos)
- [ ] Personal capacitado en principios del RGPD y derechos del titular de datos