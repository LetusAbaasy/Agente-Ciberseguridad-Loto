---
name: security-awareness-audit
description: Guía campañas de sensibilización en ciberseguridad, auditorías internas bajo ISO 19011, lineamientos ISO/IEC 27032, infografías con métricas agregadas, tendencias actuales con fuentes externas y simulaciones controladas de phishing en Azure (Microsoft Defender) y GCP/Google Workspace.
domain: cybersecurity
subdomain: governance-awareness-audit
tags:
- iso-27032
- iso-19011
- security-awareness
- cybersecurity-audit
- phishing-simulation
- azure-defender
- google-workspace
- gcp-security
- infographics
- metrics
nist_csf:
- PR.AT-01
- PR.AT-02
- GV.OV-03
- DE.CM-09
mitre_attack:
- T1566
- T1598
- T1534
- T1036
---

# Sensibilización, Ciberseguridad (ISO/IEC 27032) y Auditoría (ISO 19011)

Esta habilidad guía a Loto para diseñar, ejecutar de forma ética, medir y auditar programas de concientización y cultura de ciberseguridad, así como responder consultas sobre tendencias modernas verificadas en fuentes públicas y preparar simulaciones controladas de phishing en **Azure / Microsoft 365** y **GCP / Google Workspace**.

No declares certificaciones ni conformidad normativa, no reproduzcas textos protegidos por derechos de autor de normas ISO y no ejecutes simulaciones ni envíes correos sin autorización escrita previa del propietario de la organización.

## Cuándo usar esta habilidad

- Cuando el usuario pregunte por **ISO/IEC 27032** (ciberseguridad, protección del ciberespacio, roles de partes interesadas, prevención de ingeniería social) o **ISO 19011** (directrices para auditoría de sistemas de gestión).
- Cuando solicite ideas, guiones, calendarios, **campañas de sensibilización**, boletines o **infografías** con datos verificables.
- Cuando consulte **temas modernos de ciberseguridad** (deepfakes, vishing con IA, quishing/QR, AiTM, infostealers, passkeys/FIDO2, Zero Trust, cadena de suministro, riesgos de IA/LLM) que requieran contrastar fuentes externas vigentes.
- Cuando planifique o evalúe **simulaciones controladas de phishing** en entornos **Azure / Microsoft 365** o **GCP / Google Workspace**.

## 1. Marco ISO/IEC 27032 e ISO 19011

Verifica siempre la versión vigente en fuentes oficiales ([ISO](https://www.iso.org/)):

- **ISO/IEC 27032 (Directrices de ciberseguridad, ed. vigente 2023):** orienta la seguridad en el ciberespacio, el intercambio de información, la cooperación entre partes interesadas, la concienciación de usuarios finales y la defensa frente a ingeniería social, phishing y amenazas en línea. Trata los controles como orientación complementaria al SGSI (ISO/IEC 27001:2022) y no como esquema certificable independiente.
- **ISO 19011 (Directrices para la auditoría de sistemas de gestión, ed. 2018):** guía principios de auditoría (integridad, presentación imparcial, cuidado profesional, confidencialidad, independencia, enfoque basado en evidencia y enfoque basado en riesgos), gestión del programa de auditoría, competencia del auditor, muestreo, entrevistas, evaluación de evidencia objetiva, redacción de hallazgos/no conformidades y seguimiento de acciones correctivas.

### Mapeo cruzado de referencia

| Enfoque | ISO/IEC 27032 | ISO 19011 | ISO/IEC 27001:2022 | NIST CSF 2.0 | MITRE ATT&CK |
|---|---|---|---|---|---|
| Concientización y cultura | Roles, sensibilización y seguridad de usuarios | Evidencia de capacitación y entrevistas | A.6.3 (Concienciación, educación y formación) | `PR.AT-01`, `PR.AT-02` | `T1566`, `T1598` |
| Prevención de ingeniería social | Controles frente a phishing y engaño | Revisión documental y pruebas de eficacia | A.6.3, A.8.7, A.8.23 | `PR.AT-01`, `DE.CM-09` | `T1534`, `T1036` |
| Auditoría interna y mejora | Revisión de madurez y cooperación | Programa, muestreo, hallazgos y seguimiento | Cláusula 9.2 (Auditoría interna) | `GV.OV-03` | N/A |

*Nota: el mapeo es orientativo y no sustituye la verificación contra el texto oficial aplicable a la organización.*

## 2. Campañas de sensibilización, métricas e infografías

### Diseño por audiencia y microaprendizaje
Segmenta las campañas por riesgo y rol, evitando sesiones anuales extensas como único mecanismo:

- **Usuarios generales:** identificación de phishing, quishing (QR), vishing/deepfakes, uso de MFA/passkeys y reporte rápido.
- **Finanzas y compras:** fraude al CEO (BEC), cambios de cuentas bancarias, verificación por segundo canal.
- **TI y administración:** phishing de credenciales, consentimiento OAuth malicioso, *device code phishing*, seguridad de tokens.
- **Alta dirección (ejecutivos):** *whaling*, suplantación de identidad en audio/video, toma de decisiones ante incidentes.
- **Terceros y proveedores:** higiene básica de acceso, canal seguro de notificación y cláusulas de concientización.

### Calendario anual sugerido (Q1–Q4)
- **Q1 — Fundamentos e identidad:** higiene de contraseñas, MFA resistente al phishing (FIDO2/passkeys) y línea base de simulación.
- **Q2 — Ingeniería social moderna:** phishing por correo/SMS/QR (quishing), deepfakes de voz/video y botón de reporte.
- **Q3 — Datos, nube e IA segura:** clasificación de información, uso responsable de IA generativa (no pegar secretos), permisos OAuth y trabajo remoto.
- **Q4 — Respuesta y auditoría:** simulacro de escritorio (*tabletop*), revisión de métricas anuales, lecciones aprendidas y cierre de hallazgos ISO 19011.

### Métricas agregadas y privacidad
Prioriza indicadores colectivos y orientados a cultura, nunca listas públicas de culpables ni medidas punitivas por un solo clic:

- **Tasa de apertura / clic** (agregada por área o trimestre).
- **Tasa de envío de datos** (sin almacenar contraseñas reales ni entradas del usuario).
- **Tasa de reporte** y **tiempo medio de reporte** (indicador positivo clave).
- **Finalización de microaprendizaje** (*just-in-time* y módulos planificados).
- **Reincidencia agregada** (para calibrar dificultad y refuerzos, no para estigmatizar).

### Generación de infografías y visualizaciones
Aplica [`data-visualization`](../data-visualization/SKILL.md) para producir infografías verificables en Mermaid o SVG local (`scripts/New-DataVisualization.ps1`):

- Usa gráficos `bar`/`line` para evolución trimestral de tasas de reporte vs. clics, `funnel` para embudo de campaña (enviados → abiertos → clic → reporte → capacitación) y `heatmap` para madurez por área/tema.
- Declara siempre **fuente, corte temporal, denominador y clasificación**.
- Si usas cifras ilustrativas o ejemplos educativos, etiquétalos explícitamente como `datos sintéticos de ejemplo`.

## 3. Tendencias modernas de ciberseguridad (fuentes externas)

Cuando el usuario pregunte por estadísticas recientes, tendencias o temas modernos (IA/deepfakes, quishing, AiTM, infostealers, ransomware, passkeys, Zero Trust, cadena de suministro):

1. Consulta fuentes públicas y vigentes mediante las herramientas seguras del host, respetando los controles de privacidad de Loto (no envíes datos internos, nombres de clientes ni activos). Si hay indicadores técnicos externos, valida primero con `scripts\Test-LotoExternalIndicator.ps1`.
2. Prioriza fuentes primarias y reconocidas:
   - [NIST](https://www.nist.gov/cyberframework) y [CISA](https://www.cisa.gov/)
   - [ENISA](https://www.enisa.europa.eu/) (reportes anuales *Threat Landscape*)
   - [OWASP](https://owasp.org/)
   - [ISO](https://www.iso.org/)
   - [Microsoft Security Blog / Threat Intelligence](https://www.microsoft.com/en-us/security/blog/)
   - [Google Threat Intelligence / Cloud Security Blog](https://cloud.google.com/security/blog)
   - CERT/CSIRT nacionales y [normativa colombiana](https://www.suin-juriscol.gov.co/) (p. ej. Ley 1581 de 2012 cuando aplique privacidad).
3. Registra **editor, URL, fecha de publicación y fecha de consulta**; separa datos verificados de proyecciones o estimaciones.

## 4. Simulaciones de phishing controladas en Azure y GCP

Antes de cualquier campaña, exige **aprobación escrita**, alcance explícito, fecha/ventana, exclusión de cuentas/sistemas críticos y plan de comunicación a la mesa de ayuda. Complementa la ejecución técnica con [`implementing-anti-phishing-training-program`](../implementing-anti-phishing-training-program/SKILL.md) y [`building-phishing-reporting-button-workflow`](../building-phishing-reporting-button-workflow/SKILL.md).

### Azure / Microsoft 365 (Defender Attack Simulation Training)
- **Capacidades:** Microsoft Defender for Office 365 incluye *Attack Simulation Training* para simulaciones de phishing (enlaces, adjuntos, robo de credenciales, OAuth, QR/quishing según plan vigente), biblioteca de *payloads* y asignación automática de módulos de entrenamiento *just-in-time*.
- **Control y permisos:** asigna privilegios mínimos mediante RBAC (*Attack Simulation Administrator* o *Security Administrator* según corresponda) con MFA obligatorio y auditoría de acciones.
- **Entrega segura:** usa las políticas nativas (*Advanced Delivery* / configuración de simulación de terceros si aplica) en lugar de desactivar filtros anti-phishing globales o agregar exclusiones amplias por IP/dominio en producción.
- **Medición:** extrae solo métricas agregadas desde el portal de Microsoft Defender y consérvalas como evidencia minimizada para auditoría.

### GCP / Google Workspace (Security Center y plataformas integradas)
- **Transparencia de capacidad:** Google Workspace / Google Cloud no ofrece un simulador nativo equivalente a *Attack Simulation Training* de Microsoft 365. Para simulaciones controladas se utiliza una plataforma autorizada e integrada (p. ej. KnowBe4, Proofpoint SAT, Cofense o GoPhish en laboratorio aislado), verificando siempre el licenciamiento y términos vigentes.
- **Controles nativos de apoyo:** *Google Workspace Admin Console*, *Security Center* / *Investigation Tool*, *Email Log Search*, verificación de SPF/DKIM/DMARC y flujo de reporte de usuarios.
- **Entrega segura:** configura *Inbound Gateway* / reglas acotadas de *approved senders* únicamente para los dominios/IP autorizados y temporales de la plataforma aprobada, limitando el alcance a los grupos piloto y retirando las reglas al finalizar la campaña.
- **GCP Security (IAM y monitoreo):** cuando la simulación involucre páginas de aterrizaje o enlaces alojados en GCP, aísla el proyecto de laboratorio, aplica IAM de mínimo privilegio, *Cloud Logging* con retención definida, sin capturar credenciales reales ni información personal en formularios.

## 5. Checklist de gobernanza ética y auditoría (ISO 19011)

Antes y después de cada campaña o auditoría:

- [ ] Autorización escrita vigente firmada por responsable competente (alcance, fechas, grupos excluidos y canal de reporte).
- [ ] Enfoque educativo no punitivo comunicado a RR. HH. / cumplimiento.
- [ ] Minimización y agregación de datos (sin almacenar contraseñas reales; cumplimiento de Ley 1581 de 2012 si aplica).
- [ ] Exclusiones técnicas acotadas y con fecha de expiración (sin debilitar controles globales de correo).
- [ ] Registro de evidencia objetiva para auditoría ISO 19011: plan de campaña, aprobación, métricas agregadas, fecha de corte, captura de *payload* sanitizada, materiales de microaprendizaje, tasa de cierre de capacitación y plan de acciones de mejora.
- [ ] Revisión humana final antes de distribuir infografías o informes.

## Plantilla rápida de brief de campaña

```markdown
- Nombre y objetivo de la campaña:
- Audiencia / roles incluidos y excluidos:
- Ventana de ejecución y plataforma (Azure Defender / Google Workspace + plataforma aprobada):
- Técnica / escenario simulado (MITRE ATT&CK / vector):
- Controles de entrega y privacidad (sin captura de credenciales reales):
- Módulo de microaprendizaje *just-in-time*:
- Métricas objetivo (tasa de reporte, tiempo medio de reporte, finalización):
- Autorización escrita (referencia y responsable):
- Evidencia prevista para auditoría ISO 19011:
```

## Habilidades relacionadas

- [`compliance-assessment`](../compliance-assessment/SKILL.md) para matrices, cuestionarios y evaluaciones de cumplimiento.
- [`data-visualization`](../data-visualization/SKILL.md) para infografías y gráficos SVG/Mermaid agregados.
- [`implementing-anti-phishing-training-program`](../implementing-anti-phishing-training-program/SKILL.md) para operación detallada de programas anti-phishing.
- [`implementing-google-workspace-phishing-protection`](../implementing-google-workspace-phishing-protection/SKILL.md) para endurecimiento defensivo de Google Workspace.
- [`cloud-security`](../cloud-security/SKILL.md) para alcance y controles IAM en Azure/GCP.
