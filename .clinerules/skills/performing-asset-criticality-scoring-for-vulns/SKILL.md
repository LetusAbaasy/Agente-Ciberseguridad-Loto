---
name: puntuacion-de-criticidad-de-activos-para-vulnerabilidades
description: Construya un modelo multifactor de puntuación de criticidad de activos —que incorpore sensibilidad de datos, dependencia de funciones de negocio, alcance regulatorio, exposición de red y capacidad de recuperación— para producir un nivel de criticidad de 1 a 5 que pondere la priorización de vulnerabilidades y los SLA de remediación. Úsese al priorizar la remediación de vulnerabilidades por impacto en el negocio o al alinear los datos de activos de la CMDB con los plazos de parcheo basados en riesgos.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- criticidad-de-activos
- priorizacion-de-vulnerabilidades
- gestion-de-riesgos
- cmdb
- impacto-en-el-negocio
- joyas-de-la-corona
- clasificacion-de-activos
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---

# Puntuación de criticidad de activos para vulnerabilidades

## Descripción general

La puntuación de criticidad de activos asigna una calificación de impacto en el negocio a cada activo de TI para que los esfuerzos de remediación de vulnerabilidades se concentren en los sistemas con mayor riesgo organizacional. Sin contexto de criticidad, una vulnerabilidad CVSS 9.0 en un servidor de pruebas recibe la misma urgencia que esa misma vulnerabilidad en una base de datos de procesamiento de pagos. Esta habilidad cubre la construcción de un modelo de puntuación multifactor que incorpora sensibilidad de datos, dependencia de funciones de negocio, alcance regulatorio, exposición de red y capacidad de recuperación para crear un nivel de criticidad de 1 a 5 que modifica directamente los SLA de remediación de vulnerabilidades.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren puntuación de criticidad de activos para vulnerabilidades.
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados.
- Al ejecutar pruebas de seguridad programadas o actividades de auditoría.
- Al validar controles de seguridad mediante pruebas prácticas.

## Requisitos previos

- Base de datos de gestión de configuración (CMDB) o inventario de activos.
- Datos de análisis de impacto en el negocio (BIA).
- Política de clasificación de datos.
- Documentación de arquitectura de red.
- Aportes de las partes interesadas de cada unidad de negocio.

## Conceptos principales

### Modelo de puntuación de criticidad de activos

| Factor | Peso | Rango de puntuación | Descripción |
|--------|------|---------------------|-------------|
| Impacto en función de negocio | 25 % | 1–5 | Qué tan crítico es el proceso de negocio respaldado. |
| Sensibilidad de datos | 25 % | 1–5 | Tipo y sensibilidad de los datos procesados o almacenados. |
| Alcance regulatorio | 15 % | 1–5 | Requisitos regulatorios (PCI, HIPAA, SOX). |
| Exposición de red | 15 % | 1–5 | Expuesto a Internet frente a solo interno. |
| Capacidad de recuperación | 10 % | 1–5 | Requisitos RTO/RPO y capacidad de recuperación ante desastres. |
| Población de usuarios | 10 % | 1–5 | Número de usuarios o clientes afectados. |

### Definiciones de niveles de criticidad

| Nivel | Rango de puntuación | Etiqueta | Modificador de SLA | Ejemplos |
|-------|---------------------|----------|--------------------|----------|
| 1 | 4.5–5.0 | Joyas de la corona | -50 % SLA | Controladores de dominio, sistemas de pago, ERP. |
| 2 | 3.5–4.4 | Alto valor | -25 % SLA | Servidores de correo, sistemas de RR. HH., CI/CD. |
| 3 | 2.5–3.4 | Estándar | SLA base | Aplicaciones internas, servidores de archivos. |
| 4 | 1.5–2.4 | Bajo impacto | +25 % SLA | Entornos de prueba, impresoras. |
| 5 | 1.0–1.4 | Mínimo | +50 % SLA | Equipos en desmantelamiento, laboratorios aislados. |

### Puntuación de sensibilidad de datos

| Puntuación | Clasificación | Ejemplos |
|------------|---------------|----------|
| 5 | Restringido/Secreto | PII, PHI, datos de tarjetas de pago, secretos comerciales. |
| 4 | Confidencial | Informes financieros, registros de RR. HH., código fuente. |
| 3 | Interno | Documentos internos, políticas, archivos de proyecto. |
| 2 | Semipúblico | Materiales de marketing, borradores de comunicados de prensa. |
| 1 | Público | Contenido publicado, APIs públicas. |

## Flujo de trabajo

### Paso 1: Definir los criterios de puntuación

```python
class AssetCriticalityScorer:
    """Multi-factor asset criticality scoring engine."""

    WEIGHTS = {
        "business_function": 0.25,
        "data_sensitivity": 0.25,
        "regulatory_scope": 0.15,
        "network_exposure": 0.15,
        "recoverability": 0.10,
        "user_population": 0.10,
    }

    TIER_THRESHOLDS = [
        (4.5, 1, "Crown Jewels", -0.50),
        (3.5, 2, "High Value", -0.25),
        (2.5, 3, "Standard", 0.00),
        (1.5, 4, "Low Impact", 0.25),
        (1.0, 5, "Minimal", 0.50),
    ]

    def score_asset(self, asset):
        """Calculate criticality score for an asset."""
        weighted_score = sum(
            asset.get(factor, 3) * weight
            for factor, weight in self.WEIGHTS.items()
        )
        score = round(weighted_score, 2)

        for threshold, tier, label, sla_mod in self.TIER_THRESHOLDS:
            if score >= threshold:
                return {
                    "score": score,
                    "tier": tier,
                    "label": label,
                    "sla_modifier": sla_mod,
                }
        return {"score": score, "tier": 5, "label": "Minimal", "sla_modifier": 0.50}

    def adjust_vuln_sla(self, base_sla_days, asset_tier_data):
        """Adjust vulnerability SLA based on asset criticality."""
        modifier = asset_tier_data["sla_modifier"]
        adjusted = int(base_sla_days * (1 + modifier))
        return max(1, adjusted)  # Minimum 1 day SLA
```

### Paso 2: Integrar con la priorización de vulnerabilidades

```python
def apply_criticality_to_vulns(vulns_df, asset_scores):
    """Enrich vulnerability data with asset criticality context."""
    for idx, vuln in vulns_df.iterrows():
        asset_id = vuln.get("asset_id", "")
        asset_data = asset_scores.get(asset_id, {"tier": 3, "sla_modifier": 0})

        vulns_df.at[idx, "asset_tier"] = asset_data["tier"]
        vulns_df.at[idx, "asset_label"] = asset_data.get("label", "Standard")

        base_sla = get_base_sla(vuln["severity"])
        adjusted_sla = int(base_sla * (1 + asset_data["sla_modifier"]))
        vulns_df.at[idx, "adjusted_sla_days"] = max(1, adjusted_sla)

    return vulns_df
```

## Buenas prácticas

1. Involucre a las partes interesadas del negocio en la puntuación de criticidad; TI por sí sola no puede evaluar el impacto en el negocio.
2. Revise y actualice las puntuaciones de criticidad al menos trimestralmente o cuando los sistemas cambien de función.
3. Automatice la puntuación cuando sea posible mediante etiquetas CMDB y etiquetas de clasificación de datos.
4. Aplique los niveles de criticidad a los SLA de vulnerabilidades para lograr una remediación proporcional al riesgo.
5. Valide la puntuación frente a datos reales de impacto de incidentes para calibrar el modelo.
6. Comience con un modelo simple de 3 niveles antes de expandirse a 5 niveles.

## Errores comunes

- Clasificar todos los activos como "críticos", lo que anula el propósito de la clasificación por niveles.
- No actualizar las puntuaciones de criticidad cuando los sistemas se reutilizan o desmantelan.
- Utilizar únicamente factores técnicos sin contexto de negocio.
- Aplicar SLA uniformes independientemente de la importancia del activo.
- No documentar la metodología de puntuación para fines de auditoría y coherencia.

## Habilidades relacionadas

- `performing-cve-prioritization-with-kev-catalog`
- `building-vulnerability-aging-and-sla-tracking`
- `performing-business-impact-analysis`
- `implementing-asset-management-program`
