---
name: implementing-cisa-zero-trust-maturity-model
description: Evalúa, analiza brechas e implementa progresivamente el Modelo de Madurez
  Zero Trust (ZTMM) v2.0 de CISA en sus cinco pilares (Identidad, Dispositivos, Redes,
  Aplicaciones y Cargas de Trabajo, Datos) y tres capacidades transversales (Visibilidad/Analítica,
  Automatización/Orquestación, Gobernanza), desde la madurez Tradicional hasta Óptima.
  Usar para evaluaciones ZTMM federales/empresariales, hojas de ruta por fases o mapeo
  de controles con NIST SP 800-207 y EO 14028.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zero-trust
- cisa
- maturity-model
- federal-compliance
- governance
- nist-800-207
- identity
- devices
- networks
- applications
- data-security
nist_ai_rmf:
- GOVERN-1.1
- GOVERN-1.7
- MAP-1.1
- GOVERN-4.2
- MAP-2.3
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
---

# Implementar el Modelo de Madurez Zero Trust de CISA

## Descripción General

El Modelo de Madurez Zero Trust (ZTMM) Versión 2.0 de CISA, publicado en abril de 2023, proporciona a agencias federales y organizaciones una hoja de ruta estructurada para adoptar una arquitectura Zero Trust. El modelo define cinco pilares principales —Identidad, Dispositivos, Redes, Aplicaciones y Cargas de Trabajo, y Datos— cada uno progresando a través de cuatro etapas de madurez: Tradicional, Inicial, Avanzada y Óptima. Tres capacidades transversales (Visibilidad y Analítica, Automatización y Orquestación, y Gobernanza) abarcan todos los pilares. Esta habilidad cubre evaluación, análisis de brechas e implementación progresiva en todos los pilares y niveles de madurez.


## Cuándo Usar

- Al desplegar o configurar capacidades del modelo de madurez Zero Trust de CISA en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con la arquitectura Zero Trust NIST SP 800-207
- Comprensión de mandatos federales de ciberseguridad (EO 14028, OMB M-22-09)
- Acceso al inventario de activos de TI organizacional y documentación de arquitectura de red
- Conocimiento de fundamentos de gestión de identidad y acceso (IAM)
- Comprensión de conceptos de segmentación y microsegmentación de red

## Cinco Pilares del ZTMM de CISA

### Pilar 1: Identidad

La identidad se refiere a los atributos que describen de forma única a un usuario o entidad de la agencia, incluidas entidades no humanas (NPE) como cuentas de servicio e identidades de máquina.

**Etapa Tradicional:**
- Autenticación basada en contraseñas
- Validación de identidad limitada
- Aprovisionamiento y desaprovisionamiento manual

**Etapa Inicial:**
- MFA desplegado para usuarios privilegiados
- Gobernanza de identidad iniciada
- Gestión básica del ciclo de vida de identidades

**Etapa Avanzada:**
- MFA resistente al phishing para todos los usuarios (FIDO2/WebAuthn)
- Validación continua de identidad
- Aprovisionamiento automatizado vinculado a sistemas de RR. HH.
- Detección y respuesta ante amenazas de identidad (ITDR)

**Etapa Óptima:**
- Verificación de identidad continua y en tiempo real
- Autenticación sin contraseñas en todos los sistemas
- Detección de anomalías impulsada por IA para comportamientos de identidad
- Integración completa de señales de identidad en decisiones de acceso

### Pilar 2: Dispositivos

Los dispositivos incluyen cualquier activo de hardware, software o firmware que se conecte a una red: servidores, portátiles, teléfonos móviles, dispositivos IoT y equipos de red.

**Etapa Tradicional:**
- Inventario limitado de dispositivos
- Protección básica de endpoints (antivirus)
- Sin verificaciones de cumplimiento de dispositivos

**Etapa Inicial:**
- Inventario integral de dispositivos
- Despliegue de Detección y Respuesta en Endpoints (EDR)
- Verificaciones básicas de salud del dispositivo antes del acceso a la red

**Etapa Avanzada:**
- Evaluación de postura del dispositivo en tiempo real
- Aplicación automatizada de cumplimiento
- Certificados de dispositivo para identidad de máquina
- Escaneo de vulnerabilidades integrado en decisiones de acceso

**Etapa Óptima:**
- Puntuación continua de confianza del dispositivo
- Remediación automatizada de dispositivos no conformes
- Gestión completa del ciclo de vida de dispositivos integrada con políticas Zero Trust
- Verificación de integridad de firmware

### Pilar 3: Redes

Las redes abarcan todos los medios de comunicación, incluidas redes internas, inalámbricas e internet.

**Etapa Tradicional:**
- Seguridad basada en perímetro (firewalls, VPN)
- Redes internas planas
- Inspección mínima de tráfico este-oeste

**Etapa Inicial:**
- Segmentación inicial de red
- DNS y tráfico interno cifrados
- Monitoreo y registro básico de red

**Etapa Avanzada:**
- Microsegmentación de activos críticos
- Redes definidas por software (SDN) para aplicación dinámica de políticas
- Cifrado TLS completo para todas las comunicaciones internas
- Detección y Respuesta de Red (NDR)

**Etapa Óptima:**
- Red totalmente definida por software e impulsada por políticas
- Cero zonas de confianza implícita
- Detección de anomalías de red impulsada por IA
- Respuesta automatizada ante amenazas integrada con controles de red

### Pilar 4: Aplicaciones y Cargas de Trabajo

Las aplicaciones y cargas de trabajo incluyen sistemas, programas y servicios de la agencia que se ejecutan en las instalaciones, en dispositivos móviles y en entornos en la nube.

**Etapa Tradicional:**
- Aplicaciones protegidas por perímetro
- Parcheo manual de vulnerabilidades
- Registro limitado a nivel de aplicación

**Etapa Inicial:**
- Controles de acceso a nivel de aplicación
- Firewalls de Aplicaciones Web (WAF)
- Escaneo regular de vulnerabilidades
- Inventario de aplicaciones establecido

**Etapa Avanzada:**
- Integración continua de pruebas de seguridad (SAST/DAST)
- Microsegmentación consciente de la aplicación
- Pasarelas de seguridad de API
- Patrones de infraestructura inmutable

**Etapa Óptima:**
- Autoprotección de aplicaciones en tiempo de ejecución (RASP)
- Orquestación automatizada de seguridad de aplicaciones
- Integración completa en pipelines DevSecOps
- Cero privilegios permanentes para el acceso a aplicaciones

### Pilar 5: Datos

Los datos abarcan toda la información estructurada y no estructurada, en reposo, en tránsito y en uso.

**Etapa Tradicional:**
- Cifrado básico para datos en reposo
- Clasificación limitada de datos
- Sin prevención de pérdida de datos

**Etapa Inicial:**
- Esquema de clasificación de datos implementado
- Políticas DLP para datos sensibles
- Cifrado para datos en tránsito (TLS 1.2+)
- Inventario básico de datos

**Etapa Avanzada:**
- Clasificación automatizada de datos
- Controles granulares de acceso a datos
- Monitoreo de actividad de datos
- Gestión de derechos para documentos sensibles

**Etapa Óptima:**
- Analítica de flujos de datos en tiempo real
- Clasificación y protección de datos impulsadas por IA
- Respuesta automatizada ante intentos de exfiltración de datos
- Gobernanza completa del ciclo de vida de datos con principios Zero Trust

## Capacidades Transversales

### Visibilidad y Analítica

```
Maturity Progression:
Traditional -> Manual log review, limited SIEM
Initial     -> Centralized logging, basic SIEM correlation
Advanced    -> UEBA, automated threat detection, data lake analytics
Optimal     -> AI/ML-driven continuous monitoring, predictive analytics
```

### Automatización y Orquestación

```
Maturity Progression:
Traditional -> Manual incident response, ad-hoc scripts
Initial     -> Basic SOAR playbooks, automated alerting
Advanced    -> Integrated SOAR with multi-pillar orchestration
Optimal     -> Fully autonomous response, self-healing infrastructure
```

### Gobernanza

```
Maturity Progression:
Traditional -> Ad-hoc policies, manual compliance checks
Initial     -> Documented zero trust strategy, basic policy framework
Advanced    -> Policy-as-code, continuous compliance monitoring
Optimal     -> Dynamic policy engine, real-time governance decisions
```

## Proceso de Implementación

### Fase 1: Evaluación y Línea Base

1. **Inventariar todos los activos** en los cinco pilares
2. **Mapear las capacidades actuales** a las etapas de madurez ZTMM
3. **Realizar análisis de brechas** entre los estados actual y objetivo
4. **Identificar mejoras rápidas** que pasen de la etapa Tradicional a la Inicial
5. **Documentar dependencias** entre pilares

```python
# Example: CISA ZTMM Maturity Assessment Scoring
class ZTMMAssessment:
    PILLARS = ['Identity', 'Devices', 'Networks', 'Applications', 'Data']
    STAGES = ['Traditional', 'Initial', 'Advanced', 'Optimal']
    CROSS_CUTTING = ['Visibility_Analytics', 'Automation_Orchestration', 'Governance']

    def __init__(self):
        self.scores = {}

    def assess_pillar(self, pillar, capabilities):
        """
        Assess a pillar against ZTMM criteria.
        capabilities: dict of capability_name -> maturity_stage
        """
        stage_values = {stage: i for i, stage in enumerate(self.STAGES)}
        scores = [stage_values.get(stage, 0) for stage in capabilities.values()]
        avg_score = sum(scores) / len(scores) if scores else 0

        overall_stage = self.STAGES[int(avg_score)]
        self.scores[pillar] = {
            'capabilities': capabilities,
            'average_score': avg_score,
            'overall_stage': overall_stage
        }
        return self.scores[pillar]

    def generate_roadmap(self):
        """Generate prioritized improvement roadmap."""
        roadmap = []
        for pillar, data in self.scores.items():
            for capability, stage in data['capabilities'].items():
                stage_idx = self.STAGES.index(stage)
                if stage_idx < 3:  # Not yet Optimal
                    next_stage = self.STAGES[stage_idx + 1]
                    roadmap.append({
                        'pillar': pillar,
                        'capability': capability,
                        'current': stage,
                        'target': next_stage,
                        'priority': 3 - stage_idx  # Higher priority for lower maturity
                    })
        return sorted(roadmap, key=lambda x: x['priority'], reverse=True)
```

### Fase 2: Base de Identidad

1. Desplegar MFA resistente al phishing (FIDO2/WebAuthn)
2. Implementar gobernanza y administración de identidades (IGA)
3. Establecer verificación continua de identidad
4. Integrar proveedores de identidad con todas las aplicaciones
5. Desplegar detección y respuesta ante amenazas de identidad

### Fase 3: Confianza de Dispositivos

1. Completar inventario de activos con descubrimiento automatizado
2. Desplegar EDR en todos los endpoints
3. Implementar verificación de cumplimiento de dispositivos
4. Establecer infraestructura de certificados de dispositivos
5. Crear mecanismo de puntuación de confianza de dispositivos

### Fase 4: Transformación de Red

1. Implementar estrategia de segmentación de red
2. Desplegar microsegmentación para activos críticos
3. Habilitar DNS cifrado (DoH/DoT)
4. Aplicar TLS 1.3 para todas las comunicaciones internas
5. Desplegar capacidades NDR

### Fase 5: Seguridad de Aplicaciones

1. Implementar controles de acceso a nivel de aplicación
2. Desplegar WAF y pasarelas de seguridad de API
3. Integrar pruebas de seguridad en pipelines CI/CD
4. Establecer inventario y clasificación de aplicaciones
5. Implementar protección en tiempo de ejecución

### Fase 6: Protección de Datos

1. Implementar marco de clasificación de datos
2. Desplegar DLP en endpoints y red
3. Habilitar monitoreo de actividad de datos
4. Implementar gestión de derechos
5. Establecer gobernanza del ciclo de vida de datos

## Mapeo de Cumplimiento

| Pilar ZTMM de CISA | Requisito OMB M-22-09 | Sección NIST 800-207 |
|---|---|---|
| Identidad | MFA para personal de la agencia | 3.1.1 |
| Dispositivos | EDR para endpoints federales | 3.1.2 |
| Redes | Cifrar tráfico DNS | 3.1.3 |
| Aplicaciones | Pruebas de seguridad de aplicaciones | 3.1.4 |
| Datos | Categorización de datos | 3.1.5 |

## Métricas y KPIs

- **Pilar de Identidad**: Porcentaje de usuarios con MFA resistente al phishing
- **Pilar de Dispositivos**: Porcentaje de dispositivos con evaluación de postura en tiempo real
- **Pilar de Red**: Porcentaje de segmentos de red microsegmentados
- **Pilar de Aplicaciones**: Porcentaje de aplicaciones con controles de acceso Zero Trust
- **Pilar de Datos**: Porcentaje de datos sensibles clasificados y protegidos
- **General**: Etapa ZTMM alcanzada por pilar (objetivo: mínimo Avanzada)

## Referencias

- [CISA Zero Trust Maturity Model v2.0](https://www.cisa.gov/zero-trust-maturity-model)
- [CISA ZTMM v2.0 PDF](https://www.cisa.gov/sites/default/files/2023-04/zero_trust_maturity_model_v2_508.pdf)
- [NIST SP 800-207 Zero Trust Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [OMB Memorandum M-22-09](https://www.whitehouse.gov/wp-content/uploads/2022/01/M-22-09.pdf)
- [NSA Zero Trust Pillars Guidance](https://media.defense.gov/2024/Apr/09/2003434442/-1/-1/0/CSI_DATA_PILLAR_ZT.PDF)
- [Microsoft Guidance for CISA ZTMM](https://www.microsoft.com/en-us/security/blog/2024/12/19/new-microsoft-guidance-for-the-cisa-zero-trust-maturity-model/)
