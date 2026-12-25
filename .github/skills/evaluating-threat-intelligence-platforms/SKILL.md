---
name: evaluacion-de-plataformas-de-inteligencia-de-amenazas
description: 'Evalúa y selecciona productos de Plataforma de Inteligencia de Amenazas (TIP) basados
  en requisitos organizacionales incluyendo capacidad de integración de feeds, soporte STIX/TAXII,
  automatización de flujos de trabajo, interfaz de analista y costo total de propiedad. Úsalo
  al realizar una adquisición de TIP, migrar entre soluciones TIP o evaluar
  si la TIP actual cumple con los requisitos de madurez del programa. Se activa para solicitudes
  que involucren ThreatConnect, MISP, OpenCTI, Anomali, EclecticIQ o decisiones de adquisición
  de TIP.

  '
domain: ciberseguridad
subdomain: inteligencia-de-amenazas
tags:
- TIP
- ThreatConnect
- MISP
- OpenCTI
- Anomali
- EclecticIQ
- STIX-TAXII
- programa-CTI
- adquisicion
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
---
# Evaluación de Plataformas de Inteligencia de Amenazas

## Cuándo Usar

Usa esta habilidad cuando:
- Realices una RFP formal o evaluación de proveedores para una solución TIP
- Evalúes si la TIP actual (p. ej., MISP) necesita ser reemplazada o complementada a medida que escala el programa CTI
- Establezcas criterios de evaluación alineados a la madurez y presupuesto organizacional

**No uses** esta habilidad para evaluar la calidad de los feeds independientemente de la TIP — la evaluación de feeds es un flujo de trabajo separado enfocado en la calidad de los datos en lugar de las capacidades de la plataforma.

## Requisitos Previos

- Requisitos documentados del programa CTI: tamaño del equipo, fuentes de feeds, objetivos de integración y casos de uso
- Rango de presupuesto y cronograma de adquisición
- Personal técnico que administrará la plataforma (experiencia en Python/API para TIP de código abierto)
- Lista de integraciones actuales y planificadas (SIEM, SOAR, EDR, firewalls)

## Flujo de Trabajo

### Paso 1: Definir Criterios de Evaluación

Estructura los requisitos en categorías obligatorias (M) y deseadas (D):

**Funciones Principales de TIP**:
- M: Importación/exportación STIX 2.1 con servidor TAXII 2.1
- M: API REST para ingesta y exportación automatizada de IOC
- M: Deduplicación de indicadores y gestión de TTL
- M: Aplicación de clasificación TLP
- D: Integración nativa con MITRE ATT&CK y etiquetado de técnicas
- D: Visualización en grafo de relaciones entre indicadores
- D: Automatización de flujos de trabajo para triaje de analistas

**Integraciones**:
- M: Integración SIEM (Splunk, Sentinel, QRadar) mediante syslog, API o conector nativo
- M: Integración EDR para envío de IOC (CrowdStrike, Defender, SentinelOne)
- D: Integración SOAR (XSOAR, Splunk SOAR) para disparadores de playbooks
- D: Sistema de tickets (ServiceNow, Jira) para seguimiento de tareas de inteligencia

**Operacionales**:
- M: Control de acceso basado en roles con segregación de datos consciente de TLP
- M: Registro de auditoría para todas las acciones de los analistas
- D: Multitenancy para casos de uso MSSP

### Paso 2: Evaluar las Principales Opciones de TIP

**MISP (Código Abierto)**:
- Costo: Gratuito (solo costo de infraestructura autohospedada)
- Fortalezas: Mayor comunidad, 250+ módulos, amplio uso en ISAC, STIX 2.0 nativo
- Debilidades: Requiere administrador dedicado, visualización limitada, interfaz anticuada
- Mejor para: Equipos con presupuesto limitado y personal técnico; programas de intercambio gubernamental/ISAC

**OpenCTI (Código Abierto)**:
- Costo: Gratuito (autohospedado); SaaS de pago aprox. $3,000–$15,000/año
- Fortalezas: STIX 2.1 nativo, visualización en grafo, integración ATT&CK, API moderna
- Debilidades: Despliegue intensivo en recursos (requiere Elasticsearch, MinIO)
- Mejor para: Equipos que buscan código abierto con UX moderna; enfoque en integración SOC/CTI

**ThreatConnect (Comercial)**:
- Costo: $50,000–$500,000/año según escala
- Fortalezas: Ciclo de vida CTI de extremo a extremo, automatización de playbooks, marketplace TC Exchange, flujo de analista
- Debilidades: Alto costo; implementación compleja; mejor valor a mayor escala
- Mejor para: Programas CTI empresariales maduros; MSSP; integración red team/blue team

**Anomali ThreatStream (Comercial)**:
- Costo: $30,000–$200,000/año
- Fortalezas: Sólida agregación de feeds, integración nativa con Splunk, amplios conectores preconstruidos
- Debilidades: Visualización en grafo más débil que OpenCTI; actualización de interfaz rezagada
- Mejor para: Entornos centrados en Splunk; equipos que priorizan volumen de feeds sobre flujos de análisis

**EclecticIQ Platform (Comercial)**:
- Costo: $40,000–$300,000/año
- Fortalezas: STIX 2.1 nativo, mesa de trabajo colaborativa de inteligencia, sólida base de clientes europea
- Debilidades: Ecosistema de socios más pequeño que ThreatConnect
- Mejor para: Equipos con flujos de trabajo centrados en MITRE ATT&CK; organizaciones enfocadas en EMEA

### Paso 3: Realizar Prueba de Concepto (PoC)

Solicita una PoC de 30 días a los finalistas. Prueba:
1. Incorporación de feeds: ¿Se pueden ingerir tus 5 feeds principales en menos de 4 horas?
2. Integración SIEM: ¿Pueden enviarse IOC enriquecidos a tu SIEM en <5 minutos?
3. Mapeo ATT&CK: ¿Pueden los analistas etiquetar indicadores con técnicas ATT&CK eficientemente?
4. Generación de informes: ¿Puede la plataforma producir un boletín táctico de IOC con un clic?
5. Rendimiento de API: ¿Puede la API REST manejar 10,000 consultas de indicadores por día?

### Paso 4: Puntuar y Seleccionar

Usa una matriz de puntuación ponderada (pondera cada criterio según prioridad organizacional):
```
Criterion                 Weight   Vendor A   Vendor B
STIX 2.1 compliance       20%      95         85
SIEM integration          25%      90         70
ATT&CK mapping            15%      85         95
Cost (inverse)            20%      60         90
UI/analyst experience     10%      80         75
Vendor support quality    10%      85         80
TOTAL                     100%     82.0       81.5
```

### Paso 5: Planificación de Implementación e Incorporación

Planifica una implementación de 90 días:
- Semana 1–2: Despliegue de infraestructura (nube o local)
- Semana 3–4: Incorporación de feeds y ajuste de deduplicación
- Semana 5–6: Integración y pruebas de SIEM/SOAR
- Semana 7–8: Configuración de flujos de analistas y capacitación
- Semana 9–12: Validación operacional y puesta en marcha

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **TIP** | Plataforma de Inteligencia de Amenazas — software para recopilar, procesar, analizar y difundir inteligencia de amenazas cibernéticas |
| **Servidor TAXII** | Componente de una TIP que sirve paquetes STIX a los sistemas consumidores bajo solicitud |
| **TC Exchange** | Marketplace comercial de ThreatConnect para integraciones de feeds preconstruidas y conectores de aplicaciones |
| **Multitenancy** | Capacidad de una TIP para atender a múltiples unidades organizacionales o clientes con entornos de datos aislados |
| **Deduplicación** | Proceso de identificar y fusionar indicadores duplicados dentro de una TIP para reducir el ruido de los analistas |

## Herramientas y Sistemas

- **MISP**: TIP de código abierto usada por 6,000+ organizaciones; mayor integración con comunidades ISAC/gubernamentales
- **OpenCTI**: TIP moderna de código abierto con STIX 2.1 nativo y análisis basado en grafos
- **ThreatConnect**: TIP comercial empresarial con gestión de ciclo de vida e integración de playbooks SOAR
- **Anomali ThreatStream**: TIP comercial con sólida integración en el ecosistema Splunk
- **EclecticIQ**: TIP comercial con diseño de flujo de trabajo centrado en ATT&CK

## Errores Comunes

- **Seleccionar una TIP antes de definir requisitos**: La selección tecnológica previa a la definición de casos de uso conduce a desajustes costosos.
- **Subestimar la carga administrativa**: MISP y OpenCTI requieren tiempo de administración dedicado (mínimo 0.25 FTE); presupuesta en consecuencia.
- **Ignorar costos de migración de datos**: Mover inteligencia histórica de una TIP a otra es costoso y a menudo inviable para sistemas heredados.
- **No probar la integración SIEM en la PoC**: El valor de la TIP depende en gran medida de la calidad de la integración posterior; siempre prueba la conectividad SIEM/SOAR durante la evaluación.
