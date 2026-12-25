---
name: realizacion-gestion-ciclo-vida-indicadores
description: Rastrea los IOC a lo largo de las fases de descubrimiento, enriquecimiento/validación
  (VirusTotal, Shodan, DNS pasivo), despliegue en listas de observación de SIEM/IDS,
  monitoreo de tasa de aciertos y falsos positivos, decaimiento de puntuación de confianza
  y expiración automatizada utilizando MISP/OpenCTI y STIX. Úsalo al construir o mantener
  un proceso de ciclo de vida de indicadores de inteligencia de amenazas, retirar IOC
  obsoletos o reducir la fatiga de los analistas causada por indicadores de baja calidad.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- inteligencia-de-amenazas
- cti
- ioc
- mitre-attack
- stix
- ciclo-de-vida-indicadores
- gestion-de-ioc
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
# Realización de Gestión del Ciclo de Vida de Indicadores

## Descripción General

La gestión del ciclo de vida de indicadores rastrea los IOC desde el descubrimiento inicial hasta la validación, el enriquecimiento, el despliegue, el monitoreo y su eventual retiro. Esta habilidad cubre la implementación de procesos sistemáticos para la evaluación de la calidad de los IOC, políticas de envejecimiento, decaimiento de puntuación de confianza, seguimiento de falsos positivos, monitoreo de tasa de aciertos y expiración automatizada para mantener una base de datos de indicadores procesable y de alta calidad que minimice la fatiga del analista y maximice la eficacia de detección.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen la gestión del ciclo de vida de indicadores
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Python 3.9+ con las bibliotecas `pymisp`, `requests` y `stix2`
- Instancia de MISP u OpenCTI para almacenamiento de indicadores
- SIEM con capacidades de listas de observación de IOC (Splunk, Elastic)
- Comprensión de tipos de IOC, puntuación de confianza y clasificaciones TLP

## Conceptos Clave

### Fases del Ciclo de Vida de Indicadores
1. **Descubrimiento**: El IOC se identifica por primera vez a partir de inteligencia de amenazas, análisis de malware o respuesta a incidentes
2. **Validación**: El IOC se verifica contra fuentes de enriquecimiento (VirusTotal, Shodan)
3. **Enriquecimiento**: Se agrega contexto adicional (WHOIS, DNS pasivo, atribución de actor de amenazas)
4. **Despliegue**: El IOC se envía a los sistemas de detección (SIEM, IDS, firewall)
5. **Monitoreo**: Seguimiento de tasas de aciertos, tasas de falsos positivos y eficacia de detección
6. **Revisión**: Evaluación periódica de la relevancia y precisión del IOC
7. **Retiro**: El IOC caduca o se elimina según la política de envejecimiento

### Decaimiento de Confianza
La confianza en un indicador disminuye con el tiempo a medida que los adversarios rotan su infraestructura. Una función de decaimiento basada en el tiempo reduce automáticamente las puntuaciones de confianza, garantizando que los indicadores antiguos no generen alertas excesivas. Vida media típica: direcciones IP (30 días), dominios (90 días), hashes de archivos (365 días).

### Métricas de Calidad
- **Tasa de Aciertos (*Hit Rate*)**: Porcentaje de IOC desplegados que generan alertas verdaderas positivas
- **Tasa de Falsos Positivos**: Porcentaje de alertas de IOC que son benignas
- **Cobertura**: Porcentaje de técnicas de amenaza conocidas con cobertura de IOC
- **Frescura**: Antigüedad promedio de los indicadores activos en la base de datos

## Flujo de Trabajo

### Paso 1: Implementar la Máquina de Estados del Ciclo de Vida de IOC

```python
from datetime import datetime, timedelta
from enum import Enum

class IOCState(Enum):
    DISCOVERED = "discovered"
    VALIDATED = "validated"
    ENRICHED = "enriched"
    DEPLOYED = "deployed"
    MONITORING = "monitoring"
    UNDER_REVIEW = "under_review"
    RETIRED = "retired"

class IOCLifecycle:
    def __init__(self, ioc_type, value, source, initial_confidence=50):
        self.ioc_type = ioc_type
        self.value = value
        self.source = source
        self.confidence = initial_confidence
        self.state = IOCState.DISCOVERED
        self.created = datetime.utcnow()
        self.last_updated = datetime.utcnow()
        self.last_seen = None
        self.hit_count = 0
        self.false_positive_count = 0
        self.history = [{"state": "discovered", "timestamp": self.created.isoformat()}]

    def transition(self, new_state: IOCState, reason=""):
        self.state = new_state
        self.last_updated = datetime.utcnow()
        self.history.append({
            "state": new_state.value,
            "timestamp": self.last_updated.isoformat(),
            "reason": reason,
        })

    def apply_decay(self):
        """Apply confidence decay based on IOC type half-life."""
        half_lives = {"ip": 30, "domain": 90, "hash": 365, "url": 60}
        half_life = half_lives.get(self.ioc_type, 90)
        age_days = (datetime.utcnow() - self.created).days
        decay_factor = 0.5 ** (age_days / half_life)
        self.confidence = max(0, int(self.confidence * decay_factor))

    def record_hit(self, is_true_positive=True):
        self.hit_count += 1
        self.last_seen = datetime.utcnow()
        if not is_true_positive:
            self.false_positive_count += 1
            if self.false_positive_count > 3:
                self.transition(IOCState.UNDER_REVIEW, "Excessive false positives")

    def should_retire(self):
        max_ages = {"ip": 90, "domain": 180, "hash": 730, "url": 120}
        max_age = max_ages.get(self.ioc_type, 180)
        age_days = (datetime.utcnow() - self.created).days
        return age_days > max_age and self.hit_count == 0
```

## Criterios de Validación

- La máquina de estados del ciclo de vida de IOC realiza transiciones correctamente entre fases
- El decaimiento de confianza reduce las puntuaciones según la vida media del tipo de IOC
- El seguimiento de la tasa de aciertos y falsos positivos funciona correctamente
- La política de envejecimiento marca automáticamente los indicadores para revisión/retiro
- El panel de métricas de calidad muestra la salud de la base de datos de IOC

## Referencias

- [MISP Indicator Lifecycle](https://www.misp-project.org/)
- [STIX Indicator Valid From/Until](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [IOC Quality Framework](https://www.first.org/)
