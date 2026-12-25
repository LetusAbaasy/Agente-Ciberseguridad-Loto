---
name: analyzing-campaign-attribution-evidence
description: Evaluar sistemáticamente la evidencia cibernética para atribuir una operación a un actor de amenaza, utilizando el modelo Diamond y el Análisis de Hipótesis Competitivas (ACH) para ponderar superposiciones de infraestructura, coherencia TTP, similitud de código malicioso y artefactos de sincronización o lenguaje en evaluaciones de atribución con peso de confianza. Utilizar cuando una investigación de incidentes requiera un nivel defensible de confianza en la atribución.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- attribution
- campaign-analysis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1587.001
- T1583.001
- T1588.002
- T1071.001
---
# Análisis de evidencia de atribución de campaña

## Descripción general

El análisis de atribución de campaña implica evaluar sistemáticamente la evidencia para determinar qué actor o grupo de amenazas es responsable de una operación cibernética. Esta habilidad cubre la recopilación y ponderación de indicadores de atribución utilizando el modelo Diamond y ACH (análisis de hipótesis competitivas), el análisis de superposiciones de infraestructura, la coherencia de TTP, las similitudes de códigos de malware, los patrones de sincronización operativa y los artefactos de lenguaje para crear evaluaciones de atribución ponderadas por confianza.

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieren analizar evidencia de atribución de campaña
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9+ con bibliotecas ` attackcti `, ` stix2 `, ` networkx `
- Acceso a plataformas de inteligencia de amenazas (MISP, OpenCTI)
- Comprensión del modelo de diamante de análisis de intrusión.
- Familiaridad con los perfiles de grupos de amenazas MITRE ATT&CK
- Conocimiento de técnicas de análisis de malware y seguimiento de infraestructura.

## Conceptos clave

### Categorías de evidencia de atribución
1. **Superposición de infraestructura**: servidores C2 compartidos, dominios, rangos de IP y proveedores de hosting
2. **Consistencia TTP**: combinación de técnicas y subtécnicas de ATT&CK en todas las campañas.
3. **Similitud de código de malware**: bases de código compartidas, compiladores, rutas PDB, rutinas de cifrado
4. **Patrones operativos**: sincronización (horas de trabajo, zonas horarias), patrones de focalización, ritmo operativo
5. **Artefactos del idioma**: cadenas incrustadas, nombres de variables, mensajes de error en idiomas específicos
6. **Victimología**: coherencia entre el sector objetivo, la geografía y el perfil organizacional

### Niveles de confianza
- **Alta confianza**: múltiples categorías de evidencia independientes convergen en el mismo actor
- **Confianza moderada**: varias categorías de evidencia coinciden, persiste cierta ambigüedad
- **Confianza baja**: evidencia limitada, posibles señales falsas o herramientas compartidas

### Análisis de hipótesis en competencia (ACH)
Método analítico estructurado que evalúa la evidencia frente a múltiples hipótesis en competencia. Cada pieza de evidencia se califica como consistente, inconsistente o neutral con respecto a cada hipótesis. Se favorece la hipótesis con la evidencia menos inconsistente.

## Flujo de trabajo

### Paso 1: recopilar pruebas de atribución

```python
from stix2 import MemoryStore, Filter
from collections import defaultdict

class AttributionAnalyzer:
    def __init__(self):
        self.evidence = []
        self.hypotheses = {}

    def add_evidence(self, category, description, value, confidence):
        self.evidence.append({
            "category": category,
            "description": description,
            "value": value,
            "confidence": confidence,
            "timestamp": None,
        })

    def add_hypothesis(self, actor_name, actor_id=""):
        self.hypotheses[actor_name] = {
            "actor_id": actor_id,
            "consistent_evidence": [],
            "inconsistent_evidence": [],
            "neutral_evidence": [],
            "score": 0,
        }

    def evaluate_evidence(self, evidence_idx, actor_name, assessment):
        """Assess evidence against a hypothesis: consistent/inconsistent/neutral."""
        if assessment == "consistent":
            self.hypotheses[actor_name]["consistent_evidence"].append(evidence_idx)
            self.hypotheses[actor_name]["score"] += self.evidence[evidence_idx]["confidence"]
        elif assessment == "inconsistent":
            self.hypotheses[actor_name]["inconsistent_evidence"].append(evidence_idx)
            self.hypotheses[actor_name]["score"] -= self.evidence[evidence_idx]["confidence"] * 2
        else:
            self.hypotheses[actor_name]["neutral_evidence"].append(evidence_idx)

    def rank_hypotheses(self):
        """Rank hypotheses by attribution score."""
        ranked = sorted(
            self.hypotheses.items(),
            key=lambda x: x[1]["score"],
            reverse=True,
        )
        return [
            {
                "actor": name,
                "score": data["score"],
                "consistent": len(data["consistent_evidence"]),
                "inconsistent": len(data["inconsistent_evidence"]),
                "confidence": self._score_to_confidence(data["score"]),
            }
            for name, data in ranked
        ]

    def _score_to_confidence(self, score):
        if score >= 80:
            return "HIGH"
        elif score >= 40:
            return "MODERATE"
        else:
            return "LOW"
```
### Paso 2: Análisis de superposición de infraestructura

```python
def analyze_infrastructure_overlap(campaign_a_infra, campaign_b_infra):
    """Compare infrastructure between two campaigns for attribution."""
    overlap = {
        "shared_ips": set(campaign_a_infra.get("ips", [])).intersection(
            campaign_b_infra.get("ips", [])
        ),
        "shared_domains": set(campaign_a_infra.get("domains", [])).intersection(
            campaign_b_infra.get("domains", [])
        ),
        "shared_asns": set(campaign_a_infra.get("asns", [])).intersection(
            campaign_b_infra.get("asns", [])
        ),
        "shared_registrars": set(campaign_a_infra.get("registrars", [])).intersection(
            campaign_b_infra.get("registrars", [])
        ),
    }

    overlap_score = 0
    if overlap["shared_ips"]:
        overlap_score += 30
    if overlap["shared_domains"]:
        overlap_score += 25
    if overlap["shared_asns"]:
        overlap_score += 15
    if overlap["shared_registrars"]:
        overlap_score += 10

    return {
        "overlap": {k: list(v) for k, v in overlap.items()},
        "overlap_score": overlap_score,
        "assessment": "STRONG" if overlap_score >= 40 else "MODERATE" if overlap_score >= 20 else "WEAK",
    }
```
### Paso 3: Comparación de TTP entre campañas

```python
from attackcti import attack_client

def compare_campaign_ttps(campaign_techniques, known_actor_techniques):
    """Compare campaign TTPs against known threat actor profiles."""
    campaign_set = set(campaign_techniques)
    actor_set = set(known_actor_techniques)

    common = campaign_set.intersection(actor_set)
    unique_campaign = campaign_set - actor_set
    unique_actor = actor_set - campaign_set

    jaccard = len(common) / len(campaign_set.union(actor_set)) if campaign_set.union(actor_set) else 0

    return {
        "common_techniques": sorted(common),
        "common_count": len(common),
        "unique_to_campaign": sorted(unique_campaign),
        "unique_to_actor": sorted(unique_actor),
        "jaccard_similarity": round(jaccard, 3),
        "overlap_percentage": round(len(common) / len(campaign_set) * 100, 1) if campaign_set else 0,
    }
```
### Paso 4: Generar informe de atribución

```python
def generate_attribution_report(analyzer):
    """Generate structured attribution assessment report."""
    rankings = analyzer.rank_hypotheses()

    report = {
        "assessment_date": "2026-02-23",
        "total_evidence_items": len(analyzer.evidence),
        "hypotheses_evaluated": len(analyzer.hypotheses),
        "rankings": rankings,
        "primary_attribution": rankings[0] if rankings else None,
        "evidence_summary": [
            {
                "index": i,
                "category": e["category"],
                "description": e["description"],
                "confidence": e["confidence"],
            }
            for i, e in enumerate(analyzer.evidence)
        ],
    }

    return report
```
## Criterios de validación

- La recopilación de pruebas cubre las seis categorías de atribución.
- La matriz ACH evalúa adecuadamente la evidencia frente a hipótesis competitivas.
- El análisis de superposición de infraestructura identifica indicadores compartidos
- La comparación TTP utiliza ID de técnica ATT&CK para mayor precisión
- Los niveles de confianza en la atribución están debidamente justificados.
- El informe incluye hipótesis alternativas y consideraciones de bandera falsa.

## Referencias

- [Diamond Model of Intrusion Analysis](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf)
- [MITRE ATT&CK Groups](https://attack.mitre.org/groups/)
- [Analysis of Competing Hypotheses](https://www.cia.gov/static/9a5f1162fd0932c29e985f0159f56c07/Tradecraft-Primer-apr09.pdf)
- [Threat Attribution Framework](https://www.mandiant.com/resources/reports)