---
name: implementing-diamond-model-analysis
description: The Diamond Model of Intrusion Analysis provides a structured framework
  for analyzing cyber intrusions by examining four core features - Adversary, Capability,
  Infrastructure, and Victim. This skill covers implementing the Diamond Model programmatically
  to classify and correlate intrusion events, build activity threads, and generate
  pivot-ready intelligence.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- diamond-model
- intrusion-analysis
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
- T0816
---

# Implementing Diamond Model Análisis

## Descripción general

The Diamond Model of Intrusion Análisis provides a structured framework para analyzing cyber intrusions by examining four core features: Adversary, Capability, Infrastructure, y Victim. This skill covers implementing el Diamond Model programmatically to classify y correlate intrusion events, build activity threads linking related events, create activity-attack graphs, y generate pivot-ready intelligence desde intrusion data.


## Cuándo utilizarlo

- When deploying o configuring implementing diamond model analysis capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Python 3.9+ con `networkx`, `stix2`, `graphviz` libraries
- Understanding of el Diamond Model core y meta-features
- Acceso to threat intelligence data (MISP/OpenCTI events)
- Familiarity con MITRE ATT&CK para capability mapping

## Key Concepts

### Diamond Model Core Features
- **Adversary**: The threat actor o operator conducting el intrusion
- **Capability**: The tools, techniques, y malware used (maps to ATT&CK)
- **Infrastructure**: C2 servers, domains, email addresses, hosting providers
- **Victim**: Objetivo organization, system, person, o data asset

### Meta-Features
- **Timestamp**: When el event occurred
- **Phase**: Kill chain stage (recon, delivery, exploitation, etc.)
- **Resultado**: Success, failure, o unknown
- **Direction**: Adversary-to-infrastructure, infrastructure-to-victim, etc.
- **Metodología**: Social engineering, technical exploit, insider threat
- **Resources**: Financial, human, technical resources required

### Activity Threads y Groups
- **Activity Thread**: Sequence of Diamond events desde a single adversary operation
- **Activity Group**: Cluster of threads attributed to el same adversary

## Workflow

### Step 1: Define Diamond Event Datos Structure

```python
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
import json
import uuid

@dataclass
class DiamondEvent:
    adversary: str = ""
    capability: str = ""
    infrastructure: str = ""
    victim: str = ""
    timestamp: str = ""
    phase: str = ""
    result: str = ""
    direction: str = ""
    methodology: str = ""
    confidence: int = 0
    notes: str = ""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    mitre_techniques: list = field(default_factory=list)
    iocs: list = field(default_factory=list)

    def to_dict(self):
        return {
            "event_id": self.event_id,
            "adversary": self.adversary,
            "capability": self.capability,
            "infrastructure": self.infrastructure,
            "victim": self.victim,
            "timestamp": self.timestamp,
            "phase": self.phase,
            "result": self.result,
            "direction": self.direction,
            "methodology": self.methodology,
            "confidence": self.confidence,
            "mitre_techniques": self.mitre_techniques,
            "iocs": self.iocs,
            "notes": self.notes,
        }
```

### Step 2: Build Activity Thread desde Events

```python
import networkx as nx

class DiamondAnalysis:
    def __init__(self):
        self.events = []
        self.graph = nx.DiGraph()

    def add_event(self, event: DiamondEvent):
        self.events.append(event)
        self.graph.add_node(event.event_id, **event.to_dict())

    def build_activity_thread(self):
        """Link events chronologically into activity threads."""
        sorted_events = sorted(self.events, key=lambda e: e.timestamp)
        for i in range(len(sorted_events) - 1):
            self.graph.add_edge(
                sorted_events[i].event_id,
                sorted_events[i + 1].event_id,
                relationship="followed_by",
            )

    def find_pivots(self):
        """Find pivot points where events share infrastructure or capabilities."""
        pivots = {"infrastructure": {}, "capability": {}, "adversary": {}}

        for event in self.events:
            if event.infrastructure:
                pivots["infrastructure"].setdefault(event.infrastructure, []).append(event.event_id)
            if event.capability:
                pivots["capability"].setdefault(event.capability, []).append(event.event_id)
            if event.adversary:
                pivots["adversary"].setdefault(event.adversary, []).append(event.event_id)

        return {
            k: {pk: pv for pk, pv in v.items() if len(pv) > 1}
            for k, v in pivots.items()
        }

    def generate_report(self):
        return {
            "total_events": len(self.events),
            "unique_adversaries": len(set(e.adversary for e in self.events if e.adversary)),
            "unique_victims": len(set(e.victim for e in self.events if e.victim)),
            "unique_infrastructure": len(set(e.infrastructure for e in self.events if e.infrastructure)),
            "pivots": self.find_pivots(),
            "events": [e.to_dict() for e in self.events],
        }
```

## Validación Criteria

- Diamond events capture all four core features con meta-features
- Activity threads link related events chronologically
- Pivot analysis identifies shared infrastructure y capabilities across events
- Graph visualization renders el activity-attack graph correctly
- Events map to MITRE ATT&CK techniques para capability classification

## Referencias

- [Diamond Model Paper](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [STIX 2.1 Campaign Object](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
