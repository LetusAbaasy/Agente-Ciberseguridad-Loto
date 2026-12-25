---
name: deteccion-de-anomalias-en-sistemas-de-control-industrial
description: Despliega detección de anomalías para entornos OT/ICS utilizando aprendizaje automático sobre líneas base de red OT, modelos de proceso basados en física y análisis de tráfico Modbus/DNP3/OPC UA para marcar desviaciones, dispositivos no autorizados y discrepancias frente a datos del historiador. Úsala para monitoreo continuo OT, establecimiento de líneas base de sondeo SCADA determinístico o investigación de alertas de Nozomi Guardian/Dragos que requieran análisis de protocolo más profundo.
domain: ciberseguridad
subdomain: seguridad-ot-ics
tags:
- seguridad-ot
- ics
- scada
- control-industrial
- iec62443
- deteccion-de-anomalias
- aprendizaje-automatico
atlas_techniques:
- AML.T0043
- AML.T0018
nist_ai_rmf:
- MEASURE-2.7
- MEASURE-2.5
- MAP-5.1
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-05
- GV.OC-02
mitre_attack:
- T0836
- T0831
- T0832
- T0814
- T0801
---

# Detección de Anomalías en Sistemas de Control Industrial

## Cuándo Usar

- Al desplegar monitoreo continuo para entornos OT que carecen de detección de intrusiones
- Al construir detección basada en comportamiento para complementar IDS basados en firmas en redes OT
- Al establecer líneas base para comunicaciones SCADA determinísticas con el fin de detectar desviaciones
- Al integrar detección de anomalías con aprendizaje automático en plataformas de monitoreo de seguridad OT
- Al investigar alertas de Nozomi Guardian o Dragos Platform que requieran un análisis más profundo

**No usar** para detección basada en firmas de exploits conocidos (ver detecting-attacks-on-scada-systems), para detección de anomalías en redes TI sin protocolos OT ni como reemplazo de sistemas de seguridad de procesos (SIS).

## Prerrequisitos

- Sensores pasivos de monitoreo de red en puertos SPAN/TAP de red OT
- Mínimo 2 a 4 semanas de captura de tráfico de línea base durante operaciones normales
- Python 3.9+ con scikit-learn, numpy y pandas para entrenamiento de modelos de ML
- Acceso al historiador de procesos para datos de correlación de procesos físicos
- Comprensión de patrones operativos normales, incluidos cambios de turno, procesos por lotes y ventanas de mantenimiento

## Flujo de Trabajo

### Paso 1: Construir Modelo de Línea Base Multidimensional

Captura y modela el comportamiento determinístico de las comunicaciones ICS a través de múltiples dimensiones: temporización, comportamiento de protocolo y topología de red.

```python
#!/usr/bin/env python3
"""ICS Anomaly Detection System.

Builds multi-dimensional baselines from OT network traffic and
detects anomalies using statistical and machine learning methods.
Designed for deterministic SCADA communication patterns.
"""

import json
import sys
import time
import warnings
from collections import defaultdict
from datetime import datetime, timedelta
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")


@dataclass
class CommunicationProfile:
    """Profile for a single master-slave communication pair."""
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    avg_interval_ms: float = 0.0
    std_interval_ms: float = 0.0
    avg_payload_size: float = 0.0
    function_codes: dict = field(default_factory=dict)
    packets_per_minute: float = 0.0
    first_seen: str = ""
    last_seen: str = ""


class ICSAnomalyDetector:
    """Multi-dimensional anomaly detection for ICS environments."""

    def __init__(self):
        self.profiles = {}
        self.topology_baseline = set()
        self.timing_model = None
        self.isolation_forest = None
        self.scaler = StandardScaler()
        self.anomalies = []
        self.training_data = []

    def build_baseline_from_pcap(self, pcap_data):
        """Build baselines from parsed pcap data (list of flow records)."""
        print("[*] Building ICS communication baselines...")

        for flow in pcap_data:
            key = f"{flow['src']}->{flow['dst']}:{flow['port']}"

            if key not in self.profiles:
                self.profiles[key] = CommunicationProfile(
                    src_ip=flow["src"],
                    dst_ip=flow["dst"],
                    protocol=flow.get("protocol", "TCP"),
                    port=flow["port"],
                    first_seen=flow.get("timestamp", ""),
                )

            profile = self.profiles[key]
            profile.last_seen = flow.get("timestamp", "")

            # Track function codes for industrial protocols
            fc = flow.get("function_code")
            if fc is not None:
                profile.function_codes[fc] = profile.function_codes.get(fc, 0) + 1

            # Add to topology baseline
            self.topology_baseline.add((flow["src"], flow["dst"], flow["port"]))

        # Calculate interval statistics
        self._calculate_timing_stats(pcap_data)

        print(f"  Communication pairs: {len(self.profiles)}")
        print(f"  Topology entries: {len(self.topology_baseline)}")

    def _calculate_timing_stats(self, flows):
        """Calculate packet timing statistics per communication pair."""
        timestamps = defaultdict(list)
        for flow in flows:
            key = f"{flow['src']}->{flow['dst']}:{flow['port']}"
            ts = flow.get("timestamp_epoch")
            if ts:
                timestamps[key].append(ts)

        for key, ts_list in timestamps.items():
            if key in self.profiles and len(ts_list) > 1:
                ts_sorted = sorted(ts_list)
                intervals = [
                    (ts_sorted[i+1] - ts_sorted[i]) * 1000
                    for i in range(len(ts_sorted) - 1)
                ]
                self.profiles[key].avg_interval_ms = np.mean(intervals)
                self.profiles[key].std_interval_ms = np.std(intervals)
                duration_min = (ts_sorted[-1] - ts_sorted[0]) / 60
                if duration_min > 0:
                    self.profiles[key].packets_per_minute = len(ts_list) / duration_min

    def train_isolation_forest(self, features_df):
        """Train Isolation Forest model on feature vectors from baseline traffic."""
        print("[*] Training Isolation Forest model...")

        feature_cols = [
            "interval_ms", "payload_size", "packets_per_window",
            "unique_func_codes", "new_connection_flag",
        ]

        available_cols = [c for c in feature_cols if c in features_df.columns]
        X = features_df[available_cols].fillna(0).values

        X_scaled = self.scaler.fit_transform(X)

        self.isolation_forest = IsolationForest(
            n_estimators=200,
            contamination=0.01,  # Expect 1% anomaly rate in baseline
            random_state=42,
            n_jobs=-1,
        )
        self.isolation_forest.fit(X_scaled)

        scores = self.isolation_forest.decision_function(X_scaled)
        print(f"  Model trained on {len(X)} samples")
        print(f"  Anomaly score range: [{scores.min():.4f}, {scores.max():.4f}]")
        print(f"  Threshold: {np.percentile(scores, 1):.4f}")

    def detect_topology_anomaly(self, src_ip, dst_ip, port):
        """Detect new/unauthorized communication pairs."""
        if (src_ip, dst_ip, port) not in self.topology_baseline:
            return {
                "type": "NEW_COMMUNICATION_PAIR",
                "severity": "high",
                "detail": f"New connection: {src_ip} -> {dst_ip}:{port} not in baseline",
                "recommendation": "Verify if this is an authorized new device or configuration change",
            }
        return None

    def detect_timing_anomaly(self, src_ip, dst_ip, port, interval_ms):
        """Detect polling interval deviations."""
        key = f"{src_ip}->{dst_ip}:{port}"
        profile = self.profiles.get(key)

        if profile and profile.std_interval_ms > 0:
            z_score = abs(interval_ms - profile.avg_interval_ms) / profile.std_interval_ms
            if z_score > 4.0:
                return {
                    "type": "TIMING_ANOMALY",
                    "severity": "medium",
                    "detail": (
                        f"Interval {interval_ms:.1f}ms deviates from baseline "
                        f"{profile.avg_interval_ms:.1f}ms (z-score: {z_score:.1f})"
                    ),
                    "recommendation": "Check for network congestion, device malfunction, or MITM attack",
                }
        return None

    def detect_function_code_anomaly(self, src_ip, dst_ip, port, func_code):
        """Detect unauthorized Modbus/DNP3 function codes."""
        key = f"{src_ip}->{dst_ip}:{port}"
        profile = self.profiles.get(key)

        if profile and func_code not in profile.function_codes:
            severity = "critical" if func_code in {5, 6, 15, 16, 8} else "high"
            return {
                "type": "UNAUTHORIZED_FUNCTION_CODE",
                "severity": severity,
                "detail": (
                    f"Function code {func_code} from {src_ip} to {dst_ip}:{port} "
                    f"not in baseline. Allowed: {list(profile.function_codes.keys())}"
                ),
                "recommendation": "Investigate source - possible command injection attack",
            }
        return None

    def analyze_flow(self, flow):
        """Analyze a single network flow against all detection models."""
        results = []

        # Topology check
        topo = self.detect_topology_anomaly(flow["src"], flow["dst"], flow["port"])
        if topo:
            results.append(topo)

        # Timing check
        if "interval_ms" in flow:
            timing = self.detect_timing_anomaly(
                flow["src"], flow["dst"], flow["port"], flow["interval_ms"])
            if timing:
                results.append(timing)

        # Function code check
        if "function_code" in flow:
            fc = self.detect_function_code_anomaly(
                flow["src"], flow["dst"], flow["port"], flow["function_code"])
            if fc:
                results.append(fc)

        self.anomalies.extend(results)
        return results

    def generate_report(self):
        """Generate anomaly detection report."""
        print(f"\n{'='*60}")
        print(f"ICS ANOMALY DETECTION REPORT")
        print(f"{'='*60}")
        print(f"Baseline Profiles: {len(self.profiles)}")
        print(f"Anomalies Detected: {len(self.anomalies)}")

        severity_counts = defaultdict(int)
        for a in self.anomalies:
            severity_counts[a["severity"]] += 1

        for sev in ["critical", "high", "medium", "low"]:
            if severity_counts[sev]:
                print(f"  {sev.upper()}: {severity_counts[sev]}")

        for a in self.anomalies[:20]:
            print(f"\n  [{a['severity'].upper()}] {a['type']}")
            print(f"    {a['detail']}")


if __name__ == "__main__":
    print("ICS Anomaly Detection System")
    print("Load baseline data and call analyze_flow() for real-time detection")
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Tráfico Determinístico | Las redes ICS exhiben patrones de comunicación altamente predecibles donde el mismo maestro sondea a los mismos esclavos a intervalos fijos con códigos de función idénticos |
| Isolation Forest | Algoritmo de aprendizaje automático no supervisado que aísla anomalías particionando aleatoriamente el espacio de características, eficaz para tráfico OT con bajas tasas de anomalía |
| Intervalo de Sondeo | Tiempo entre solicitudes consecutivas del maestro SCADA a un dispositivo esclavo, típicamente fijo y configurable (100ms a 10s) |
| Lista Blanca de Códigos de Función | Conjunto de operaciones de protocolo industrial permitidas para cada par de comunicación, aplicado por reglas de detección de anomalías |
| Línea Base de Topología | Mapa completo de todas las rutas autorizadas de comunicación dispositivo a dispositivo en la red OT |
| Detección Basada en Física | Uso de modelos de procesos físicos (termodinámica, dinámica de fluidos) para detectar ataques que manipulan el proceso mientras falsifican datos de sensores |

## Herramientas y Sistemas

- **Nozomi Networks Guardian**: Detección de anomalías OT con aprendizaje de línea base impulsado por IA y análisis de protocolos industriales
- **Dragos Platform**: Detección de amenazas mediante analítica de comportamiento e inteligencia de amenazas específica para entornos ICS
- **Scikit-learn**: Biblioteca de ML en Python con Isolation Forest, One-Class SVM y Local Outlier Factor para detección de anomalías
- **Zeek con plugins OT**: Monitor de seguridad de red con analizadores de protocolo Modbus, DNP3 y BACnet para construcción de líneas base

## Formato de Salida

```
ICS Anomaly Detection Report
==============================
Detection Period: YYYY-MM-DD to YYYY-MM-DD
Baseline Size: [N] communication profiles

ANOMALIES DETECTED: [N]
  Critical: [N]  High: [N]  Medium: [N]  Low: [N]

[SEVERITY] ANOMALY_TYPE
  Source: [IP] -> Target: [IP]:[Port]
  Detail: [Description of deviation from baseline]
  Baseline: [Expected behavior]
  Observed: [Actual behavior]
```
