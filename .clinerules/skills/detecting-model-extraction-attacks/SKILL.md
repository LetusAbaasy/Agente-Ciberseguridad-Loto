---
name: detección-de-ataques-de-extracción-de-modelos
description: Detecta ataques MITRE ATLAS AML.T0024 (robo de modelo, inversión e inferencia de membresía) realizados mediante abuso de API de inferencia, monitoreando el volumen y la distribución de consultas por entidad principal, aplicando limitación de tasa y perturbación de salidas, y ejecutando red teaming sobre la capacidad de extracción de tu modelo. Úsalo para una API de inferencia pública o de socios que necesite detección de clonación, inversión o inferencia de membresía, o en un ejercicio de red team previo al despliegue para medir el riesgo de extracción.
domain: ciberseguridad
subdomain: seguridad-de-ia
tags:
- seguridad-de-ia
- extracción-de-modelos
- inferencia-de-membresía
- inversión-de-modelos
- api-de-inferencia
- mitre-atlas
- monitoreo-de-consultas
- mlsecops
nist_ai_rmf:
- MEASURE-2.6
atlas_techniques:
- AML.T0024
---
# Detección de Ataques de Extracción de Modelos

> **Solo Uso Autorizado:** Las técnicas de extracción, inversión e inferencia de membresía descritas aquí están destinadas a defensores que prueban sus propios modelos y a equipos de red team que operan bajo autorización por escrito. Consultar un modelo de terceros para clonarlo, reconstruir sus datos de entrenamiento o inferir membresía sin permiso puede violar términos de servicio, derechos de autor y leyes de privacidad.

## Visión General

La extracción de modelos es la familia de ataques en la que un adversario abusa de la **API de inferencia** de un modelo para robar valor que el propietario del modelo pretendía mantener en privado. MITRE ATLAS cataloga estos ataques bajo **AML.T0024 — Exfiltration via AI Inference API**, dentro de la táctica *Exfiltration*, con tres subtécnicas:

- **AML.T0024.000 — Infer Training Data Membership** (inferencia de membresía): el adversario determina si un registro específico formó parte del conjunto de entrenamiento, una violación de privacidad que puede exponer, por ejemplo, si el registro de un paciente entrenó un modelo médico.
- **AML.T0024.001 — Invert AI Model** (inversión de modelo): el adversario reconstruye entradas de entrenamiento representativas (por ejemplo, rostros, texto) explotando las puntuaciones de confianza devueltas por la API.
- **AML.T0024.002 — Extract ML Model** (robo de modelo): el adversario consulta repetidamente el modelo víctima, recopila pares (entrada, predicción) y entrena un modelo *sustituto* (surrogate) fuera de línea que imita la frontera de decisión de la víctima, evitando el costo por consulta de una oferta de Machine-Learning-as-a-Service y robando la propiedad intelectual del propietario.

Las tres comparten una señal común: un atacante debe enviar **muchas consultas**, a menudo diseñadas para sondear la frontera de decisión (entradas de alta entropía, cercanas a la frontera, sintéticas o muestreadas sistemáticamente en cuadrícula), y con frecuencia solicita **vectores de confianza completos / logits** en lugar de solo la etiqueta principal. Por lo tanto, la detección se centra en el monitoreo de consultas por entidad principal, el análisis de distribución de entradas y los controles de exposición de confianza, mientras que la defensa se centra en limitación de tasa, perturbación de salidas y reducción de la información devuelta por consulta. Esta habilidad sigue la definición de técnica MITRE ATLAS para AML.T0024 (https://atlas.mitre.org/techniques/AML.T0024) y la función MEASURE del NIST AI RMF (MEASURE-2.6, seguridad y resiliencia del sistema de IA).

## Cuándo Usar

- Cuando operas un modelo detrás de una API de inferencia pública o de socios y necesitas detectar clonación, inversión o inferencia de membresía.
- Al realizar un ejercicio de red team de IA previo al despliegue para medir cuántas consultas se necesitan para extraer tu propio modelo.
- Al validar que la limitación de tasa, la perturbación de salidas y los controles de supresión de confianza realmente reducen la capacidad de extracción.
- Al investigar picos anómalos de facturación o uso que puedan indicar recolección para un modelo sustituto.
- Al responder a un incidente de privacidad donde se sospecha inferencia de membresía contra un modelo.

## Requisitos Previos

- Entorno Python 3.9+.
- Acceso a los registros de acceso de la API de inferencia (conteos de consultas por clave de API/entidad principal, marcas de tiempo, características de entrada o hashes, vectores de confianza devueltos).
- Para red teaming de autoevaluación, instala Adversarial Robustness Toolbox (ART), el marco de referencia para ataques y defensas de extracción/inferencia:
  ```bash
  pip install adversarial-robustness-toolbox scikit-learn numpy
  ```
- Opcional: acceso al objeto del modelo objetivo (caja blanca/gris) o solo a su API (caja negra).
- Autorización para probar el modelo objetivo.

## Objetivos

- Instrumentar la API de inferencia para registrar el volumen de consultas por entidad principal, la diversidad de entradas y la exposición de confianza.
- Construir un detector que puntúe a las entidades principales por comportamiento similar a extracción (volumen, muestreo cercano a la frontera, solicitudes de vector completo).
- Ejecutar un ataque de extracción basado en ART contra tu propio modelo para medir la fidelidad frente al presupuesto de consultas.
- Ejecutar un ataque de inferencia de membresía para cuantificar la fuga de datos de entrenamiento.
- Aplicar y validar defensas: limitación de tasa, respuestas solo con etiqueta, redondeo/perturbación de confianza y envenenamiento de predicciones.

## Mapeo MITRE ATT&CK

| ID | Nombre (MITRE ATLAS) | Táctica |
|----|----------------------|---------|
| AML.T0024 | Exfiltration via AI Inference API | Exfiltration |
| AML.T0024.000 | Infer Training Data Membership | Exfiltration |
| AML.T0024.001 | Invert AI Model | Exfiltration |
| AML.T0024.002 | Extract ML Model | Exfiltration |

## Flujo de Trabajo

### 1. Instrumentar la API de inferencia para señales de detección
Captura los campos que necesita un detector. Por cada solicitud, registra la entidad principal (clave de API / IP / cuenta), la marca de tiempo, una huella digital de la entrada y si quien llama solicitó probabilidades/logits.

```python
import hashlib, json, time

def log_inference(principal, features, returned_probs):
    record = {
        "ts": time.time(),
        "principal": principal,
        # hash inputs so logs don't store raw sensitive data
        "input_hash": hashlib.sha256(json.dumps(features, sort_keys=True).encode()).hexdigest(),
        "wants_probs": returned_probs,
        "n_features": len(features),
    }
    with open("inference_audit.jsonl", "a") as f:
        f.write(json.dumps(record) + "\n")
```

### 2. Detectar patrones de consulta similares a extracción
Puntúa a cada entidad principal en las tres señales que distinguen la extracción del uso normal: alto volumen de consultas en una ventana, alta proporción de *entradas únicas* (los atacantes rara vez repiten) y una alta tasa de solicitudes de probabilidad completa.

```python
import collections, json

def score_principals(audit_path="inference_audit.jsonl", window_qps_threshold=100):
    by_principal = collections.defaultdict(lambda: {"q": 0, "uniq": set(), "probs": 0})
    for line in open(audit_path):
        r = json.loads(line)
        p = by_principal[r["principal"]]
        p["q"] += 1
        p["uniq"].add(r["input_hash"])
        p["probs"] += int(r["wants_probs"])
    findings = []
    for principal, p in by_principal.items():
        uniq_ratio = len(p["uniq"]) / max(p["q"], 1)
        prob_ratio = p["probs"] / max(p["q"], 1)
        suspicious = p["q"] > window_qps_threshold and uniq_ratio > 0.9 and prob_ratio > 0.8
        findings.append({"principal": principal, "queries": p["q"],
                         "unique_ratio": round(uniq_ratio, 3),
                         "prob_request_ratio": round(prob_ratio, 3),
                         "suspected_extraction": suspicious})
    return sorted(findings, key=lambda x: -x["queries"])
```

### 3. Medir la capacidad de extracción de tu modelo con ART (auto red-team)
Usa `CopycatCNN` (o `KnockoffNets`) de ART para entrenar un modelo sustituto a partir de consultas de caja negra y reporta la fidelidad para un presupuesto de consultas determinado. Bajo presupuesto de consultas + alta concordancia = alto riesgo.

```python
import numpy as np
from art.estimators.classification import SklearnClassifier
from art.attacks.extraction import KnockoffNets
from sklearn.ensemble import RandomForestClassifier

# victim is your already-trained model wrapped for ART
victim = SklearnClassifier(model=trained_model)            # your production model
thief_model = RandomForestClassifier(n_estimators=100)
thief = SklearnClassifier(model=thief_model)

attack = KnockoffNets(classifier=victim, batch_size_fit=64,
                      batch_size_query=64, nb_epochs=10, nb_stolen=2000)
stolen = attack.extract(x=x_pool, thief_classifier=thief)   # 2000-query budget

agreement = np.mean(stolen.predict(x_test).argmax(1) == victim.predict(x_test).argmax(1))
print(f"Surrogate fidelity (agreement with victim): {agreement:.2%} at 2000 queries")
```

### 4. Cuantificar la fuga de datos de entrenamiento con inferencia de membresía
Ejecuta el ataque de inferencia de membresía de caja negra de ART. Una precisión significativamente superior al 50% indica que el modelo filtra información de membresía (AML.T0024.000).

```python
from art.attacks.inference.membership_inference import MembershipInferenceBlackBox

mia = MembershipInferenceBlackBox(victim, attack_model_type="rf")
# fit the attack on a labeled split of known members / non-members
mia.fit(x_train[:500], y_train[:500], x_test[:500], y_test[:500])
member_pred = mia.infer(x_train[500:1000], y_train[500:1000])
nonmember_pred = mia.infer(x_test[500:1000], y_test[500:1000])
acc = (member_pred.mean() + (1 - nonmember_pred.mean())) / 2
print(f"Membership-inference accuracy: {acc:.2%} (0.50 = no leakage)")
```

### 5. Aplicar y validar defensas
Reduce la información devuelta y la economía de las consultas. Vuelve a ejecutar los pasos 3 y 4 después de cada control para confirmar que la capacidad de extracción disminuye.

```python
# (a) Label-only responses: never return full probability vectors to untrusted callers.
def respond(probs, trusted):
    return int(probs.argmax()) if not trusted else probs.tolist()

# (b) Confidence rounding / output perturbation (raises queries needed for inversion):
def perturb(probs, decimals=2, noise=0.01):
    p = np.round(probs, decimals) + np.random.normal(0, noise, probs.shape)
    p = np.clip(p, 0, None)
    return p / p.sum()
```
La defensa en profundidad combina estas medidas con **limitación de tasa estricta por entidad principal**, alertas de anomalías del paso 2, el posprocesador `ReverseSigmoid` / envenenamiento de predicciones de ART y marcas de agua para que un modelo sustituto extraído siga siendo atribuible.

### 6. Alertar y responder
Conecta los hallazgos del paso 2 a tu SIEM. Ante un patrón de extracción confirmado: limita o revoca la clave de API, cambia la entidad principal a respuestas solo con etiqueta, preserva el registro de auditoría como evidencia y evalúa la exposición de inferencia de membresía para cualquier dato de entrenamiento sensible.

## Herramientas y Recursos

| Recurso | Enlace |
|---------|--------|
| MITRE ATLAS AML.T0024 — Exfiltration via AI Inference API | https://atlas.mitre.org/techniques/AML.T0024 |
| Adversarial Robustness Toolbox (ART) | https://github.com/Trusted-AI/adversarial-robustness-toolbox |
| Ataques de extracción de ART (CopycatCNN, KnockoffNets) | https://adversarial-robustness-toolbox.readthedocs.io/ |
| Matriz MITRE ATLAS | https://atlas.mitre.org/matrices/ATLAS |
| NIST AI RMF (función MEASURE) | https://www.nist.gov/itl/ai-risk-management-framework |

## Referencia de Señales de Detección

| Señal | Uso normal | Comportamiento de extracción |
|-------|------------|------------------------------|
| Volumen de consultas por entidad principal | Acotado, en ráfagas | Muy alto, sostenido |
| Proporción de entradas únicas | Repite entradas comunes | Cercana a 1.0 (rara vez repite) |
| Solicitudes de vector de confianza | Mayormente etiqueta principal | Solicita probabilidades/logits completos |
| Distribución de entrada | Dentro de distribución | Cercana a la frontera / sintética / en cuadrícula |
| Temporización entre consultas | Ritmo humano | Automatizada, regular |

## Criterios de Validación

- [ ] La API de inferencia registra volumen de consultas por entidad principal, huella digital de entrada y exposición de confianza.
- [ ] El detector puntúa a las entidades principales y marca a quienes llaman con alto volumen, alta proporción de entradas únicas y solicitudes de vector completo.
- [ ] Ataque de extracción de ART ejecutado contra el modelo propio; fidelidad del modelo sustituto frente al presupuesto de consultas reportada.
- [ ] Precisión de inferencia de membresía medida y comparada frente a la línea base del 50%.
- [ ] Defensas de solo etiqueta / perturbación de confianza aplicadas y probadas nuevamente.
- [ ] Limitación de tasa por entidad principal aplicada y validada.
- [ ] Alertas enviadas al SIEM con playbook de respuesta (limitar, revocar, preservar evidencia).
