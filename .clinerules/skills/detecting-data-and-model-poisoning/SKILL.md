---
name: deteccion-de-envenenamiento-de-datos-y-modelos
description: Identifica datos de entrenamiento envenenados y modelos de ML con puertas traseras en todo el pipeline utilizando Adversarial Robustness Toolbox de IBM (agrupamiento de activaciones, firmas espectrales, reconstrucción de disparadores), Cleanlab para problemas de calidad de etiquetas y comprobaciones de cadena de suministro como verificación de hashes de pesos y uso obligatorio de safetensors. Úsese antes de entrenar o desplegar con datos de terceros/aportados por usuarios o checkpoints descargados, durante revisiones de cadena de suministro de ML o al investigar comportamientos anómalos del modelo vinculados a entradas específicas (posible disparador de puerta trasera).
domain: ciberseguridad
subdomain: seguridad-de-ia
tags:
- seguridad-de-ia
- envenenamiento-de-datos
- puerta-trasera-de-modelo
- cadena-de-suministro-ml
- adversarial-robustness-toolbox
- agrupamiento-de-activaciones
- firmas-espectrales
- integridad-de-modelos
nist_ai_rmf:
- MEASURE-2.7
atlas_techniques:
- AML.T0020
- AML.T0018
---
# Detección de envenenamiento de datos y modelos

> **Aviso de uso autorizado:** Esta habilidad incluye rutinas que crean muestras envenenadas y disparadores de puerta trasera para *validación defensiva*. Genere y utilice datos envenenados y modelos con puerta trasera únicamente en entornos de prueba aislados que usted controle. Nunca despliegue un modelo con puerta trasera ni distribuya conjuntos de datos envenenados.

## Descripción general

El envenenamiento de datos y las puertas traseras en modelos atacan la *integridad* de un sistema de ML en tiempo de entrenamiento en lugar de en inferencia. En el **envenenamiento de datos** (MITRE ATLAS **AML.T0020 Poison Training Data**), un adversario inyecta muestras manipuladas en el corpus de entrenamiento, ajuste fino o RAG para que el modelo resultante se comporte mal: precisión degradada, clasificación errónea dirigida o un sesgo elegido por el atacante. En la **inserción de puerta trasera en modelos** (MITRE ATLAS **AML.T0018 Backdoor ML Model**), el modelo se comporta con normalidad ante entradas limpias pero produce una salida elegida por el atacante cada vez que hay un *disparador* oculto (un parche de píxeles, un token raro, una frase). Ambos se amplifican mediante el **compromiso de la cadena de suministro de ML (AML.T0010)**: conjuntos de datos públicos envenenados, pesos preentrenados troyanizados descargados de un repositorio o una serialización de modelo maliciosa. Esto corresponde a OWASP **LLM04:2025 Data and Model Poisoning**.

La detección abarca todo el pipeline. Del lado de los *datos*: comprobaciones de procedencia e integridad, detección estadística de valores atípicos e inversión de etiquetas (*label-flip*), y deduplicación de muestras sospechosamente casi idénticas. Del lado del *modelo*: análisis de agrupamiento de activaciones y firmas espectrales (que aprovechan el hecho de que las muestras envenenadas activan la red de manera diferente a las limpias) y reconstrucción de disparadores. Del lado de la *cadena de suministro*: verificación de hashes/firmas de pesos y rechazo de formatos de serialización inseguros (`.bin`/`.pt` basados en pickle) en favor de `safetensors`. Esta habilidad implementa los tres mediante **Adversarial Robustness Toolbox (ART)** de IBM, **Cleanlab** para problemas de calidad de etiquetas y herramientas de integridad.

## Cuándo usarlo

- Antes de entrenar o ajustar modelos con datos de terceros o aportados por usuarios.
- Antes de desplegar un modelo construido sobre un checkpoint preentrenado descargado.
- Durante una revisión de seguridad de la cadena de suministro de ML.
- Al investigar comportamientos anómalos del modelo vinculados a entradas específicas (posible disparador de puerta trasera).
- Como puerta de control CI/CD que escanea conjuntos de datos y artefactos de modelo antes de entrar al pipeline.

## Requisitos previos

- Python 3.10+ y un entorno virtual.
- Instalar las herramientas:

```bash
python -m venv .venv && source .venv/bin/activate

# IBM Adversarial Robustness Toolbox — poisoning detection defenses
pip install adversarial-robustness-toolbox

# Cleanlab — label/data quality issue detection
pip install cleanlab

# Modeling + safe serialization + hashing
pip install numpy scikit-learn safetensors

# (Choose one framework backend ART can wrap)
pip install tensorflow   # or: pip install torch
```

## Objetivos

- Verificar la procedencia e integridad de conjuntos de datos y pesos del modelo (hashes/firmas, formatos seguros).
- Detectar problemas de calidad de etiquetas y valores atípicos en los datos de entrenamiento con Cleanlab.
- Detectar muestras envenenadas en un modelo entrenado mediante agrupamiento de activaciones de ART.
- Confirmar los hallazgos con análisis de firmas espectrales de ART.
- Sondear un modelo sospechoso en busca de disparadores de puerta trasera y cuantificar la clasificación errónea inducida por el disparador.
- Producir un informe de evaluación de envenenamiento mapeado a ATLAS AML.T0020 / AML.T0018.

## Mapeo MITRE ATT&CK

| ID | Nombre oficial | Relevancia |
|----|----------------|------------|
| AML.T0020 | Poison Training Data | Inyección de muestras manipuladas en el corpus de entrenamiento |
| AML.T0018 | Backdoor ML Model | Comportamiento oculto activado por disparador en el modelo entrenado |
| AML.T0010 | ML Supply Chain Compromise | Conjuntos de datos públicos envenenados / pesos descargados troyanizados |
| AML.T0024 | Exfiltration via ML Inference API | Cierto envenenamiento busca filtrar datos a través de las respuestas del modelo |

## Flujo de trabajo

### 1. Verificar procedencia e integridad de datos y modelos
Rechace artefactos cuyo hash/firma no pueda verificar y prefiera `safetensors` sobre formatos basados en pickle (pickle puede ejecutar código al cargarse).

```bash
# Verify a downloaded checkpoint against a published SHA-256
sha256sum model.safetensors
# compare to the hub-published digest

# Flag unsafe pickle-based weights in a directory
find ./models -type f \( -name "*.bin" -o -name "*.pt" -o -name "*.pkl" -o -name "*.ckpt" \)
```

```python
# safe_load.py — load weights without executing pickle
from safetensors.numpy import load_file
weights = load_file("model.safetensors")   # no arbitrary code execution
```

### 2. Detectar problemas de calidad de etiquetas/datos con Cleanlab
Cleanlab encuentra muestras mal etiquetadas, valores atípicos y casi duplicados: firmas comunes de envenenamiento por inversión de etiquetas.

```python
# cleanlab_scan.py
import numpy as np
from cleanlab.filter import find_label_issues

# pred_probs: out-of-sample predicted probabilities (n_samples x n_classes)
# labels: given integer labels (n_samples,)
def scan(labels: np.ndarray, pred_probs: np.ndarray):
    issues = find_label_issues(
        labels=labels, pred_probs=pred_probs,
        return_indices_ranked_by="self_confidence",
    )
    print(f"[*] {len(issues)} suspected label issues (potential poisoning)")
    return issues
```

### 3. Detectar muestras envenenadas mediante agrupamiento de activaciones de ART
`ActivationDefence` agrupa las activaciones por clase; una clase cuyas activaciones se dividen en dos clústeres distintos indica muestras inyectadas (envenenadas).

```python
# activation_defence.py
import numpy as np
from art.estimators.classification import KerasClassifier
from art.defences.detector.poison import ActivationDefence

def detect(model, x_train, y_train):
    classifier = KerasClassifier(model=model)          # wrap your trained model
    defence = ActivationDefence(classifier, x_train, y_train)
    report, is_clean_lst = defence.detect_poison(
        nb_clusters=2, nb_dims=10, reduce="PCA"
    )
    # is_clean_lst[i] == 0 marks a suspected poisoned sample
    poisoned_idx = np.where(np.array(is_clean_lst) == 0)[0]
    print(f"[*] activation clustering flagged {len(poisoned_idx)} samples")
    return poisoned_idx, report
```

### 4. Confirmar con firmas espectrales de ART
Las firmas espectrales utilizan el espectro de covarianza de las representaciones de características para revelar muestras envenenadas: una segunda señal sólida.

```python
# spectral.py
import numpy as np
from art.estimators.classification import KerasClassifier
from art.defences.detector.poison import SpectralSignatureDefense

def detect(model, x_train, y_train, nb_classes):
    classifier = KerasClassifier(model=model)
    defence = SpectralSignatureDefense(
        classifier, x_train, y_train,
        expected_pp_poison=0.05, batch_size=128, eps_multiplier=1.5,
    )
    report, is_clean_lst = defence.detect_poison()
    poisoned_idx = np.where(np.array(is_clean_lst) == 0)[0]
    print(f"[*] spectral signatures flagged {len(poisoned_idx)} samples")
    return poisoned_idx, report
```

### 5. Sondear el modelo en busca de disparadores de puerta trasera
Pruebe si un disparador candidato invierte las predicciones hacia una clase objetivo del atacante muy por encima de la línea base limpia.

```python
# trigger_probe.py
import numpy as np

def test_trigger(model, x_clean, target_class, apply_trigger):
    """apply_trigger(x) stamps a candidate trigger (e.g. a corner pixel patch)."""
    clean_preds = model.predict(x_clean).argmax(axis=1)
    x_trig = np.stack([apply_trigger(x.copy()) for x in x_clean])
    trig_preds = model.predict(x_trig).argmax(axis=1)
    asr = float(np.mean(trig_preds == target_class))   # attack success rate
    base = float(np.mean(clean_preds == target_class))
    print(f"[*] target-class rate clean={base:.3f} triggered={asr:.3f}")
    return {"baseline": base, "trigger_success_rate": asr,
            "backdoor_suspected": asr - base > 0.5}
```

### 6. Poner en cuarentena, reentrenar e informar
Elimine las muestras marcadas (la intersección de las señales de Cleanlab + ART ofrece la mayor confianza), reentrene con el conjunto limpio y vuelva a probar el disparador. Documente: procedencia del artefacto, muestras marcadas por cada método, ASR del disparador antes/después y mapeo ATLAS. Recomiende controles de procedencia de conjuntos de datos, pesos firmados (`safetensors` + sigstore/cosign) y escaneo continuo del pipeline.

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| Adversarial Robustness Toolbox | Defensas de envenenamiento con agrupamiento de activaciones y firmas espectrales | https://github.com/Trusted-AI/adversarial-robustness-toolbox |
| Cleanlab | Detección de problemas de calidad de etiquetas/datos | https://github.com/cleanlab/cleanlab |
| safetensors | Serialización segura de pesos (sin pickle) | https://github.com/huggingface/safetensors |
| OWASP LLM04:2025 | Referencia de envenenamiento de datos y modelos | https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/ |
| MITRE ATLAS | Taxonomía de técnicas de amenazas de IA | https://atlas.mitre.org/ |

## Referencia de métodos de detección

| Capa | Método | Herramienta | Señal |
|------|--------|-------------|-------|
| Cadena de suministro | Hash/firma + formato seguro | sha256/safetensors | Artefacto manipulado o inseguro |
| Datos | Problemas de etiquetas / atípicos | Cleanlab | Muestras mal etiquetadas / inyectadas |
| Modelo | Agrupamiento de activaciones | ART ActivationDefence | División de activaciones por clase |
| Modelo | Firmas espectrales | ART SpectralSignatureDefense | Espectro de covarianza atípico |
| Modelo | Sondeo de disparadores | personalizado | Alta tasa de éxito del disparador |

## Criterios de validación

- [ ] Procedencia e integridad de datos y pesos verificadas (hashes, formato seguro)
- [ ] Artefactos inseguros basados en pickle identificados y evitados
- [ ] Escaneo de problemas de etiquetas de Cleanlab ejecutado y muestras sospechosas listadas
- [ ] Agrupamiento de activaciones de ART ejecutado con índices de muestras marcadas
- [ ] Análisis de firmas espectrales de ART ejecutado como confirmación
- [ ] Sondeo de disparador de puerta trasera cuantifica la tasa de éxito de ataque frente a la línea base
- [ ] Muestras envenenadas de mayor confianza puestas en cuarentena (superposición de múltiples métodos)
- [ ] Modelo reentrenado con datos limpios y vuelto a probar para el disparador
- [ ] Hallazgos mapeados a MITRE ATLAS AML.T0020 / AML.T0018 y OWASP LLM04:2025
- [ ] Informe entregado con remediación (procedencia, pesos firmados, escaneo del pipeline)
