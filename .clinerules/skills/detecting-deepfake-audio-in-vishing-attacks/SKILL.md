---
name: deteccion-de-audio-deepfake-en-ataques-de-vishing
description: Detecta audio deepfake generado por IA utilizado en phishing de voz (vishing) extrayendo características espectrales (MFCC, centroide espectral, contraste espectral, tasa de cruce por cero) y clasificando muestras con modelos de aprendizaje automático, con soporte para análisis de audio por lotes, puntuación de confianza e informes forenses. Úsese para detección de voz deepfake, investigaciones de vishing, análisis de voz generada por IA, detección de clonación de voz o verificación de autenticidad de audio.
domain: ciberseguridad
subdomain: defensa-contra-ingenieria-social
tags:
- deteccion-deepfake
- vishing
- forense-de-audio
- MFCC
- analisis-espectral
- clonacion-de-voz
atlas_techniques:
- AML.T0088
- AML.T0043
- AML.T0018
- AML.T0052
nist_ai_rmf:
- MEASURE-2.7
- GOVERN-6.2
- MAP-5.2
- MEASURE-2.5
- MAP-5.1
d3fend_techniques:
- Sender Reputation Analysis
- Content Validation
- Message Analysis
- User Behavior Analysis
- Identifier Analysis
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
mitre_attack:
- T1078
- T1190
- T1059
- T1566
- T1598
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - stealth
  - monetization
  techniques:
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1031
    name: Impersonate Account Holder
    tactic: initial-access
    source: f3
  - id: F1040
    name: Phone Number Spoofing
    tactic: stealth
    source: f3
  - id: F1034
    name: Interactive Voice Response Mapping
    tactic: reconnaissance
    source: f3
  - id: F1025.003
    name: 'Electronic Funds Transfer: Wire Transfer'
    tactic: monetization
    source: f3
---

# Detección de audio deepfake en ataques de vishing

## Cuándo usarlo

- Una supuesta llamada de vishing utilizó la voz clonada con IA de un ejecutivo para autorizar una transferencia bancaria
- Operaciones de seguridad recibió un mensaje de voz que suena como el CEO pero el tono parece extraño
- Respuesta a incidentes necesita determinar si una llamada telefónica grabada contiene voz sintética
- La investigación de fraude requiere pruebas forenses de que el audio fue generado por IA
- Ejercicios de red team utilizan clonación de voz y el blue team necesita capacidad de detección

**No usar** para phishing basado en texto (correo electrónico/SMS); utilice en su lugar análisis de encabezados de correo o herramientas de detonación de URLs.

## Requisitos previos

- Python 3.9+ con `librosa`, `numpy`, `scikit-learn` y `scipy` instalados
- Muestras de audio en formato WAV, MP3 o FLAC (mono o estéreo, cualquier frecuencia de muestreo)
- Corpus de referencia de muestras de voz genuinas conocidas del individuo objetivo (opcional, pero mejora la precisión)
- FFmpeg instalado para la conversión de formatos de audio (dependencia de `librosa`)
- Mínimo 3 segundos de audio para una extracción fiable de características

## Flujo de trabajo

### Paso 1: Preprocesamiento de audio

Normalice y prepare las muestras de audio para la extracción de características:

```python
import librosa
import numpy as np

# Load audio, resample to 16kHz mono
y, sr = librosa.load("suspect_call.wav", sr=16000, mono=True)

# Trim silence from beginning and end
y_trimmed, _ = librosa.effects.trim(y, top_db=25)

# Normalize amplitude to [-1, 1]
y_norm = y_trimmed / np.max(np.abs(y_trimmed))
```

El preprocesamiento de audio garantiza una extracción consistente de características en diferentes condiciones de grabación, micrófonos y artefactos de códec.

### Paso 2: Extraer características espectrales

Extraiga el conjunto de características que distingue la voz real de la sintética:

**Coeficientes cepstrales en frecuencia Mel (MFCCs):**
```python
# Extract 20 MFCCs + delta and delta-delta
mfccs = librosa.feature.mfcc(y=y_norm, sr=sr, n_mfcc=20)
mfcc_delta = librosa.feature.delta(mfccs)
mfcc_delta2 = librosa.feature.delta(mfccs, order=2)
```

Los MFCC capturan la envolvente espectral del habla, representando cómo el tracto vocal da forma al sonido. El audio deepfake suele mostrar una suavidad antinatural en los MFCC de orden superior porque los vocoders neuronales aproximan pero no replican perfectamente la resonancia acústica de un tracto vocal físico.

**Características espectrales:**
```python
spectral_centroid = librosa.feature.spectral_centroid(y=y_norm, sr=sr)
spectral_bandwidth = librosa.feature.spectral_bandwidth(y=y_norm, sr=sr)
spectral_contrast = librosa.feature.spectral_contrast(y=y_norm, sr=sr)
spectral_rolloff = librosa.feature.spectral_rolloff(y=y_norm, sr=sr)
zero_crossing_rate = librosa.feature.zero_crossing_rate(y_norm)
```

**Indicadores clave de audio deepfake:**
- Contraste espectral reducido en el rango de 4-8 kHz (los vocoders comprimen el detalle de alta frecuencia)
- Centroide espectral anormalmente consistente a lo largo del tiempo (el habla real tiene variación natural)
- Menor varianza en la tasa de cruce por cero (el habla sintética carece de micro-perturbaciones)
- Transiciones de formantes faltantes o atenuadas en los límites consonante-vocal

### Paso 3: Construir vector de características y clasificar

Agregue las características a nivel de trama en un vector de longitud fija y clasifique:

```python
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import cross_val_score

def build_feature_vector(y, sr):
    features = []
    mfccs = librosa.feature.mfcc(y=y, sr=sr, n_mfcc=20)
    for coeff in mfccs:
        features.extend([np.mean(coeff), np.std(coeff), np.min(coeff), np.max(coeff)])
    for feat_fn in [librosa.feature.spectral_centroid,
                    librosa.feature.spectral_bandwidth,
                    librosa.feature.spectral_rolloff,
                    librosa.feature.zero_crossing_rate]:
        feat = feat_fn(y=y, sr=sr) if feat_fn != librosa.feature.zero_crossing_rate else feat_fn(y)
        features.extend([np.mean(feat), np.std(feat), np.min(feat), np.max(feat)])
    contrast = librosa.feature.spectral_contrast(y=y, sr=sr)
    for band in contrast:
        features.extend([np.mean(band), np.std(band)])
    return np.array(features)
```

La clasificación utiliza un enfoque de conjunto (ensemble): Random Forest para robustez y Gradient Boosting para precisión, con un mecanismo de votación para reducir los falsos positivos.

### Paso 4: Análisis de artefactos temporales

Examine los artefactos en el dominio del tiempo que dejan los vocoders neuronales:

```python
# Pitch stability analysis - deepfakes often have unnaturally stable F0
f0, voiced_flag, voiced_probs = librosa.pyin(y_norm, fmin=50, fmax=500, sr=sr)
f0_clean = f0[~np.isnan(f0)]
pitch_std = np.std(f0_clean) if len(f0_clean) > 0 else 0
pitch_jitter = np.mean(np.abs(np.diff(f0_clean))) if len(f0_clean) > 1 else 0
```

El habla humana real presenta fluctuación natural del tono o *pitch jitter* (microvariaciones en la frecuencia fundamental) y *shimmer* (perturbaciones de amplitud). El audio deepfake generado por Tacotron 2, VALL-E o ElevenLabs suele mostrar jitter y shimmer reducidos en comparación con el habla genuina.

### Paso 5: Inspección visual del espectrograma

Genere espectrogramas para revisión forense manual:

```python
import librosa.display
import matplotlib.pyplot as plt

fig, axes = plt.subplots(2, 2, figsize=(14, 10))
librosa.display.specshow(librosa.power_to_db(librosa.feature.melspectrogram(y=y_norm, sr=sr)),
                         sr=sr, ax=axes[0, 0], x_axis='time', y_axis='mel')
axes[0, 0].set_title('Mel Spectrogram')
librosa.display.specshow(mfccs, sr=sr, ax=axes[0, 1], x_axis='time')
axes[0, 1].set_title('MFCCs')
```

La inspección visual revela artefactos de bandas en los espectrogramas mel, cortes antinaturales de energía por encima del límite de frecuencia del vocoder y patrones periódicos de ruido en el rango de alta frecuencia característicos de la síntesis neuronal de voz.

### Paso 6: Generar informe forense

Compile los hallazgos en un informe accionable:

```
DEEPFAKE AUDIO ANALYSIS REPORT
================================
File:              suspect_executive_call.wav
Duration:          47.3 seconds
Sample Rate:       16000 Hz
Analysis Date:     2026-03-19

CLASSIFICATION RESULT
Verdict:           LIKELY DEEPFAKE (confidence: 94.2%)
Ensemble Score:    RF=0.91, GBT=0.97, Avg=0.94

FEATURE ANOMALIES DETECTED
- MFCC variance in coefficients 13-20: 62% below genuine baseline
- Spectral contrast (4-8 kHz): 0.23 (genuine avg: 0.41)
- Pitch jitter: 0.8 Hz (genuine avg: 2.4 Hz)
- Zero-crossing rate std: 0.003 (genuine avg: 0.011)

SPECTROGRAM ARTIFACTS
- Energy cutoff above 7.8 kHz (consistent with neural vocoder ceiling)
- Banding pattern at 50ms intervals in mel spectrogram
- Missing formant transitions at 12.4s, 23.1s, 35.7s timestamps

RECOMMENDATION
High confidence of AI-generated audio. Recommend out-of-band
verification with the purported speaker. Preserve original audio
file with chain of custody documentation for potential legal action.
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **MFCC** | Coeficientes cepstrales en frecuencia Mel; representación del espectro de potencia a corto plazo en una escala de frecuencia mel (perceptual) |
| **Centroide espectral** | Media ponderada de las frecuencias presentes en la señal; indica el brillo percibido de un sonido |
| **Contraste espectral** | Diferencia de amplitud entre picos y valles en el espectro a través de subbandas de frecuencia |
| **Vocoder** | Componente de procesamiento de señales que sintetiza formas de onda de audio a partir de características acústicas; usado en TTS y clonación de voz |
| **Pitch Jitter** | Variación ciclo a ciclo en la frecuencia fundamental; natural en el habla humana, reducida en el habla sintética |
| **Vishing** | Phishing de voz; ataque de ingeniería social realizado mediante llamadas telefónicas, cada vez más con voces clonadas por IA |
| **Formante** | Frecuencias resonantes del tracto vocal que definen los sonidos vocálicos; las transiciones entre formantes son difíciles de replicar perfectamente por la IA |

## Herramientas y sistemas

- **librosa**: Biblioteca de Python para análisis de audio que proporciona extracción de MFCC, características espectrales y generación de espectrogramas
- **scikit-learn**: Biblioteca de aprendizaje automático utilizada para clasificación con Random Forest y Gradient Boosting
- **Resemblyzer**: Biblioteca de embeddings de hablantes para comparar la identidad vocal entre muestras genuinas conocidas y sospechosas
- **Speechbrain**: Kit de herramientas de aprendizaje profundo para procesamiento de voz con modelos preentrenados de detección de deepfakes
- **Praat**: Software de fonética para análisis detallado de tono, jitter y shimmer en muestras de habla
- **FFmpeg**: Utilidad de conversión y preprocesamiento de formatos de audio requerida por `librosa`

## Escenarios comunes

### Escenario: Fraude de transferencia bancaria por suplantación de ejecutivo

**Contexto**: El CFO recibe una llamada telefónica que parece provenir del CEO solicitando una transferencia bancaria urgente de \$2.3M. La llamada provino de un número desconocido, pero la voz sonaba idéntica a la del CEO. Seguridad de TI logró obtener una grabación de la llamada del sistema telefónico.

**Enfoque**:
1. Extraer el audio de la grabación del sistema telefónico y convertirlo a WAV a 16kHz
2. Ejecutar la extracción de características MFCC y espectrales en el audio sospechoso
3. Comparar contra muestras de voz genuinas conocidas del CEO de reuniones grabadas
4. Analizar el *pitch jitter* y *shimmer* frente a líneas base de habla humana
5. Clasificar utilizando el modelo de conjunto entrenado y generar la puntuación de confianza
6. Producir un informe forense con evidencia de espectrogramas para el equipo legal/cumplimiento

**Errores comunes**:
- La compresión de códecs telefónicos (G.711, AMR) degrada la calidad del audio y puede enmascarar los artefactos deepfake
- Los clips de audio cortos (menos de 3 segundos) producen estadísticas de características poco fiables
- El ruido de fondo del entorno de la llamada puede reducir la precisión de la clasificación
- La clonación de voz altamente sofisticada (p. ej., VALL-E ajustado con más de 30 minutos de datos de entrenamiento) puede evadir el análisis básico de características
- El habla genuina transmitida por VoIP puede presentar artefactos espectrales similares a los deepfakes
