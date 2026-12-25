---
name: deteccion-de-esteganografia
description: >-
  Detecta y extrae datos ocultos incrustados en imágenes, audio y otros archivos multimedia
  utilizando herramientas de estegoanálisis como StegDetect, zsteg, stegsolve, binwalk,
  steghide y OpenStego para descubrir canales de comunicación encubiertos. Úsese al investigar
  sospechas de ocultamiento o exfiltración de datos mediante archivos multimedia, casos de
  espionaje/amenazas internas o anomalías en propiedades de archivos multimedia detectadas
  durante el análisis estándar.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- esteganografia
- estegoanalisis
- datos-ocultos
- canales-encubiertos
- analisis-imagenes
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1059
---

# Realización de detección de esteganografía

## Cuándo usar
- Al sospechar ocultamiento encubierto de datos en archivos de imagen, audio o video
- Durante investigaciones que involucren sospecha de exfiltración de datos mediante archivos multimedia
- Para analizar archivos en investigaciones de espionaje o amenazas internas
- Cuando el análisis estándar de archivos revele anomalías en las propiedades de archivos multimedia
- Para detectar canales de comunicación que emplean técnicas esteganográficas

## Requisitos previos
- StegDetect, zsteg, stegsolve y binwalk para análisis
- steghide y OpenStego para intentos de extracción
- ExifTool para análisis de metadatos
- Python con Pillow y numpy para análisis personalizado
- Comprensión de técnicas esteganográficas comunes (LSB, DCT, espectro ensanchado)
- Archivos de muestra para comparación y análisis estadístico

## Flujo de trabajo

### Paso 1: Evaluación inicial del archivo y análisis de metadatos

```bash
# Install steganography detection tools
sudo apt-get install steghide stegsnow
pip install zsteg
pip install stegoveritas
gem install zsteg  # Ruby-based tool for PNG/BMP

# Examine file metadata for anomalies
exiftool /cases/case-2024-001/media/suspect_image.jpg | tee /cases/case-2024-001/analysis/metadata.txt

# Check for unusual file size (larger than expected for resolution/format)
identify -verbose /cases/case-2024-001/media/suspect_image.jpg | head -30

# Verify file type matches extension
file /cases/case-2024-001/media/suspect_image.jpg
# Confirm JPEG signature vs actual content

# Check for appended data after file footer
python3 << 'PYEOF'
import os

filepath = '/cases/case-2024-001/media/suspect_image.jpg'
filesize = os.path.getsize(filepath)

with open(filepath, 'rb') as f:
    data = f.read()

# JPEG files end with FF D9
jpeg_end = data.rfind(b'\xff\xd9')
if jpeg_end > 0:
    trailing_bytes = filesize - jpeg_end - 2
    if trailing_bytes > 0:
        print(f"WARNING: {trailing_bytes} bytes of data after JPEG end marker!")
        print(f"  File size: {filesize} bytes")
        print(f"  JPEG data: {jpeg_end + 2} bytes")
        print(f"  Hidden data: {trailing_bytes} bytes")
        # Extract trailing data
        with open('/cases/case-2024-001/analysis/trailing_data.bin', 'wb') as out:
            out.write(data[jpeg_end + 2:])
    else:
        print("No trailing data detected after JPEG end marker")

# Check for embedded ZIP/RAR archives
zip_offset = data.find(b'PK\x03\x04')
rar_offset = data.find(b'Rar!\x1a\x07')
if zip_offset > 0:
    print(f"ZIP archive found at offset {zip_offset}")
if rar_offset > 0:
    print(f"RAR archive found at offset {rar_offset}")
PYEOF
```

### Paso 2: Ejecutar herramientas automatizadas de estegoanálisis

```bash
# Use binwalk to detect embedded files and data
binwalk /cases/case-2024-001/media/suspect_image.jpg | tee /cases/case-2024-001/analysis/binwalk_scan.txt

# Extract embedded files
binwalk --extract --directory /cases/case-2024-001/analysis/binwalk_extracted/ \
   /cases/case-2024-001/media/suspect_image.jpg

# Use zsteg for PNG and BMP analysis (LSB detection)
zsteg /cases/case-2024-001/media/suspect_image.png | tee /cases/case-2024-001/analysis/zsteg_results.txt

# zsteg with all checks
zsteg -a /cases/case-2024-001/media/suspect_image.png

# Use stegoveritas for comprehensive analysis
stegoveritas /cases/case-2024-001/media/suspect_image.jpg \
   -out /cases/case-2024-001/analysis/stegoveritas/

# Stegoveritas performs:
# - Metadata extraction
# - LSB analysis (multiple bit planes)
# - Color map analysis
# - Trailing data detection
# - Embedded file extraction
# - Image transformation analysis

# Use steghide for JPEG/BMP/WAV/AU extraction attempts
# Try with empty password
steghide extract -sf /cases/case-2024-001/media/suspect_image.jpg -p "" \
   -xf /cases/case-2024-001/analysis/steghide_extract.bin 2>&1

# Try with common passwords
for pwd in password secret hidden stego test 123456 admin; do
    result=$(steghide extract -sf /cases/case-2024-001/media/suspect_image.jpg \
       -p "$pwd" -xf "/cases/case-2024-001/analysis/steghide_$pwd.bin" 2>&1)
    if echo "$result" | grep -q "extracted"; then
        echo "SUCCESS with password: $pwd"
    fi
done
```

### Paso 3: Realizar análisis LSB (bit menos significativo)

```bash
# Custom LSB analysis with Python
python3 << 'PYEOF'
from PIL import Image
import numpy as np

img = Image.open('/cases/case-2024-001/media/suspect_image.png')
pixels = np.array(img)

# Extract LSB from each color channel
for channel, name in enumerate(['Red', 'Green', 'Blue']):
    if channel >= pixels.shape[2]:
        break

    lsb_data = pixels[:, :, channel] & 1

    # Count distribution (should be ~50/50 for natural images)
    zeros = np.sum(lsb_data == 0)
    ones = np.sum(lsb_data == 1)
    total = zeros + ones
    ratio = ones / total

    print(f"{name} channel LSB: 0s={zeros} ({zeros/total*100:.1f}%), 1s={ones} ({ones/total*100:.1f}%)")
    if abs(ratio - 0.5) < 0.01:
        print(f"  NEUTRAL - Close to random (could be stego or natural)")
    elif ratio > 0.55 or ratio < 0.45:
        print(f"  ANOMALY - Significant deviation from expected distribution")

# Extract LSB data as bytes
lsb_bits = (pixels[:, :, 0] & 1).flatten()
lsb_bytes = np.packbits(lsb_bits)

# Check if extracted data has structure
with open('/cases/case-2024-001/analysis/lsb_extracted.bin', 'wb') as f:
    f.write(lsb_bytes.tobytes())

# Check for known file signatures in extracted data
import struct
header = bytes(lsb_bytes[:16])
print(f"\nLSB extracted header (hex): {header.hex()}")
if header[:4] == b'PK\x03\x04':
    print("  DETECTED: ZIP archive in LSB data!")
elif header[:3] == b'GIF':
    print("  DETECTED: GIF image in LSB data!")
elif header[:4] == b'\x89PNG':
    print("  DETECTED: PNG image in LSB data!")
elif header[:2] == b'\xff\xd8':
    print("  DETECTED: JPEG image in LSB data!")

# Generate LSB visualization
lsb_img = Image.fromarray((lsb_data * 255).astype(np.uint8))
lsb_img.save('/cases/case-2024-001/analysis/lsb_visualization.png')
print("\nLSB visualization saved to lsb_visualization.png")
PYEOF
```

### Paso 4: Analizar esteganografía en audio y video

```bash
# Spectral analysis of audio files
python3 << 'PYEOF'
import wave
import numpy as np

# Analyze WAV file for audio steganography
with wave.open('/cases/case-2024-001/media/suspect_audio.wav', 'r') as wav:
    frames = wav.readframes(wav.getnframes())
    samples = np.frombuffer(frames, dtype=np.int16)

    # LSB analysis of audio samples
    lsb = samples & 1
    zeros = np.sum(lsb == 0)
    ones = np.sum(lsb == 1)
    total = len(lsb)

    print(f"Audio LSB Analysis:")
    print(f"  Samples: {total}")
    print(f"  LSB 0s: {zeros} ({zeros/total*100:.1f}%)")
    print(f"  LSB 1s: {ones} ({ones/total*100:.1f}%)")

    # Extract LSB data
    lsb_bytes = np.packbits(lsb)
    with open('/cases/case-2024-001/analysis/audio_lsb.bin', 'wb') as f:
        f.write(lsb_bytes.tobytes())

    # Chi-square test for randomness
    from scipy import stats
    chi2, p_value = stats.chisquare([zeros, ones])
    print(f"  Chi-square: {chi2:.4f}, p-value: {p_value:.4f}")
    if p_value < 0.05:
        print(f"  ANOMALY: LSB distribution is not random (potential stego)")
PYEOF

# Use steghide on audio files
steghide info /cases/case-2024-001/media/suspect_audio.wav

# Analyze with sonic-visualiser or audacity for spectral anomalies
# (Check spectrogram for hidden images encoded in frequency domain)
```

### Paso 5: Generar informe de estegoanálisis

```bash
# Compile findings
python3 << 'PYEOF'
import os, json

report = {
    "case": "2024-001",
    "files_analyzed": [],
    "findings": []
}

analysis_dir = '/cases/case-2024-001/analysis/'
for f in os.listdir(analysis_dir):
    if f.endswith('.txt'):
        with open(os.path.join(analysis_dir, f)) as fh:
            content = fh.read()
            if 'DETECTED' in content or 'SUCCESS' in content or 'WARNING' in content:
                report["findings"].append({
                    "source": f,
                    "content": content[:500]
                })

with open('/cases/case-2024-001/analysis/steg_report.json', 'w') as f:
    json.dump(report, f, indent=2)

print("Steganalysis report generated")
print(f"Total findings: {len(report['findings'])}")
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| LSB (Bit menos significativo) | Incrustar datos en los bits de menor orden de los valores de píxeles o muestras |
| Esteganografía DCT | Ocultar datos en los coeficientes de la transformada de coseno discreta de JPEG |
| Espectro ensanchado | Distribuir los datos ocultos a lo largo de toda la señal portadora |
| Estegoanálisis | Ciencia de detectar la presencia de información oculta |
| Ataque chi-cuadrado | Prueba estadística que detecta distribuciones LSB no aleatorias |
| Medio portador (Cover medium) | Archivo original usado para transportar datos ocultos (imagen, audio, video) |
| Medio esteganográfico (Stego medium) | Archivo resultante después de incrustar los datos ocultos |
| Capacidad | Cantidad máxima de datos que pueden ocultarse sin distorsión visible |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| steghide | Incrustar/extraer datos en archivos JPEG, BMP, WAV y AU |
| zsteg | Detectar esteganografía LSB en archivos PNG y BMP |
| binwalk | Detectar archivos y datos incrustados dentro de archivos binarios |
| stegoveritas | Herramienta integral de estegoanálisis con múltiples métodos de detección |
| StegSolve | Herramienta GUI en Java para análisis de planos de bits y filtros de imagen |
| OpenStego | Herramienta de código abierto para esteganografía y marcas de agua |
| ExifTool | Extracción y análisis de metadatos para archivos multimedia |
| stegseek | Descifrador rápido de contraseñas de steghide para extracción en JPEG |

## Escenarios comunes

**Escenario 1: Investigación de comunicación encubierta**
Examinar imágenes intercambiadas entre sospechosos mediante plataformas de mensajería, ejecutar stegoveritas y zsteg en todos los archivos PNG/BMP, intentar extracción con steghide usando contraseñas conocidas en archivos JPEG, analizar distribuciones LSB en busca de anomalías estadísticas y extraer/decodificar cualquier mensaje oculto.

**Escenario 2: Exfiltración de datos mediante carga de imágenes**
Monitorear imágenes subidas a servicios en la nube con tamaños de archivo inusuales, comparar metadatos de imagen con perfiles esperados de cámara/dispositivo, ejecutar binwalk para detectar archivos incrustados, analizar tablas de cuantización JPEG en busca de firmas de steghide y extraer/examinar cualquier payload oculto.

**Escenario 3: Comando y control (C2) de malware**
Analizar imágenes descargadas por malware en busca de comandos incrustados, revisar datos anexados tras los marcadores de fin de archivo, examinar respuestas de consultas DNS para datos codificados en base64 en registros TXT y analizar fragmentos PNG IDAT por tamaños anómalos de datos comprimidos.

**Escenario 4: Robo de propiedad intelectual mediante archivos de audio**
Analizar archivos de audio en busca de documentos incrustados en LSB, revisar espectrogramas para detectar patrones visuales ocultos en el dominio de la frecuencia, comparar tamaños de archivo con los esperados según tasa de bits y duración, y extraer/analizar cualquier carga oculta.

## Formato de salida

```
Steganalysis Summary:
  Files Analyzed: 45 (32 images, 8 audio, 5 video)

  Detection Results:
    suspect_image_03.png:
      zsteg: Text detected in R channel LSB
      Content: "Meet at location B, Tuesday 1400"
      Method: LSB embedding in Red channel

    suspect_photo_17.jpg:
      steghide: Data extracted with password "secret123"
      Hidden file: confidential_report.pdf (234 KB)
      Method: DCT coefficient modification

    profile_pic.png:
      binwalk: ZIP archive embedded at offset 45678
      Contents: 3 spreadsheet files with financial data
      Method: Data appended after PNG IEND marker

    recording_05.wav:
      LSB analysis: Non-random distribution (p < 0.001)
      Extracted: 12 KB binary payload (further analysis needed)
      Method: Audio LSB embedding

  Clean Files: 41 (no steganographic indicators)
  Suspicious Files: 4 (data extracted)

  Report: /cases/case-2024-001/analysis/steg_report.json
```
