---
name: analyzing-malicious-pdf-with-peepdf
description: Realizar análisis estático de documentos PDF maliciosos mediante peepdf, pdfid,
  y pdf-parser para extraer JavaScript embebido, shellcode y objetos sospechosos.
  Úsalo cuando se esté triaging un adjunto PDF sospechoso de correo phishing, analizando
  documentos PDF basados en explotación, o construyendo firmas de detección para amenazas
  weaponizadas con PDF.
domain: cybersecurity
subdomain: malware-analysis
tags:
- malware-analysis
- pdf
- peepdf
- pdfid
- pdf-parser
- static-analysis
- reverse-engineering
- dfir
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1204.002
- T1059.007
- T1027
- T1106
---
# Análisis Malicioso de PDF con peepdf

## Cuándo usarlo

- Cuando se esté triaging adjuntos PDF sospechosos de correos phishing
- Durante el análisis de malware en documentos PDF basados en explotación
- Cuando se extraigan JavaScript embebido, shellcode o ejecutables de PDFs
- Para examen forense de artefactos documentales weaponizados
- Cuando se estén construyendo firmas de detección para amenazas basadas en PDF

## Requisitos previos

- Python 3.8+ con peepdf-3 instalado (pip install peepdf-3)
- pdfid.py y pdf-parser.py del conjunto de Didier Stevens
- Entorno aislado de análisis (VM o sandbox)
- Opcional: PyV8 para emulación de JavaScript en peepdf
- Opcional: Pylibemu para análisis de shellcode

## Flujo de trabajo

1. **Triage con pdfid**: Escanear PDF en busca de palabras clave sospechosas (/JS, /JavaScript, /OpenAction, /Launch, /EmbeddedFile).
2. **Análisis Interactivo**: Abrir PDF en modo interactivo de peepdf para explorar la estructura de objetos.
3. **Identificar Objetos Sospechosos**: Localizar objetos que contengan JavaScript, streams o datos codificados.
4. **Extraer Contenido**: Exportar streams sospechosos y decodificar filtros (FlateDecode, ASCIIHexDecode).
5. **Desobfuscar JavaScript**: Analizar el código JS extraído en busca de shellcode, heap sprays u código de explotación.
6. **Verificar en VirusTotal**: Usar vtcheck de peepdf para cruzar la hash del archivo con detecciones de antivirus.
7. **Generar IOCs**: Extraer URLs, dominios, hashes y firmas de shellcode.

## Conceptos Clave

| Concepto | Descripción |
|---------|-------------|
| /OpenAction | Acción automática ejecutada cuando se abre el PDF |
| /JavaScript /JS | Código JavaScript embebido en objetos del PDF |
| /Launch | Acción que lanza aplicaciones externas |
| /EmbeddedFile | Archivo incrustado dentro de la estructura del PDF |
| FlateDecode | Filtro de compresión zlib usado para ocultar contenido |
| Object Streams | Objetos PDF almacenados en streams comprimidos |

## Herramientas & Sistemas

| Herramienta | Propósito |
|------|---------|
| peepdf / peepdf-3 | Análisis interactivo de PDF con emulación de JavaScript |
| pdfid.py | Escaneo rápido para detectar palabras clave sospechosas |
| pdf-parser.py | Parsing profundo a nivel de objetos del PDF |
| VirusTotal | Búsqueda por hash y cruzamiento con detecciones de antivirus |
| CyberChef | Decodificar y transformar payloads extraídos |

## Salida Format

```
Analysis Report: PDF-MAL-[DATE]-[SEQ]
File: [filename.pdf]
SHA-256: [hash]
Suspicious Keywords: [/JS, /OpenAction, etc.]
Objects with JavaScript: [Object IDs]
Extracted URLs: [List]
Shellcode Detected: [Yes/No]
Embedded Files: [Count and types]
VirusTotal Detections: [X/Y engines]
Risk Level: [Critical/High/Medium/Low]
```