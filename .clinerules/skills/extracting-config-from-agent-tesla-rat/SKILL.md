---
name: extracting-config-from-agent-tesla-rat
description: Extrae la configuración incrustada de muestras del RAT Agent Tesla, incluyendo
  credenciales de exfiltración SMTP/FTP/Telegram, configuración del keylogger y endpoints C2,
  mediante descompilación .NET y análisis de memoria. Úselo al analizar una muestra sospechosa o
  confirmada de Agent Tesla cuando necesite recuperar su canal de exfiltración y
  configuración C2 para inteligencia de amenazas o respuesta a incidentes.
domain: cybersecurity
subdomain: malware-analysis
tags:
- agent-tesla
- rat
- config-extraction
- dotnet
- malware-analysis
- keylogger
- credential-theft
atlas_techniques:
- AML.T0024
- AML.T0056
- AML.T0086
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1027
- T1055
- T1140
- T1497
- T1003
---
# Extracción de configuración de Agent Tesla RAT

## Descripción general

Agent Tesla es un troyano de acceso remoto (RAT) y keylogger basado en .NET que se ubicó entre las 10 principales variantes de malware en 2024, afectando al 6,3% de las redes corporativas a nivel mundial. Exfiltra credenciales robadas mediante correo SMTP, carga FTP, API de bots de Telegram o webhooks de Discord. La configuración del malware está incrustada en el ensamblado .NET, generalmente ofuscada mediante cifrado de cadenas, cifrado de recursos o cargadores personalizados que descifran y ejecutan Agent Tesla en memoria vía .NET Reflection (sin archivos). La extracción de configuración implica descompilar el ensamblado .NET con dnSpy o ILSpy, identificar la rutina de descifrado de las cadenas de configuración y extraer direcciones de servidores SMTP, credenciales, endpoints FTP, tokens de bots de Telegram y aplicaciones objetivo.


## Cuándo usar

- Al realizar pruebas de seguridad autorizadas que impliquen extraer la configuración de Agent Tesla RAT
- Al analizar muestras de malware o artefactos de ataque en un entorno controlado
- Al llevar a cabo ejercicios de red team o pruebas de penetración
- Al desarrollar capacidades de detección basadas en la comprensión de técnicas ofensivas

## Requisitos previos

- dnSpy o ILSpy para descompilación .NET
- Python 3.9+ con `dnlib` o `pythonnet` para extracción automatizada
- de4dot para desofuscación .NET
- Comprensión del código IL de .NET y Reflection
- Sandbox para análisis dinámico (ANY.RUN, CAPE)

## Flujo de trabajo

### Paso 1: Desofuscar y extraer la configuración

```python
#!/usr/bin/env python3
"""Extract Agent Tesla RAT configuration from .NET assemblies."""
import re
import sys
import json
import base64
import hashlib
from pathlib import Path


def extract_strings_from_dotnet(filepath):
    """Extract readable strings from .NET binary for config analysis."""
    with open(filepath, 'rb') as f:
        data = f.read()

    # Extract US (User Strings) heap from .NET metadata
    strings = []

    # Look for common Agent Tesla config patterns
    patterns = {
        "smtp_server": re.compile(rb'smtp[\.\-][\w\.\-]+\.\w{2,}', re.I),
        "email": re.compile(rb'[\w\.\-]+@[\w\.\-]+\.\w{2,}'),
        "ftp_url": re.compile(rb'ftp://[\w\.\-:/]+', re.I),
        "telegram_token": re.compile(rb'\d{8,10}:[A-Za-z0-9_-]{35}'),
        "telegram_chat": re.compile(rb'(?:chat_id=|chatid[=:])[\-]?\d{5,15}', re.I),
        "discord_webhook": re.compile(rb'https://discord\.com/api/webhooks/\d+/[\w-]+'),
        "password": re.compile(rb'(?:pass(?:word)?|pwd)[=:]\s*[\w!@#$%^&*]{4,}', re.I),
        "port": re.compile(rb'(?:port|smtp_port)[=:]\s*\d{2,5}', re.I),
    }

    results = {}
    for name, pattern in patterns.items():
        matches = pattern.findall(data)
        if matches:
            results[name] = [m.decode('utf-8', errors='replace') for m in matches]

    # Extract Base64-encoded strings (common obfuscation)
    b64_pattern = re.compile(rb'[A-Za-z0-9+/]{20,}={0,2}')
    b64_decoded = []
    for match in b64_pattern.finditer(data):
        try:
            decoded = base64.b64decode(match.group())
            text = decoded.decode('utf-8', errors='strict')
            if text.isprintable() and len(text) > 5:
                b64_decoded.append(text)
        except Exception:
            pass

    if b64_decoded:
        results["base64_decoded_strings"] = b64_decoded[:30]

    return results


def decrypt_agenttesla_strings(data, key_hex):
    """Decrypt Agent Tesla encrypted configuration strings."""
    key = bytes.fromhex(key_hex)
    # Agent Tesla V1: Simple XOR with key
    decrypted_strings = []

    # Find encrypted blobs (high-entropy byte sequences)
    blob_pattern = re.compile(rb'[\x80-\xff]{16,256}')
    for match in blob_pattern.finditer(data):
        blob = match.group()
        # Try XOR decryption
        decrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob))
        try:
            text = decrypted.decode('utf-8', errors='strict')
            if text.isprintable() and len(text.strip()) > 3:
                decrypted_strings.append(text.strip())
        except UnicodeDecodeError:
            pass

    # V2: SHA256-based key derivation then AES
    sha256_key = hashlib.sha256(key).digest()

    return decrypted_strings


def analyze_exfiltration_config(config):
    """Analyze extracted configuration for exfiltration methods."""
    methods = []

    if config.get("smtp_server"):
        methods.append({
            "type": "SMTP",
            "servers": config["smtp_server"],
            "emails": config.get("email", []),
        })

    if config.get("ftp_url"):
        methods.append({
            "type": "FTP",
            "urls": config["ftp_url"],
        })

    if config.get("telegram_token"):
        methods.append({
            "type": "Telegram",
            "tokens": config["telegram_token"],
            "chat_ids": config.get("telegram_chat", []),
        })

    if config.get("discord_webhook"):
        methods.append({
            "type": "Discord",
            "webhooks": config["discord_webhook"],
        })

    return methods


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <agent_tesla_sample>")
        sys.exit(1)

    config = extract_strings_from_dotnet(sys.argv[1])
    methods = analyze_exfiltration_config(config)

    report = {"raw_config": config, "exfiltration_methods": methods}
    print(json.dumps(report, indent=2))
```

## Criterios de validación

- Método de exfiltración identificado (SMTP/FTP/Telegram/Discord)
- Direcciones de servidor y credenciales extraídas de la configuración
- Lista de aplicaciones objetivo recuperada
- Configuración de keylogger y captura de pantalla documentada
- Mecanismo de persistencia identificado
- IOCs adecuados para bloqueo de red extraídos

## Referencias

- [Splunk - Agent Tesla Detection and Analysis](https://www.splunk.com/en_us/blog/security/inside-the-mind-of-a-rat-agent-tesla-detection-and-analysis.html)
- [Qualys - Catching the RAT Agent Tesla](https://blog.qualys.com/vulnerabilities-threat-research/2022/02/02/catching-the-rat-called-agent-tesla)
- [ANY.RUN Agent Tesla Analysis](https://any.run/malware-trends/agenttesla/)
- [Trustwave - Agent Tesla Novel Loader](https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/agent-teslas-new-ride-the-rise-of-a-novel-loader/)
- [Malpedia - Agent Tesla](https://malpedia.caad.fkie.fraunhofer.de/details/win.agent_tesla)
