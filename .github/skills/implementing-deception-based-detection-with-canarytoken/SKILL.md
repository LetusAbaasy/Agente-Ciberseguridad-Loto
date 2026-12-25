---
name: implementing-deception-based-detection-with-canarytoken
description: Deploys and monitors Canary Tokens via the Thinkst Canary REST API for
  deception-based breach detection, programmatically creating web bug, DNS, MS Word
  document, and AWS API key tokens and generating deception coverage reports from
  triggered alerts. Use when standing up honeytoken tripwires for early breach detection
  or building a deception-technology coverage report.
domain: cybersecurity
subdomain: deception-technology
tags:
- canarytoken
- deception
- honeytokens
- breach-detection
- Thinkst-Canary
- tripwire
- early-warning
nist_csf:
- DE.CM-01
- DE.AE-06
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1078.004
- T1530
---

# Implementaci?n de detecci?n basada en enga?o con Canarytoken

## Descripci?n general

Canary Tokens son lightweight tripwire mechanisms que alerta cuando un ataqueer accesses un resource. Esta habilidad usa el Thinkst Canary REST API un programmatically crear tokens (web bugs, DNS tokens, MS Word documentoos, AWS API keys), implementar them un strategic ubicaciones, supervisar para triggered alertaas, y generate deception coverage informes.


## Cu?ndo usarlo

- Al implementar o configurar implementing deception basado detecci?n con canarytoken capabilities en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementaci?n

## Requisitos previos

- Thinkst Canary Console o canarytokens.org account
- API auth token desde Canary Console
- Python 3.9+ con `requests`
- archivo sistema access para deploying documento y archivo tokens

## Pasos

1. Authenticate un el Canary Console API usando auth_token
2. Crear web bug (HTTP) tokens para embedding en documentoos y web pages
3. Crear DNS tokens para supervisi?n DNS resolution attempts
4. Crear MS Word documento tokens para archivo share deployment
5. Enumerar todos active tokens y their trigger history
6. Consultar recent alertaas para triggered token eventoos
7. Generar deception coverage informe con deployment recommendations

## Resultado esperado

- JSON informe listing todos deployed Canary Tokens, trigger history, alerta details, y coverage an?lisis
- Deployment map showing token types en red segments
