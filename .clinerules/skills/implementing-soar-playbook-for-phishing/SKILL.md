---
name: implementando-playbook-soar-para-phishing
description: Automatiza la respuesta a incidentes de phishing invocando la API REST de Splunk SOAR (Phantom)
  para crear contenedores, adjuntar artefactos (correos electrónicos, URL y archivos adjuntos) y
  disparar playbooks de respuesta. Úsalo al construir o conectar un playbook de phishing en Splunk SOAR,
  ingestar un reporte de phishing sospechoso en SOAR o automatizar la contención y el triaje
  para incidentes de phishing.
domain: cybersecurity
subdomain: security-operations
tags:
- soar
- splunk-phantom
- phishing
- incident-response
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1566
- T1598
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  - stealth
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
---



# Implementación de playbook SOAR para phishing

## Descripción general

Esta habilidad implementa un flujo de trabajo de respuesta a incidentes de phishing mediante la API REST de Splunk SOAR (anteriormente Phantom). Cuando se reporta un correo electrónico sospechoso de phishing, el agente analiza los encabezados y el cuerpo del mensaje, crea un contenedor SOAR que representa el incidente, adjunta artefactos con indicadores de compromiso (dirección del remitente, URL, direcciones IP y hashes de archivos), activa un playbook de investigación automatizada y consulta periódicamente los resultados de las acciones.

Splunk SOAR orquesta y automatiza las operaciones de seguridad mediante playbooks que encadenan acciones de investigación y respuesta. La API REST en `/rest/container`, `/rest/artifact` y `/rest/playbook_run` permite la creación programática de incidentes y la activación de automatizaciones desde herramientas externas, pasarelas de correo y alertas SIEM.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de playbooks SOAR para phishing en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Python 3.9 o posterior con los módulos `requests` y `email`
- Instancia de Splunk SOAR (Cloud u On-Premises) con acceso a la API REST
- Token de API de SOAR con permisos para crear contenedores y ejecutar playbooks
- Conectividad de red hacia la instancia de SOAR por el puerto 443
- Un playbook de investigación de phishing configurado en SOAR

## Pasos

1. **Analizar el correo electrónico de phishing**: Lee el archivo de correo (.eml) y extrae los encabezados, incluyendo `From`, `To`, `Subject`, `Reply-To`, `Return-Path`, `Received`, `Message-ID`, `X-Mailer` y los resultados de autenticación (SPF, DKIM, DMARC). Extrae las URL y direcciones IP del cuerpo del mensaje.

2. **Autenticarse en la API REST de SOAR**: Utiliza el token de API en el encabezado `ph-auth-token` para autenticar todas las solicitudes a la API REST de la instancia de SOAR.

3. **Crear un contenedor**: Realiza una solicitud POST a `/rest/container` con la etiqueta, el nombre, la descripción, la severidad y el estado del incidente. El contenedor representa el incidente de phishing y devuelve un ID de contenedor en la respuesta.

4. **Agregar artefactos de encabezados de correo**: Realiza una solicitud POST a `/rest/artifact` con `container_id` y campos CEF (Common Event Format) que incluyan la dirección del remitente (`fromAddress`), destinatario (`toAddress`), asunto, IP de origen (`sourceAddress`) y `Message-ID`. Establece `run_automation` en `False` para todos los artefactos excepto el último.

5. **Agregar artefactos de URL**: Por cada URL extraída del cuerpo del correo, crea un artefacto con el campo CEF `requestURL` y tipo `url`. Estos artefactos alimentan las comprobaciones de reputación de URL en el playbook.

6. **Disparar el playbook**: Realiza una solicitud POST a `/rest/playbook_run` con el ID o nombre del playbook y el ID del contenedor. Esto inicia el flujo automatizado de investigación.

7. **Consultar resultados de las acciones**: Realiza solicitudes GET a `/rest/action_run` filtradas por ID de contenedor para supervisar el progreso del playbook. Continúa consultando hasta que todas las acciones alcancen un estado final (`success`, `failed` o `cancelled`).

8. **Compilar el informe de respuesta**: Consolida los resultados de las acciones del playbook en un informe resumen con veredictos sobre reputación de URL, reputación de dominios, geolocalización de IP y análisis de encabezados de correo.

## Salida esperada

```json
{
  "incident": {
    "container_id": 1542,
    "status": "new",
    "severity": "high",
    "artifacts_created": 5
  },
  "playbook": {
    "name": "phishing_investigate",
    "run_id": 892,
    "status": "success",
    "actions_completed": 8
  },
  "verdict": "malicious",
  "indicators": {
    "sender_domain_reputation": "malicious",
    "urls_flagged": 2,
    "spf_result": "fail",
    "dkim_result": "fail"
  }
}
```