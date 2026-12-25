---
name: analizando-registros-de-transparencia-de-certificados-tls
description: 'consultas registros de transparencia de certificados mediante crt.sh y pycrtsh para detectar dominios de phishing, emisión no autorizada de certificados, y shadow IT. Supervisas certificados recientemente emitidos para typosquatting y simulación de marca mediante distancia de Levenshtein. Usa para la detección proactiva de dominios de phishing y supervisión de certificados.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- certificate-transparency
- ct-logs
- crt-sh
- phishing-detection
- tls-monitoring
- security-operations
atlas_techniques:
- AML.T0073
- AML.T0052
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1583.001
- T1566.002
- T1598.003
- T1583.006
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  techniques:
  - id: T1598
    nombre: Phishing para información
    táctica: reconnaissance
    fuente: attack
  - id: T1593
    nombre: Busca Open Websites/dominios
    táctica: reconnaissance
    fuente: attack
  - id: T1583.001
    nombre: 'Acquire Infrastructure: dominios'
    táctica: resource-development
    fuente: attack
  - id: F1020.002
    nombre: 'Crea Fake Materials: Fake Website'
    táctica: resource-development
    fuente: f3
  - id: T1660
    nombre: Phishing
    táctica: initial-access
    fuente: attack
---
# análisis de registros de transparencia de certificados TLS


## Cuándo usarlo

- Cuando investigas incidentes de seguridad que requieren el análisis de registros de transparencia de certificados TLS
- Cuando estás construyendo reglas de detección o consultas de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando validas la cobertura de supervisión de seguridad relacionada con técnicas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Instructions

Consulta la base de datos de transparencia de certificados crt.sh para encontrar certificados emitidos para dominios similares a tu marca corporativa, detectando infraestructura de phishing.

```python
from pycrtsh import Crtsh

c = Crtsh()
# Search for certificates matching a domain
certs = c.search("example.com")
for cert in certs:
    print(cert["id"], cert["name_value"])

# Get full certificate details
details = c.get(certs[0]["id"], type="id")
```

Pasos clave de análisis:
1. Consulta crt.sh para todos los certificados que coincidan con tu patrón de dominio
2. Identifica certificados con variaciones de typosquatting (distancia de Levenshtein)
3. Marca certificados emitidos por CAs inesperadas
4. Supervisa certificados wildcard en subdominios sospechosos
5. Cruzar referencia con infraestructura conocida de phishing

## Ejemplos

```python
from pycrtsh import Crtsh
c = Crtsh()
certs = c.search("%.example.com")
for cert in certs:
    print(f"Issuer: {cert.get('issuer_name')}, Domain: {cert.get('name_value')}")
```