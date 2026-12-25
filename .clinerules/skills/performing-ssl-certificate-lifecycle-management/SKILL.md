---
name: gestion-del-ciclo-de-vida-de-certificados-ssl
description: Automatiza el ciclo de vida completo de certificados SSL/TLS, incluyendo la
  generación de solicitudes de firma de certificado (CSR), emisión, despliegue, monitoreo,
  renovación y revocación de certificados X.509 utilizando Python y herramientas del protocolo
  ACME. Úsese al gestionar la emisión o renovación de certificados, prevenir interrupciones
  por vencimiento o construir flujos de trabajo automatizados de PKI/ACME.
domain: cybersecurity
subdomain: cryptography
tags:
- criptografia
- ssl
- certificados
- pki
- tls
- gestion-claves
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
- T1040
---
# Realización de gestión del ciclo de vida de certificados SSL

## Descripción general

La gestión del ciclo de vida de certificados SSL/TLS abarca todo el proceso de solicitud, emisión, despliegue, monitoreo, renovación y revocación de certificados X.509. Una mala gestión de certificados es una de las principales causas de interrupciones e incidentes de seguridad. Esta habilidad cubre la automatización de todo el ciclo de vida del certificado utilizando Python y herramientas del protocolo ACME.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren gestión del ciclo de vida de certificados SSL
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Generar solicitudes de firma de certificado (CSR) de forma programática
- Analizar y validar certificados X.509
- Monitorear el vencimiento de certificados en toda la infraestructura
- Automatizar la renovación mediante el protocolo ACME (Let's Encrypt)
- Implementar la verificación de revocación de certificados (CRL y OCSP)
- Mantener el inventario de certificados en múltiples dominios

## Conceptos clave

### Etapas del ciclo de vida del certificado

1. **Solicitud**: Generar par de claves y CSR
2. **Emisión**: La CA valida y emite el certificado
3. **Despliegue**: Instalar el certificado en los servidores
4. **Monitoreo**: Rastrear vencimiento y estado de salud
5. **Renovación**: Solicitar un nuevo certificado antes del vencimiento
6. **Revocación**: Invalidar certificados comprometidos

### Tipos de certificados

| Tipo | Validación | Caso de uso |
|------|------------|-------------|
| DV (Domain Validation) | Propiedad del dominio | Sitios web, APIs |
| OV (Organization Validation) | Dominio + identidad de org | Sitios empresariales |
| EV (Extended Validation) | Verificación legal completa | Comercio electrónico, banca |
| Wildcard | *.domain.com | Múltiples subdominios |
| SAN/UCC | Múltiples dominios | Alojamiento multidominio |

## Consideraciones de seguridad

- Configurar monitoreo automatizado para todos los certificados
- Utilizar certificados ECDSA (P-256) para mejor rendimiento frente a RSA
- Habilitar grapado OCSP (OCSP stapling) en todos los servidores
- Implementar monitoreo de registros de Transparencia de Certificados (Certificate Transparency)
- Mantener inventario de todos los certificados y sus ubicaciones
- Planificar escenarios de compromiso de CA (key pinning, CAs de respaldo)

## Criterios de validación

- [ ] La generación de CSR produce una solicitud PKCS#10 válida
- [ ] El análisis del certificado extrae todos los campos relevantes
- [ ] El monitoreo de vencimiento detecta certificados dentro del umbral
- [ ] La validación de cadena de certificados verifica la ruta de confianza
- [ ] La verificación OCSP detecta certificados revocados
- [ ] El inventario de certificados rastrea todos los certificados desplegados
