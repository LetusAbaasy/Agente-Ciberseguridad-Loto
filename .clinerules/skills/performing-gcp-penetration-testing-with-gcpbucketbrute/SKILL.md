---
name: realizacion-pruebas-penetracion-gcp-con-gcpbucketbrute
description: Realiza pruebas de seguridad autorizadas en GCP utilizando GCPBucketBrute
  para enumerar buckets de almacenamiento accesibles públicamente, combinado con enumeración
  IAM mediante gcloud CLI para encontrar rutas de escalada de privilegios y auditar
  permisos de cuentas de servicio. Úsalo al realizar pruebas de penetración en un
  proyecto GCP en busca de buckets expuestos, enlaces IAM excesivamente permisivos
  o exposición de claves de cuentas de servicio.
domain: cybersecurity
subdomain: cloud-security
tags:
- gcp
- pentesting-en-la-nube
- enumeracion-de-buckets
- auditoria-iam
- escalada-de-privilegios
- gcpbucketbrute
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T1068
---

# Realización de Pruebas de Penetración en GCP con GCPBucketBrute

## Descripción General

Esta habilidad cubre las pruebas de seguridad en Google Cloud Platform utilizando GCPBucketBrute para la enumeración de buckets de almacenamiento y la prueba de permisos de acceso, combinado con la enumeración de IAM mediante `gcloud CLI` para identificar rutas de escalada de privilegios. El enfoque prueba buckets accesibles públicamente, enlaces IAM excesivamente permisivos y exposición de claves de cuentas de servicio.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen pruebas de penetración en GCP con GCPBucketBrute
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Python 3.8+ con la biblioteca `google-cloud-storage`
- GCPBucketBrute instalado desde el GitHub de RhinoSecurityLabs
- CLI `gcloud` autenticada con credenciales de prueba
- Alcance autorizado de pruebas de penetración para el proyecto GCP objetivo
- Bibliotecas `google-api-python-client` y `google-auth`

## Pasos

1. **Enumerar Buckets de Almacenamiento** — Usar GCPBucketBrute con permutaciones de palabras clave para descubrir buckets de almacenamiento GCP accesibles
2. **Probar Permisos de Buckets** — Llamar a la API `TestIamPermissions` en cada bucket descubierto para determinar los niveles de acceso de lectura/escritura/administración
3. **Auditar Enlaces de IAM** — Enumerar políticas IAM a nivel de proyecto para identificar enlaces de roles excesivamente permisivos
4. **Verificar Claves de Cuentas de Servicio** — Identificar cuentas de servicio con claves administradas por el usuario y probar escalada de privilegios mediante suplantación
5. **Probar Rutas de Escalada de Privilegios** — Comprobar `iam.serviceAccounts.actAs`, `setIamPolicy` y otros vectores de escalada de privilegios
6. **Generar Informe de Hallazgos** — Producir una evaluación de seguridad estructurada con calificaciones de gravedad de riesgo

## Salida Esperada

- Informe JSON de buckets descubiertos con niveles de permisos
- Análisis de rutas de escalada de privilegios en IAM
- Evaluación de seguridad de cuentas de servicio
- Hallazgos puntuados por riesgo con recomendaciones de remediación
