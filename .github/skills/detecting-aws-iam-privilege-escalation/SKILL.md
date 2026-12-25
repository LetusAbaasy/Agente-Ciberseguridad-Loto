---
name: detectando-escalada-de-privilegios-iam-en-aws
description: Detecta rutas de escalada de privilegios en AWS IAM utilizando boto3 y análisis
  de políticas estilo Cloudsplaining para identificar políticas excesivamente permisivas,
  combinaciones de permisos peligrosas y violaciones al principio de menor privilegio
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- aws
- iam
- escalada-de-privilegios
- cloudsplaining
- boto3
- analisis-de-politicas
- menor-privilegio
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1098.001
- T1098.003
- T1078.004
- T1548.005
- T1484
---

# Detección de Escalada de Privilegios en AWS IAM

## Descripción General

Esta habilidad utiliza boto3 y análisis estilo Cloudsplaining para identificar rutas de escalada de privilegios de IAM en cuentas de AWS. Descarga los detalles de autorización de la cuenta, analiza cada política en busca de combinaciones de permisos peligrosas (iam:PassRole + lambda:CreateFunction, iam:CreatePolicyVersion, sts:AssumeRole) y marca las políticas que violan los principios de menor privilegio.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar escalada de privilegios en AWS IAM
- Al crear reglas de detección o consultas de cacería de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.8+ con la biblioteca boto3
- Credenciales de AWS con acceso de solo lectura a IAM (iam:GetAccountAuthorizationDetails)
- Opcional: paquete de Python cloudsplaining para generación de informes HTML

## Pasos

1. **Descargar Detalles de Autorización de IAM** — Llama a iam:GetAccountAuthorizationDetails para recuperar todos los usuarios, grupos, roles y políticas
2. **Analizar Políticas en Busca de Escalada de Privilegios** — Revisa cada política en busca de combinaciones conocidas de permisos de escalada
3. **Identificar Políticas con Recursos Comodín** — Marca las políticas que usan Resource: "*" con acciones peligrosas
4. **Mapear Relaciones de Entidad Principal a Política** — Construye un grafo de qué entidades principales pueden acceder a qué rutas de escalada
5. **Puntuar y Priorizar Hallazgos** — Clasifica los hallazgos por severidad según el tipo de vector de escalada
6. **Generar Informe** — Produce un informe JSON estructurado con guías de remediación

## Salida Esperada

- Informe JSON de hallazgos de escalada de privilegios con puntuaciones de severidad
- Lista de combinaciones de permisos peligrosas por entidad principal
- Resultados de auditoría de políticas con recursos comodín
- Recomendaciones de remediación para cada hallazgo
