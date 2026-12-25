---
name: realizacion-integracion-modulo-seguridad-hardware
description: Integra Módulos de Seguridad de Hardware (HSM) a través de la interfaz
  PKCS#11 utilizando python-pkcs11, realizando generación de claves, firma, cifrado,
  verificación y consultas de tokens/ranuras contra SoftHSM2, AWS CloudHSM o YubiHSM2.
  Úsalo al implementar gestión de claves respaldada por HSM o al validar la configuración
  de HSM para el cumplimiento de FIPS 140-2/3.
domain: cybersecurity
subdomain: cryptography
tags:
- HSM
- PKCS11
- CloudHSM
- YubiHSM2
- gestion-de-claves
- operaciones-criptograficas
- seguridad-de-hardware
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
- T1078.004
- T1530
---

# Realización de Integración con Módulo de Seguridad de Hardware

## Descripción General

Los Módulos de Seguridad de Hardware (HSM) proporcionan almacenamiento y operaciones de claves criptográficas resistentes a la manipulación. Esta habilidad cubre la integración con HSM a través de la interfaz estándar PKCS#11 usando `python-pkcs11`, realizando operaciones de generación de claves, firma, cifrado y verificación, consultando información de tokens y ranuras, y validando la configuración del HSM para el cumplimiento de los requisitos FIPS 140-2/3.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen la integración de módulos de seguridad de hardware
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Dispositivo HSM o HSM de software (SoftHSM2 para pruebas)
- Biblioteca compartida PKCS#11 (`.so`/`.dll`) para el proveedor de HSM
- Python 3.9+ con `python-pkcs11`
- Token inicializado con PIN de SO y PIN de usuario
- Para AWS CloudHSM: proveedor `cloudhsm-pkcs11` configurado

## Pasos

1. Cargar la biblioteca PKCS#11 y enumerar las ranuras y tokens disponibles
2. Abrir sesión y autenticarse con el PIN de usuario
3. Generar pares de claves RSA de 2048 bits o EC P-256 en el HSM
4. Realizar firma y verificación usando claves en el dispositivo
5. Listar todos los objetos (claves, certificados) almacenados en el token
6. Consultar la lista de mecanismos para verificar los algoritmos compatibles
7. Generar un informe de cumplimiento con el inventario de claves y auditoría de algoritmos

## Salida Esperada

- Informe JSON que enumere las ranuras HSM, tokens, claves almacenadas, mecanismos compatibles y estado de cumplimiento
- Resultados de las pruebas de firma con metadatos de claves y detalles de algoritmos
