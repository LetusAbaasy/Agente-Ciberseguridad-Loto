---
name: configuración-de-hsm-para-el-almacenamiento-de-claves
description: Configura Módulos de Seguridad Hardware para el almacenamiento criptográfico de claves usando la interfaz estándar PKCS#11, cubriendo generación de claves, firma, cifrado y gestión de claves en HSM físicos y SoftHSM2 para desarrollo. Use cuando se requiera proteger claves criptográficas para que nunca salgan del límite de un dispositivo endurecido, o al construir y probar flujos de trabajo de gestión de claves basados en PKCS#11.
domain: ciberseguridad
subdomain: criptografía
tags:
- criptografía
- hsm
- gestión-de-claves
- pkcs11
- seguridad-hardware
nist_ai_rmf:
- MEDIDA-2.7
- MAP-5.1
- GESTIÓN-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1552.004
- T1555
- T1078
---
# Configuración de HSM para el Almacenamiento de Claves

## Visión General

Los Módulos de Seguridad Hardware (HSM) son dispositivos físicos resistentes a manipulaciones que protegen claves criptográficas y realizan operaciones criptográficas en un entorno endurecido. Las claves almacenadas en un HSM nunca salen del límite del dispositivo, proporcionando el nivel más alto de protección de claves. Esta habilidad cubre la configuración de HSMs usando la interfaz estándar PKCS#11, incluyendo generación de claves, firma, cifrado y gestión de claves utilizando tanto HSM físicos como SoftHSM2 para desarrollo.

## Cuándo Usar

- Cuando se implemente o configure la capacidad de configuración de HSM para el almacenamiento de claves en su entorno
- Cuando se establezcan controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construya o mejore la arquitectura de seguridad en este dominio
- Cuando se realicen evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Configurar SoftHSM2 como proveedor PKCS#11 para desarrollo
- Generar y gestionar claves dentro del HSM mediante PKCS#11
- Realizar operaciones criptográficas (firmar, verificar, cifrar, descifrar) usando claves residentes en el HSM
- Implementar operaciones de autoridad certificadora respaldadas por HSM
- Configurar políticas de acceso a claves y autenticación de usuarios
- Interfaz con servicios de HSM en la nube (AWS CloudHSM, Azure)

## Conceptos Clave

### Niveles de Cumplimiento del HSM

| Nivel FIPS | Protección | Caso de Uso |
|-----------|-----------|------------|
| Nivel 1 de FIPS 140-2 | Solo software | Desarrollo |
| Nivel 2 de FIPS 140-2 | Evidencia de manipulación, autenticación basada en roles | Producción general |
| Nivel 3 de FIPS 140-2 | Resistente a manipulaciones, autenticación basada en identidad | Financiero, gubernamental |
| Nivel 4 de FIPS 140-2 | Respuesta física ante manipulación | Militar, clasificado |

### Arquitectura PKCS#11

```
Application --> PKCS#11 API --> HSM Provider --> Hardware HSM
                                    |
                              (SoftHSM2 for dev)
```

### Objetos Clave en PKCS#11

| Tipo de Objeto | Descripción | Operaciones |
|----------------|-------------|------------|
| CKO_SECRET_KEY | Claves simétricas (AES) | Cifrar, Descifrar, Envolver |
| CKO_PUBLIC_KEY | Claves públicas (RSA, EC) | Verificar, Cifrar, Envolver |
| CKO_PRIVATE_KEY | Claves privadas (RSA, EC) | Firmar, Descifrar, Desenvolver |
| CKO_CERTIFICATE | Certificados X.509 | Almacenamiento, recuperación |

## Consideraciones de Seguridad

- Nunca exporte claves privadas desde el HSM (use CKA_EXTRACTABLE=False)
- Use slots/particiones separados para diferentes aplicaciones
- Implemente ceremonia de clave multi-personal para claves raíz de CA
- Active registro de auditoría para todas las operaciones del HSM
- Implemente respaldo y recuperación ante desastres del HSM
- Utilice PINs fuertes y habilite el PIN del Oficial de Seguridad (SO)