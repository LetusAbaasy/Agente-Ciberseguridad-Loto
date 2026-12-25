---
name: implementacion-de-prueba-de-conocimiento-cero-para-autenticacion
description: Implementa el protocolo de identificación de Schnorr y una Prueba de Contraseña de Conocimiento Cero (ZKPP) simplificada sobre el problema del logaritmo discreto, permitiendo que un demostrador se autentique probando el conocimiento de un secreto sin revelarlo nunca al servidor. Úsese al diseñar o construir autenticación sin contraseñas ni exposición de secretos, o cuando un servidor deba verificar la credencial de un usuario sin aprender ni almacenar el secreto subyacente.
domain: cybersecurity
subdomain: cryptography
tags:
- criptografia
- prueba-de-conocimiento-cero
- autenticacion
- privacidad
- zkp
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
---

# Implementación de Prueba de Conocimiento Cero para Autenticación

## Descripción general

Las Pruebas de Conocimiento Cero (ZKP, por sus siglas en inglés) permiten que un demostrador acredite el conocimiento de un secreto (como una contraseña o clave privada) sin revelar el secreto en sí. Esta habilidad implementa el protocolo de identificación de Schnorr y una prueba simplificada ZKPP (Zero-Knowledge Password Proof) mediante el problema del logaritmo discreto, permitiendo una autenticación en la que el servidor nunca conoce la contraseña del usuario.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de prueba de conocimiento cero para autenticación en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Implementar el protocolo de identificación de Schnorr para autenticación ZKP
- Construir una ZKP no interactiva mediante la heurística de Fiat-Shamir
- Implementar una prueba de contraseña de conocimiento cero (ZKPP)
- Demostrar las propiedades de completitud, solidez y conocimiento cero
- Comparar la autenticación ZKP con la verificación tradicional de contraseñas

## Conceptos clave

### Propiedades de las ZKP

| Propiedad | Descripción |
|----------|------------|
| Completitud | Un demostrador honesto siempre convence a un verificador honesto |
| Solidez | Un demostrador deshonesto no puede convencer al verificador (salvo con probabilidad despreciable) |
| Conocimiento Cero | El verificador no aprende nada más allá de la veracidad de la afirmación |

### Protocolo de Schnorr

1. **Configuración**: Generador público $g$, primo $p$, $q$ (orden de $g$)
2. **Registro**: El demostrador calcula $y = g^x \bmod p$ (clave pública a partir del secreto $x$)
3. **Compromiso**: El demostrador envía $t = g^r \bmod p$ ($r$ aleatorio)
4. **Desafío**: El verificador envía un $c$ aleatorio
5. **Respuesta**: El demostrador envía $s = r + c \cdot x \bmod q$
6. **Verificación**: Comprobar que $g^s \equiv t \cdot y^c \pmod p$

## Consideraciones de seguridad

- Utiliza generadores de números aleatorios criptográficamente seguros
- El desafío debe ser impredecible (desde la perspectiva del verificador)
- Para pruebas no interactivas, usa Fiat-Shamir con una función hash resistente a colisiones
- ZKP por sí sola no proporciona secreto perfecto hacia adelante (forward secrecy); combínala con TLS

## Criterios de validación

- [ ] El demostrador honesto siempre verifica correctamente (completitud)
- [ ] Una respuesta aleatoria sin el secreto no verifica (solidez)
- [ ] El servidor nunca recibe el valor secreto
- [ ] La prueba no interactiva es verificable fuera de línea
- [ ] Múltiples autenticaciones producen transcripciones distintas
- [ ] El protocolo resiste ataques de repetición (replay)
