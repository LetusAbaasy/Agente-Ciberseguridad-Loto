---
name: realizar-ataque-de-confianza-entre-bosques-de-active-directory
description: Enumera y audita relaciones de confianza entre bosques de Active Directory
  usando Impacket para el análisis de filtrado de SID, extracción de claves de confianza,
  detección de abuso de historial de SID entre bosques y evaluación de tickets Kerberos
  entre reinos. Úsalo en ejercicios de red team en entornos de AD de múltiples bosques
  o al auditar confianzas de bosque frente a escalada de privilegios entre bosques
  y falsificación de tickets de confianza.
domain: cybersecurity
subdomain: red-team
tags:
- active-directory
- confianza-entre-bosques
- impacket
- filtrado-sid
- kerberos
- red-team
- enumeracion-de-confianzas
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1558.003
---

# Ataque de confianza entre bosques de Active Directory

## Descripción general

Las relaciones de confianza entre bosques de Active Directory permiten la autenticación entre límites organizacionales, pero introducen superficie de ataque si están mal configuradas. Esta habilidad utiliza Impacket para enumerar relaciones de confianza, analizar la configuración de filtrado de SID, detectar vectores de abuso de historial de SID, realizar búsquedas de SID entre bosques mediante llamadas RPC LSA/LSAT y evaluar configuraciones de tickets Kerberos entre reinos ante riesgos de falsificación de tickets de confianza.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren ataques de confianza entre bosques de Active Directory
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Python 3.9+ con `impacket` y `ldap3`
- Credenciales de dominio con acceso de lectura a objetos de confianza de AD
- Acceso de red a los controladores de dominio (puertos 389, 445, 88)
- Compromiso autorizado de pruebas de penetración o entorno de laboratorio

> **Aviso legal:** Esta habilidad está destinada únicamente a pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no te pertenecen o para los cuales no tienes permiso por escrito es ilegal y puede violar las leyes de fraude informático.

## Pasos

1. Enumera las relaciones de confianza entre bosques mediante objetos de dominio de confianza en LDAP
2. Consulta los atributos de confianza y el estado del filtrado de SID para cada relación
3. Realiza búsquedas de SID a través de los límites de confianza usando `LsarLookupNames3`
4. Enumera entidades de seguridad externas (foreign security principals) en los dominios de confianza
5. Comprueba la existencia de historial de SID en cuentas entre bosques
6. Evalúa la dirección y transitividad de la confianza para identificar rutas de movimiento lateral
7. Genera un informe de auditoría de seguridad de confianzas con hallazgos de riesgo

## Salida esperada

- Informe JSON que enumere todas las relaciones de confianza, estado del filtrado de SID, entidades externas, dirección/transitividad de la confianza y evaluación de riesgos
- Análisis de rutas de ataque entre bosques con recomendaciones de remediación
