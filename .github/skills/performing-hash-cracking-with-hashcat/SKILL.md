---
name: realizacion-descifrado-hashes-con-hashcat
description: Descifra hashes de contraseñas con Hashcat, cubriendo la identificación
  del tipo de hash, modos de ataque de diccionario/fuerza bruta/basados en reglas,
  creación de reglas personalizadas, evaluación comparativa de GPU e informes de fortaleza
  de contraseñas y cumplimiento. Úsalo para pruebas de penetración autorizadas o auditorías
  de seguridad que necesiten evaluar la fortaleza de las contraseñas o descifrar hashes
  capturados.
domain: cybersecurity
subdomain: cryptography
tags:
- criptografia
- descifrado-de-hashes
- seguridad-de-contrasenas
- hashcat
- pruebas-de-penetracion
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
---
# Realización de Descifrado de Hashes con Hashcat

## Descripción General

El descifrado de hashes es una habilidad esencial para evaluadores de penetración y auditores de seguridad al evaluar la fortaleza de las contraseñas. Hashcat es la herramienta de recuperación de contraseñas más rápida del mundo, compatible con más de 300 tipos de hash con aceleración por GPU. Esta habilidad cubre el uso de Hashcat para auditorías autorizadas de contraseñas, la comprensión de los modos de ataque, la creación de conjuntos de reglas eficaces y la generación de informes de análisis de hashes. Esto es estrictamente para pruebas de penetración autorizadas y evaluación de políticas de contraseñas.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen descifrado de hashes con Hashcat
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Identificar tipos de hash a partir de hashes capturados
- Ejecutar ataques de diccionario, fuerza bruta y basados en reglas
- Crear reglas personalizadas de Hashcat para descifrado dirigido
- Analizar la fortaleza de las contraseñas a partir de los resultados del descifrado
- Generar informes de cumplimiento sobre la eficacia de las políticas de contraseñas
- Evaluar comparativamente el rendimiento de la GPU para el descifrado de hashes

## Conceptos Clave

### Modos de Ataque de Hashcat

| Modo | Indicador | Descripción | Caso de Uso |
|------|-----------|-------------|-------------|
| Diccionario | `-a 0` | Ataque por lista de palabras | Patrones de contraseñas conocidos |
| Combinación | `-a 1` | Combinar dos listas de palabras | Contraseñas compuestas |
| Fuerza bruta | `-a 3` | Enumeración basada en máscaras | Contraseñas cortas |
| Basado en reglas | `-a 0 -r` | Diccionario + reglas de transformación | Variaciones complejas |
| Híbrido | `-a 6/7` | Lista de palabras + máscara | Contraseñas con números añadidos |

### Tipos de Hash Comunes

| Modo de Hash | Tipo | Uso de Ejemplo |
|--------------|------|----------------|
| 0 | MD5 | Aplicaciones web heredadas |
| 100 | SHA-1 | Sistemas heredados |
| 1000 | NTLM | Credenciales de Windows |
| 1800 | sha512crypt | Linux `/etc/shadow` |
| 3200 | bcrypt | Aplicaciones web modernas |
| 13100 | Kerberos TGS-REP | Active Directory |

## Consideraciones de Seguridad

- Realizar únicamente descifrado de hashes con autorización explícita por escrito
- Proteger todos los datos de hashes capturados en tránsito y en reposo
- Informar de inmediato todas las contraseñas descifradas a los propietarios de los activos
- Utilizar los resultados para mejorar las políticas de contraseñas, no para explotar usuarios
- Destruir los datos de contraseñas descifradas al concluir el encargo
- Seguir las reglas de enfrentamiento (*rules of engagement*) para el alcance de la prueba de penetración

## Criterios de Validación

- [ ] La identificación del tipo de hash es correcta
- [ ] El ataque de diccionario descifra contraseñas débiles
- [ ] El ataque basado en reglas descifra contraseñas que cumplen con la política
- [ ] El ataque de máscara descifra contraseñas cortas
- [ ] El informe de resultados muestra la distribución de la fortaleza de las contraseñas
- [ ] Todas las operaciones se realizaron dentro del alcance autorizado
