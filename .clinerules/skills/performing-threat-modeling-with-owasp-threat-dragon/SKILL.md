---
name: modelado-de-amenazas-con-owasp-threat-dragon
description: >-
  Utiliza OWASP Threat Dragon (web o escritorio) para construir diagramas de flujo de datos,
  identificar amenazas con las metodologías STRIDE, LINDDUN, CIA, DIE o PLOT4ai
  mediante su motor de reglas de autogeneración y producir informes de modelado de amenazas en PDF.
  Úsese durante la revisión de diseño seguro de la arquitectura de una aplicación para construir un
  modelo de amenazas formal y documentar mitigaciones para el cumplimiento de GRC.
domain: cybersecurity
subdomain: devsecops
tags:
- modelado-amenazas
- owasp
- threat-dragon
- stride
- linddun
- diseno-seguro
- dfd
- flujo-datos
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195
- T1554
- T1059.004
---

# Realización de modelado de amenazas con OWASP Threat Dragon

## Descripción general

OWASP Threat Dragon es una herramienta de código abierto para modelado de amenazas que permite a los equipos de seguridad y desarrolladores crear diagramas de modelos de amenazas, identificar amenazas utilizando metodologías establecidas (STRIDE, LINDDUN, CIA, DIE, PLOT4ai) y generar informes completos. Threat Dragon se ejecuta tanto como aplicación web como de escritorio (Windows, macOS, Linux), permitiendo que equipos distribuidos trabajen de forma colaborativa en modelos de amenazas. La versión 2.x ofrece creación de diagramas mediante arrastrar y soltar, un motor de reglas de autogeneración de amenazas y mitigaciones, y exportación de informes en PDF para documentación y cumplimiento de GRC.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren modelado de amenazas con OWASP Threat Dragon
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Aplicación de escritorio o instancia web de OWASP Threat Dragon
- Comprensión de la notación de diagramas de flujo de datos (DFD)
- Familiaridad con la clasificación de amenazas STRIDE o LINDDUN
- Documentación de arquitectura de la aplicación y diagramas de red
- Acceso a partes interesadas para sesiones de revisión de diseño

## Metodologías de modelado de amenazas

### STRIDE

| Categoría | Tipo de amenaza | Descripción | Ejemplo |
|-----------|-----------------|-------------|---------|
| S | Spoofing (Suplantación) | Hacerse pasar por un usuario o sistema | Tokens de sesión robados |
| T | Tampering (Manipulación) | Modificar datos en tránsito o en reposo | Inyección SQL alterando registros |
| R | Repudiation (Repudio) | Negar que ocurrió una acción | Falta de registros de auditoría |
| I | Information Disclosure (Divulgación de información) | Exponer datos sensibles | API devolviendo campos excesivos |
| D | Denial of Service (Denegación de servicio) | Dejar un servicio no disponible | Ataque de agotamiento de recursos |
| E | Elevation of Privilege (Elevación de privilegios) | Obtener acceso no autorizado | Control de acceso roto |

### LINDDUN (Enfocada en privacidad)

| Categoría | Tipo de amenaza | Descripción |
|-----------|-----------------|-------------|
| L | Linkability (Vinculabilidad) | Asociar elementos de datos entre contextos |
| I | Identifiability (Identificabilidad) | Identificar a un individuo a partir de datos |
| N | Non-repudiation (No repudio) | Incapacidad de negar una acción (riesgo de privacidad) |
| D | Detectability (Detectabilidad) | Determinar si existen datos sobre un sujeto |
| D | Disclosure (Divulgación) | Exponer información personal |
| U | Unawareness (Desconocimiento) | Usuario no consciente de la recopilación de datos |
| N | Non-compliance (Incumplimiento) | Violar regulaciones de privacidad |

## Flujo de trabajo

### Paso 1 --- Instalar Threat Dragon

**Aplicación de escritorio:**
Descargue el instalador desde la página de [versiones de OWASP Threat Dragon](https://github.com/OWASP/threat-dragon/releases) para Windows (.exe), macOS (.dmg) o Linux (.AppImage/.deb/.rpm).

**Aplicación web (Docker):**
```bash
docker run -p 3000:3000 \
  -e ENCRYPTION_JWT_SIGNING_KEY=$(openssl rand -hex 32) \
  -e ENCRYPTION_JWT_REFRESH_SIGNING_KEY=$(openssl rand -hex 32) \
  -e ENCRYPTION_KEYS='[{"isPrimary":true,"id":0,"value":"'$(openssl rand -hex 16)'"}]' \
  -e NODE_ENV=production \
  owasp/threat-dragon:latest
```

### Paso 2 --- Definir el alcance

Antes de crear los diagramas, documente el alcance:
- Nombre y descripción del sistema
- Activos a proteger (datos de usuarios, credenciales, información de pago)
- Dependencias externas (APIs de terceros, servicios en la nube)
- Requisitos de cumplimiento (GDPR, HIPAA, PCI DSS)
- Límites de confianza (segmentos de red, zonas de autenticación)

### Paso 3 --- Crear diagramas de flujo de datos

En Threat Dragon, cree un nuevo modelo de amenazas y agregue diagramas usando los siguientes elementos DFD:

**Procesos**: Aplicaciones, microservicios y endpoints de API que transforman datos. Representados como círculos o rectángulos redondeados.

**Almacenes de datos (Data Stores)**: Bases de datos, sistemas de archivos, cachés y colas de mensajes que persisten datos. Representados como líneas paralelas.

**Entidades externas**: Usuarios, sistemas externos y servicios de terceros fuera del límite de confianza. Representados como rectángulos.

**Flujos de datos**: Canales de comunicación entre elementos que muestran la dirección de los datos. Representados como flechas con etiquetas que describen los datos.

**Límites de confianza (Trust Boundaries)**: Líneas discontinuas que separan zonas con diferentes niveles de confianza (internet/DMZ/red interna, usuario/administrador).

### Paso 4 --- Identificar amenazas

Para cada elemento DFD, aplique la metodología STRIDE:

| Tipo de elemento | Categorías STRIDE aplicables |
|------------------|------------------------------|
| Entidad externa | Spoofing, Repudiation |
| Proceso | Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege |
| Almacén de datos | Tampering, Information Disclosure, DoS |
| Flujo de datos | Tampering, Information Disclosure, DoS |

El motor de reglas de Threat Dragon sugiere amenazas automáticamente según el tipo de elemento. Revise cada sugerencia y márquela como:
- **Mitigada**: Los controles existentes abordan la amenaza
- **No aplicable**: La amenaza no aplica a este contexto
- **Abierta**: La amenaza debe abordarse (asigne prioridad y responsable)

### Paso 5 --- Definir mitigaciones

Para cada amenaza abierta, documente:
- Estrategia de mitigación (prevenir, detectar, responder, transferir)
- Controles técnicos específicos (cifrado, autenticación, limitación de tasa)
- Responsable de la implementación
- Prioridad y plazo para la remediación

### Paso 6 --- Generar informes

Threat Dragon produce informes en PDF que contienen:
- Resumen ejecutivo del modelo de amenazas
- Diagramas de flujo de datos con anotaciones
- Inventario de amenazas con calificaciones de severidad
- Estado de mitigación y recomendaciones
- Mapeo de cumplimiento cuando corresponda

### Paso 7 --- Integrar en el SDLC

- Realice modelado de amenazas durante la fase de diseño de nuevas funcionalidades
- Actualice los modelos de amenazas cuando ocurran cambios de arquitectura
- Revise los modelos de amenazas durante las revisiones de diseño de seguridad
- Almacene los archivos del modelo de amenazas en control de versiones junto con el código
- Haga referencia a los hallazgos del modelo de amenazas en los criterios de aceptación de seguridad

## Formato de archivo del modelo de amenazas

Threat Dragon utiliza formato JSON para los modelos de amenazas, lo que permite control de versiones y manipulación programática:

```json
{
  "version": "2.2.0",
  "summary": {
    "title": "E-Commerce Application",
    "owner": "Security Team",
    "description": "Threat model for the checkout flow"
  },
  "detail": {
    "contributors": [
      {"name": "Security Architect"}
    ],
    "diagrams": [
      {
        "id": 0,
        "title": "Checkout Flow",
        "diagramType": "STRIDE",
        "cells": []
      }
    ]
  }
}
```

## Integración con CycloneDX TMBOM

Threat Dragon participa en la iniciativa CycloneDX Threat Model Bill of Materials (TMBOM), lo que permite exportar a un formato común consumible por otras herramientas de modelado de amenazas y plataformas GRC, evitando la dependencia de un proveedor.

## Mejores prácticas

1. **Comenzar simple**: Inicie con DFDs de alto nivel (Nivel 0) antes de descomponer en diagramas detallados
2. **Involucrar a los desarrolladores**: Incluya al equipo de desarrollo en las sesiones de modelado para una evaluación realista
3. **Limitar la duración de las sesiones**: Restrinja las sesiones iniciales a 90 minutos e itere en sesiones de seguimiento
4. **Priorizar por riesgo**: Use calificaciones de severidad (Crítica, Alta, Media, Baja) para priorizar mitigaciones
5. **Documentos vivos**: Trate los modelos de amenazas como documentos vivos que evolucionan con el sistema
6. **Automatizar donde sea posible**: Use el motor de reglas para la generación inicial y luego refine manualmente

## Referencias

- [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/)
- [Repositorio de GitHub de Threat Dragon](https://github.com/OWASP/threat-dragon)
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [Modelo de amenazas STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [Modelado de amenazas de privacidad LINDDUN](https://www.linddun.org/)
