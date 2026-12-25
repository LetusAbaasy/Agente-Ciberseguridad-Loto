---
name: configuración-de-microsegmentación-para-zero-trust
description: Configura políticas de microsegmentación para enfoque de acceso mínimo entre cargas de trabajo utilizando herramientas como VMware NSX, Illumio y Calico, previniendo movimiento lateral en arquitecturas de zero trust. Utiliza al diseñar o implementar microsegmentación de red como parte de una arquitectura de zero trust alineada con NIST SP 800-207.
domain: ciberseguridad
subdomain: arquitectura-de-zero-trust
tags:
- zero-trust
- microsegmentación
- acceso-red
- movimiento-lateral
- seguridad-red
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1021
- T1210
- T1570
- T1046
- T1018
---

# Configuración de Microsegmentación para Zero Trust

## Requisitos previos

- Conocimiento de los principios de zero trust (NIST SP 800-207)
- Conocimiento de conceptos de segmentación de red
- Familiaridad con tecnologías de firewall y SDN
- Experiencia con VMware NSX, Illumio, Guardicore o Cisco ACI

## Visión general

La microsegmentación divide una red en zonas de seguridad granulares, imponiendo acceso mínimo entre cargas de trabajo a nivel de aplicación en lugar de depender de la segmentación basada en VLAN tradicional. En una arquitectura de zero trust, la microsegmentación elimina la confianza implícita entre cargas de trabajo dentro del mismo segmento de red, impidiendo el movimiento lateral incluso después de que un atacante obtenga acceso inicial.

Esta habilidad cubre el diseño de políticas de microsegmentación usando identidad de carga de trabajo, la implementación de enfoque basado en host y red, y la validación de la efectividad de la segmentación con herramientas como Illumio Core y VMware NSX.


## Cuándo usar

- Al desplegar o configurar microsegmentación para capacidades de zero trust en tu entorno
- Al establecer controles de seguridad alineados a requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos de arquitectura de zero trust y herramientas
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Arquitectura

### Modelos de Microsegmentación

1. **Basado en red (VMware NSX, Cisco ACI)**: Reglas de firewall distribuidas aplicadas al nivel del hipervisor o fabrica de red
2. **Basado en host (Illumio, Guardicore)**: Enfoque basado en agentes a nivel del sistema operativo usando reglas iptables/WFP
3. **Basado en contenedores (Calico, Cilium)**: Políticas de red aplicadas al nivel del pod/contenedor en Kubernetes
4. **Basado en aplicación (Zscaler Workload Segmentation)**: Segmentación basada en identidad de software en lugar de direcciones IP

### Puntos de Enfoque

```
Traditional Segmentation        Microsegmentation
┌─────────────────┐            ┌──────────────────────┐
│  VLAN 10        │            │  Workload A ←policy→ │
│  ┌───┐ ┌───┐   │            │  Workload B ←policy→ │
│  │ A │ │ B │   │            │  Workload C ←policy→ │
│  └───┘ └───┘   │            │  Workload D ←policy→ │
│  (trust each    │            │  (zero trust between  │
│   other)        │            │   every pair)         │
└─────────────────┘            └──────────────────────┘
```

## Conceptos Clave

### Mapeo de Dependencias de Aplicaciones
Antes de crear políticas de segmentación, descubre los flujos de comunicación reales entre cargas de trabajo usando telemetría de tráfico. Herramientas como Illumio, Guardicore y AppDynamics proporcionan mapas de dependencia de aplicaciones que muestran qué cargas de trabajo comunican, por qué puertos y con qué frecuencia.

### Modelado de Políticas
Elabora políticas en modo monitor/visibilidad antes de la aplicación. Esto permite validar que las reglas propuestas no rompan el tráfico legítimo mientras identifica rutas de comunicación innecesarias o riesgosas.

### Política Basada en Etiquetas
La microsegmentación moderna utiliza etiquetas (rol, aplicación, entorno, ubicación) en lugar de reglas basadas en IP. Las políticas basadas en etiquetas son portables entre entornos y sobreviven a cambios de IP durante migraciones.

### Aislamiento por Anillos
Aisla aplicaciones críticas (entorno de datos de tarjetas PCI, sistemas financieros SWIFT, datos de salud PHI) con políticas de lista blanca estrictas que deniegan todo tráfico no explícitamente permitido.

## Flujo de Trabajo

### Fase 1: Descubrimiento y Mapeo

1. **Desplegar Agentes de Visibilidad**
   - Instalar agentes ligeros en todas las cargas de trabajo (servidores, VMs, contenedores)
   - Configurar los agentes para reportar telemetría de tráfico en tiempo real al panel de gestión
   - Permitir 2-4 semanas de recolección de tráfico para construir un mapa completo de flujos

2. **Construir Mapa de Dependencia de Aplicaciones**
   - Revisar los flujos de comunicación auto-descubiertos en el panel de gestión
   - Identificar capas de aplicaciones: servidores web, servidores de aplicación, bases de datos, middleware
   - Mapear rutas de comunicación legítimas y marcar conexiones inesperadas
   - Documentar flujos de datos para alcance de cumplimiento (PCI, HIPAA)

3. **Asignar Etiquetas**
   - Crear una taxonomía de etiquetado: Rol (web, app, db), Aplicación (ERP, CRM), Entorno (prod, dev, staging), Ubicación (dc1, aws-east)
   - Aplicar etiquetas a todas las cargas de trabajo mediante el panel de gestión o API
   - Validar la precisión de las etiquetas frente al CMDB y entrada del propietario de aplicaciones

### Fase 2: Diseño de Políticas

4. **Definir Zonas de Segmentación**
   - Aislamiento por entorno: Producción no puede comunicarse con Desarrollo
   - Aislamiento por capa: Capa de base de datos solo acepta conexiones desde la capa de aplicación
   - Aislamiento por aplicación: Aplicaciones PCI aisladas de cargas de trabajo no-PCI
   - Acceso administrativo: Los servidores de salto son el único camino de gestión

5. **Crear Políticas de Lista Blanca**
   - Para cada aplicación, define reglas explícitas de permitido para comunicación requerida
   - Usa reglas basadas en etiquetas en lugar de IP donde sea posible
   - Incluye restricciones a nivel de proceso donde sea compatible (por ejemplo, solo httpd en puerto 443)
   - Establece default-deny para toda comunicación no listada

6. **Modelar Políticas en Modo Prueba**
   - Habilita las políticas en modo visibilidad/prueba (no se aplican)
   - Monitorea tráfico que sería bloqueado legítimamente
   - Refina las políticas según resultados de prueba durante 1-2 semanas
   - Obtiene aprobación del propietario de la aplicación antes de la aplicación

### Fase 3: Aplicación

7. **Aplicar Incrementalmente**
   - Comienza con la aplicación más aislada y de menor riesgo
   - Cambia el modo de política de prueba a modo de aplicación
   - Monitorea problemas de aplicaciones durante las primeras 24-48 horas
   - Procede a la siguiente aplicación tras validación

8. **Validar Segmentación**
   - Ejecuta pruebas de penetración intentando movimiento lateral entre segmentos
   - Verifica que el tráfico bloqueado genere alertas en el panel de gestión
   - Prueba procedimientos de emergencia (break-glass)
   - Documenta estado de aplicación para cada zona de segmentación

### Fase 4: Mantenimiento Operativo

9. **Gestión Continua de Políticas**
   - Integra con CI/CD: etiqueta automáticamente nuevas cargas de trabajo desde pipelines de despliegue
   - Revisa violaciones de políticas semanalmente e investiga anomalías
   - Actualiza políticas cuando cambien aplicaciones o se desplieguen nuevos servicios
   - Realiza revisiones trimestrales de efectividad de segmentación

## Lista de Verificación de Validación

- [ ] Agentes desplegados en todas las cargas de trabajo en alcance
- [ ] Mapa de dependencia de aplicaciones revisado y aprobado por propietarios de aplicaciones
- [ ] Etiquetas asignadas y validadas frente al CMDB
- [ ] Políticas modeladas en modo prueba sin falsos positivos durante 2+ semanas
- [ ] Políticas aplicadas incrementalmente con monitoreo
- [ ] Default-deny activo para todas las zonas segmentadas
- [ ] Pruebas de movimiento lateral confirman bloqueo de tráfico no autorizado
- [ ] Alertas configuradas para violaciones de políticas
- [ ] Procedimiento break-glass documentado y probado
- [ ] Aprobación del auditor de cumplimiento para entornos regulados

## Referencias

- NIST SP 800-207: Arquitectura de Zero Trust
- Modelo de madurez de Zero Trust de CISA v2.0 - Pilares de Red
- Guía de Administración de Illumio Core
- Guía de Configuración del Firewall Distribuido de VMware NSX
- Marco de Forrester Zero Trust eXtended (ZTX)