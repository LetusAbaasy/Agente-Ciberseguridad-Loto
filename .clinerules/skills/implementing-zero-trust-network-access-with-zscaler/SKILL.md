---
name: implementacion-de-acceso-de-red-zero-trust-con-zscaler
description: Configura Zero Trust Network Access mediante Zscaler Private Access (ZPA) para intermediar conexiones basadas en identidad y conscientes del contexto entre usuarios autenticados y aplicaciones internas a través de Zscaler Zero Trust Exchange, sin ubicar a los usuarios en la red corporativa. Úsese al reemplazar arquitecturas VPN tradicionales con ZTNA o al intermediar acceso seguro por aplicación para usuarios remotos e híbridos mediante Zscaler.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zero-trust
- ztna
- zscaler
- acceso-a-red
- reemplazo-de-vpn
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
---


# Implementación de Acceso de Red Zero Trust con Zscaler

## Requisitos previos

- Comprensión de los principios de zero trust (NIST SP 800-207)
- Familiaridad con proveedores de identidad (Okta, Azure AD, Ping Identity)
- Conocimiento de fundamentos de seguridad de red
- Acceso a un tenant de Zscaler Private Access (ZPA)

## Descripción general

Zero Trust Network Access (ZTNA) reemplaza las arquitecturas VPN tradicionales imponiendo acceso basado en identidad y consciente del contexto a aplicaciones privadas sin ubicar a los usuarios en la red corporativa. Zscaler Private Access (ZPA) es una solución ZTNA líder que intermedia conexiones seguras entre usuarios autenticados y aplicaciones internas a través de la plataforma en la nube Zscaler Zero Trust Exchange.

Esta habilidad cubre el despliegue integral de ZPA, incluida la configuración de conectores, la segmentación de aplicaciones, la configuración de políticas y la integración con proveedores de identidad para verificación continua.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de acceso de red zero trust con Zscaler en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Arquitectura

### Componentes de Zscaler Private Access

1. **Client Connector**: Agente ligero en los endpoints de usuario que establece túneles TLS salientes hacia el ZPA Service Edge más cercano
2. **ZPA Service Edge**: Intermediario alojado en la nube (o Private Service Edge local) que enlaza las conexiones usuario-aplicación tras evaluar la política
3. **App Connector**: Máquina virtual ligera desplegada en el entorno de la aplicación que crea túneles salientes hacia el Service Edge
4. **ZPA Admin Portal**: Consola de gestión centralizada para definir aplicaciones, segmentos y políticas de acceso

### Flujo de Conexión

```
User Device (Client Connector)
    |
    v [Outbound TLS tunnel]
ZPA Service Edge (Policy Evaluation + IdP Auth)
    |
    v [Outbound TLS tunnel]
App Connector --> Internal Application
```

Principio clave: no se requieren conexiones entrantes. Tanto el Client Connector como el App Connector inician únicamente conexiones salientes, eliminando la superficie de ataque de las VPNs tradicionales.

## Conceptos clave

### Segmentos de Aplicación
Definen aplicaciones específicas o grupos de aplicaciones por dirección IP, FQDN, puerto y protocolo. Los segmentos permiten microsegmentación granular en lugar de acceso amplio a la red.

### Políticas de Acceso
Combinan la identidad del usuario, pertenencia a grupos, postura del dispositivo y señales contextuales (ubicación, hora) para conceder o denegar acceso a los segmentos de aplicación.

### Grupos de Servidores
Agrupaciones lógicas de App Connectors que atienden segmentos de aplicación específicos, habilitando alta disponibilidad y distribución geográfica.

### Acceso por Navegador (Browser Access)
ZPA admite acceso basado en navegador sin cliente para aplicaciones web, habilitando ZTNA para dispositivos no gestionados y terceros sin requerir Client Connector.

## Flujo de trabajo

### Fase 1: Configuración de la Base

1. **Configurar la Integración con el Proveedor de Identidad**
   - Navega a Administration > IdP Configuration en el portal de administración de ZPA
   - Añade integración SAML 2.0 u OIDC con tu IdP (Azure AD, Okta, Ping)
   - Configura el aprovisionamiento SCIM para sincronización automática de usuarios y grupos
   - Prueba el flujo de autenticación SSO

2. **Desplegar App Connectors**
   - Aprovisiona VMs de App Connector en cada entorno de aplicación (centro de datos, AWS VPC, Azure VNet)
   - Descarga la clave de aprovisionamiento desde el portal de administración de ZPA
   - Instala y registra el App Connector usando la clave de aprovisionamiento
   - Verifica que el estado del conector muestre "Healthy" en el portal de administración
   - Despliega al menos dos conectores por entorno para alta disponibilidad

3. **Crear Grupos de Servidores**
   - Agrupa los App Connectors por ubicación geográfica o capa de aplicación
   - Configura intervalos de verificación de estado y comportamiento de conmutación por error

### Fase 2: Segmentación de Aplicaciones

4. **Definir Segmentos de Aplicación**
   - Crea segmentos para cada aplicación o grupo lógico
   - Especifica dominios/IPs, puertos y protocolos
   - Asocia los segmentos con los grupos de servidores correspondientes
   - Habilita o deshabilita el acceso por navegador según sea necesario

5. **Crear Grupos de Segmentos**
   - Organiza los segmentos de aplicación en grupos lógicos (p. ej., apps de RR. HH., apps de Finanzas)
   - Usa grupos de segmentos para simplificar la gestión de políticas

### Fase 3: Configuración de Políticas

6. **Configurar Políticas de Acceso**
   - Define reglas que asignen grupos de usuarios a segmentos de aplicación
   - Aplica condiciones: postura del dispositivo, tipo de cliente y atributos SAML
   - Ordena las reglas por prioridad (las más restrictivas primero)
   - Crea reglas de denegación para escenarios de acceso bloqueado

7. **Habilitar Verificaciones de Postura del Dispositivo**
   - Configura perfiles de postura que exijan nivel de parches de SO, cifrado de disco y estado de antivirus
   - Integra con la gestión de endpoints (CrowdStrike, Microsoft Intune, Carbon Black)
   - Asocia los perfiles de postura con las políticas de acceso

### Fase 4: Despliegue de Clientes

8. **Desplegar Client Connector**
   - Empaqueta Zscaler Client Connector con el token de inscripción
   - Despliega mediante MDM (Intune, Jamf, SCCM) o instalación manual
   - Configura el perfil de reenvío para enrutar el tráfico de apps privadas a través de ZPA
   - Prueba la autenticación de usuarios y el acceso a aplicaciones

### Fase 5: Monitoreo y Optimización

9. **Habilitar Registro y Monitoreo**
   - Configura el envío de registros al SIEM (Splunk, Sentinel, QRadar)
   - Configura alertas para infracciones de políticas, estado de conectores y fallos de autenticación
   - Revisa el panel de ZPA Insights para analítica de uso

10. **Refinamiento Iterativo**
    - Analiza los registros de acceso para identificar shadow IT e intentos de acceso no autorizado
    - Refina los segmentos de aplicación según los patrones reales de tráfico
    - Amplía la cobertura desde las aplicaciones piloto hasta el despliegue empresarial completo

## Lista de Verificación de Validación

- [ ] Integración con el proveedor de identidad probada con SSO y sincronización SCIM
- [ ] App Connectors desplegados y con estado saludable en todos los entornos
- [ ] Segmentos de aplicación definidos con IPs/FQDNs, puertos y protocolos correctos
- [ ] Políticas de acceso aplican mínimo privilegio por grupo de usuarios
- [ ] Verificaciones de postura del dispositivo bloquean endpoints no conformes
- [ ] Client Connector desplegado en todos los endpoints gestionados
- [ ] Transmisión de registros al SIEM confirmada con eventos de prueba
- [ ] Conmutación por error probada deshabilitando un App Connector por grupo de servidores
- [ ] Browser Access configurado para apps web que requieren acceso de terceros
- [ ] Plan de desmantelamiento de VPN documentado con procedimientos de reversión

## Referencias

- NIST SP 800-207: Zero Trust Architecture
- CISA Zero Trust Maturity Model v2.0 - Network Pillar
- Zscaler Private Access Architecture Guide
- CSA Software-Defined Perimeter and Zero Trust Specification v2.0
