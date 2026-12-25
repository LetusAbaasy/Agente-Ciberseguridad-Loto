---
name: despliegue-de-perimetro-definido-por-software
description: Despliega un Perímetro Definido por Software (SDP) según la especificación CSA v2.0, configurando Autorización de Paquete Único (SPA), TLS mutuo y componentes de controlador/puerta de enlace SDP para aplicar acceso a la red de confianza cero. Úsala al construir o endurecer arquitectura de red zero trust, implementar infraestructura "invisible" basada en SPA que oculta servicios frente a escaneos no autenticados o cumplir requisitos de cumplimiento para acceso a la red de confianza cero.
domain: ciberseguridad
subdomain: arquitectura-zero-trust
tags:
- zero-trust
- sdp
- perimetro-definido-por-software
- acceso-a-red
- ztna
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1133
- T1078
- T1021
- T1046
- T1190
---

# Despliegue de Perímetro Definido por Software

## Prerrequisitos

- Comprensión de los principios de confianza cero (NIST SP 800-207)
- Conocimiento de la especificación de Perímetro Definido por Software de CSA
- Familiaridad con PKI y autenticación TLS mutua
- Experiencia con arquitectura de seguridad de redes

## Descripción General

Un Perímetro Definido por Software (SDP) implementa confianza cero creando un perímetro aprovisionado dinámicamente y centrado en la identidad alrededor de recursos individuales. Definido por Cloud Security Alliance (CSA), SDP hace que la infraestructura de aplicaciones sea invisible para los usuarios no autorizados mediante un enfoque de "nube oscura" donde los servicios permanecen ocultos hasta que el usuario es autenticado y autorizado. A diferencia de la VPN tradicional, SDP establece conexiones cifradas uno a uno entre usuarios verificados y aplicaciones específicas.

Esta habilidad cubre el despliegue de SDP utilizando la especificación CSA v2.0, la implementación de Autorización de Paquete Único (SPA), la configuración del controlador y la puerta de enlace SDP, y la validación del despliegue frente a los requisitos de NIST SP 800-207.


## Cuándo Usar

- Al desplegar o configurar capacidades de perímetro definido por software en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Prerrequisitos

- Familiaridad con conceptos y herramientas de arquitectura de confianza cero
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Arquitectura

### Componentes SDP (Especificación CSA)

```
┌─────────────────────┐
│ SDP Controller       │
│ - Authentication     │
│ - Authorization      │
│ - Policy management  │
│ - Key management     │
└──────────┬──────────┘
           │
    ┌──────┴──────┐
    │             │
    v             v
┌────────┐  ┌────────────┐
│ IH     │  │ AH         │
│(Client)│  │(Gateway)   │
│        │  │            │
│ SPA    │──│ Protected  │
│ mTLS   │  │ Resources  │
└────────┘  └────────────┘

IH = Initiating Host (User Device)
AH = Accepting Host (Application Gateway)
SPA = Single Packet Authorization
```

### Modelos de Despliegue SDP
1. **Cliente a Puerta de Enlace (Client-to-Gateway)**: El dispositivo de usuario se conecta a través de la puerta de enlace SDP a aplicaciones backend
2. **Cliente a Servidor (Client-to-Server)**: Conexión directa entre usuario y servidor de aplicación
3. **Servidor a Servidor (Server-to-Server)**: Comunicación carga-de-trabajo a carga-de-trabajo mediante SDP
4. **Puerta de Enlace a Puerta de Enlace (Gateway-to-Gateway)**: Conectividad sitio a sitio que reemplaza los túneles VPN tradicionales

## Conceptos Clave

### Autorización de Paquete Único (SPA)
SPA es un mecanismo de seguridad de red en el que la puerta de enlace SDP descarta todos los paquetes TCP/UDP de forma predeterminada. Se debe enviar un único paquete firmado criptográficamente antes de establecer cualquier conexión. La puerta de enlace valida el paquete SPA y solo entonces abre un puerto temporal para la sesión autenticada. Esto hace que la puerta de enlace sea invisible para los escáneres de puertos.

### TLS Mutuo (mTLS)
Tras la validación de SPA, tanto el cliente como el servidor se autentican mutuamente mediante certificados X.509. Esta autenticación bidireccional evita ataques man-in-the-middle y garantiza que ambos extremos estén verificados.

### Aprovisionamiento Dinámico
Las conexiones SDP se aprovisionan bajo demanda según la evaluación de políticas en tiempo real. No existen túneles de red persistentes; cada sesión se autoriza y cifra de forma individual.

## Flujo de Trabajo

### Fase 1: Despliegue del Controlador SDP

1. **Desplegar el Controlador SDP**
   - Instala el controlador SDP en infraestructura endurecida y redundante
   - Configura la integración con PKI para la emisión de certificados
   - Configura el backend de autenticación (LDAP, SAML, OIDC)
   - Configura la base de datos de políticas con definiciones de aplicaciones
   - Habilita el registro de auditoría para todas las decisiones del controlador

2. **Configurar Autenticación**
   - Integra con el IdP empresarial mediante SAML 2.0 u OIDC
   - Configura la inscripción de certificados de dispositivo (SCEP/EST)
   - Habilita los requisitos de autenticación multifactor
   - Configura la verificación de revocación de certificados (OCSP/CRL)

3. **Definir Políticas de Acceso**
   - Mapea usuarios/grupos a aplicaciones autorizadas
   - Define requisitos de postura de dispositivo por aplicación
   - Configura condiciones contextuales (ubicación, hora, nivel de riesgo)
   - Establece la duración de la sesión y los intervalos de reautenticación

### Fase 2: Despliegue de la Puerta de Enlace SDP

4. **Desplegar Hosts Receptores (Gateways)**
   - Instala instancias de puerta de enlace SDP frente a las aplicaciones protegidas
   - Configura reglas de firewall de descarte predeterminado (denegar todo el tráfico entrante)
   - Habilita el receptor SPA en puertos designados
   - Configura mTLS con certificados emitidos por el controlador
   - Configura monitoreo de estado y conmutación por error (failover)

5. **Configurar Definiciones de Aplicaciones**
   - Registra cada aplicación protegida en el controlador
   - Define IPs, puertos y protocolos de los servidores backend
   - Configura balanceo de carga para aplicaciones multi-instancia
   - Configura comprobaciones de salud de la aplicación

### Fase 3: Despliegue de Clientes

6. **Desplegar Hosts Iniciadores (Clientes)**
   - Instala el software cliente SDP en los endpoints de usuario
   - Inscribe certificados de dispositivo mediante aprovisionamiento automatizado
   - Configura la distribución de material de claves SPA
   - Prueba el flujo de autenticación: SPA → mTLS → acceso a aplicación

7. **Validar Flujo de Extremo a Extremo**
   - Verifica que los paquetes SPA sean aceptados por la puerta de enlace
   - Confirma que el apretón de manos mTLS tenga éxito con certificados válidos
   - Prueba el acceso a la aplicación a través del túnel SDP
   - Verifica que el acceso no autorizado esté bloqueado (sin SPA = puerta de enlace invisible)

### Fase 4: Validación Operativa

8. **Pruebas de Seguridad**
   - Escanea puertos de la puerta de enlace SDP para confirmar invisibilidad (todos los puertos deben mostrarse filtrados/cerrados)
   - Intenta conexión sin SPA válido (debe fallar silenciosamente)
   - Prueba con un certificado de cliente revocado (debe denegarse)
   - Intenta movimiento lateral desde una aplicación autorizada hacia otra no autorizada
   - Valida la integridad del registro de auditoría

9. **Monitoreo y Mantenimiento**
   - Configura integración SIEM para registros del controlador y puerta de enlace SDP
   - Configura alertas para intentos fallidos de SPA y errores de certificados
   - Establece un calendario de rotación de certificados
   - Documenta procedimientos de respuesta a incidentes para eventos SDP

## Lista de Verificación de Validación

- [ ] Controlador SDP desplegado con alta disponibilidad (HA) y registro de auditoría
- [ ] Integración con IdP probada con SAML/OIDC y MFA
- [ ] Puertas de enlace SDP desplegadas con firewall de descarte predeterminado
- [ ] Mecanismo SPA validado (puerta de enlace invisible para escaneos de puertos)
- [ ] mTLS establecido entre clientes y puertas de enlace
- [ ] Políticas de acceso aplican menor privilegio por usuario/aplicación
- [ ] Inscripción de certificados de dispositivo automatizada
- [ ] Intentos de acceso no autorizado bloqueados silenciosamente
- [ ] Movimiento lateral entre aplicaciones prevenido
- [ ] Registros transmitidos al SIEM con alertas configuradas
- [ ] Procedimientos de rotación y revocación de certificados probados

## Referencias

- Guía de Arquitectura de Perímetro Definido por Software de CSA v3
- Especificación SDP de CSA v2.0
- NIST SP 800-207: Arquitectura Zero Trust
- Modelo de Madurez Zero Trust de CISA v2.0
- fwknop: Implementación de Autorización de Paquete Único
