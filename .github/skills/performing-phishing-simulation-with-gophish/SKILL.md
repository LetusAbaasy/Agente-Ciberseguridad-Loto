---
name: realizacion-de-simulacion-de-phishing-con-gophish
description: Despliega y ejecuta campañas autorizadas de concientización contra phishing con GoPhish, cubriendo la configuración del panel de administración, perfiles de envío SMTP, creación de plantillas de correo y páginas de aterrizaje, grupos de usuarios objetivo e informes de campaña para medir tasas de clics y envío de credenciales. Úsalo al planificar o ejecutar una simulación de phishing para pruebas de concientización de seguridad de empleados o para medir la susceptibilidad a la ingeniería social.
domain: cybersecurity
subdomain: phishing-defense
tags:
- phishing
- seguridad-del-correo
- ingenieria-social
- dmarc
- concientizacion
- gophish
- simulacion
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566
- T1598
- T1534
- T1036
mitre_f3:
  tactics:
  - resource-development
  - initial-access
  - reconnaissance
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: F1031
    name: Impersonate Account Holder
    tactic: initial-access
    source: f3
---
# Realización de simulación de phishing con GoPhish

## Descripción general
GoPhish es un marco de simulación de phishing de código abierto utilizado por los equipos de seguridad para realizar campañas autorizadas de concientización sobre phishing. Ofrece gestión de campañas, creación de plantillas de correo electrónico, clonación de páginas de aterrizaje e informes completos. Esta habilidad cubre el despliegue de GoPhish, la creación de escenarios de phishing realistas y el análisis de los resultados de las campañas para medir y mejorar la resiliencia organizacional.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren simulaciones de phishing con GoPhish
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos
- Binario o imagen Docker de GoPhish (https://github.com/gophish/gophish)
- Servidor SMTP o retransmisor (relay) para el envío de correos de prueba
- Autorización por escrito de la gerencia para la simulación de phishing
- Lista de correos objetivo (aprobada por RR. HH.)
- Certificado SSL/TLS para las páginas de aterrizaje
- Python 3.8+ para scripts de automatización

## Conceptos clave

### Arquitectura de GoPhish
- **Panel de administración**: Interfaz web para la gestión de campañas (puerto predeterminado 3333)
- **Servidor de phishing**: Sirve las páginas de aterrizaje y rastrea los clics (puertos predeterminados 80/443)
- **Configuración SMTP**: Perfil de envío para el correo saliente
- **Motor de campañas**: Orquesta la entrega de correos, el seguimiento y la generación de informes

### Componentes de la campaña
1. **Perfil de envío**: Configuración del servidor SMTP para el correo saliente
2. **Plantilla de correo electrónico**: Contenido del correo de phishing con seguimiento
3. **Página de aterrizaje**: Página falsa a la que se dirige a los usuarios
4. **Grupo de usuarios**: Destinatarios objetivo de la campaña
5. **Campaña**: Combina todos los componentes junto con la programación

## Flujo de trabajo

### Paso 1: Desplegar GoPhish
```bash
# Docker deployment
docker pull gophish/gophish
docker run -d --name gophish -p 3333:3333 -p 8080:80 gophish/gophish

# Or binary deployment
wget https://github.com/gophish/gophish/releases/latest/download/gophish-v0.12.1-linux-64bit.zip
unzip gophish-v0.12.1-linux-64bit.zip
chmod +x gophish
./gophish
```

### Paso 2: Configurar el perfil de envío
- Nombre: "Internal Mail Server"
- Remitente SMTP: `awareness-test@yourdomain.com`
- Host: `smtp.yourdomain.com:587`
- Usuario/Contraseña: Credenciales de la cuenta de servicio
- Habilitar TLS

### Paso 3: Crear la plantilla de correo electrónico
- Usar escenarios realistas: restablecimiento de contraseña, notificación de TI o actualización de RR. HH.
- Incluir el píxel de seguimiento de GoPhish: `{{.Tracker}}`
- Incluir el enlace de phishing: `{{.URL}}`
- Personalizar con `{{.FirstName}}`, `{{.LastName}}` y `{{.Position}}`

### Paso 4: Crear la página de aterrizaje
- Clonar una página de inicio de sesión legítima mediante la función de importación de GoPhish
- Habilitar la captura de credenciales (solo para pruebas autorizadas)
- Configurar la redirección a una página de capacitación después del envío
- Agregar un certificado SSL para HTTPS

### Paso 5: Importar usuarios y lanzar la campaña
- Importar un CSV con: First Name, Last Name, Email, Position
- Establecer la programación de la campaña (escalonar los envíos para evitar la detección)
- Lanzar y monitorear en tiempo real

### Paso 6: Analizar los resultados con process.py
Usar el script de automatización para extraer los datos de la campaña mediante la API de GoPhish y generar informes analíticos detallados.

## Herramientas y recursos
- **GoPhish**: https://getgophish.com/
- **Documentación de la API de GoPhish**: https://docs.getgophish.com/api-documentation/
- **GoPhish en GitHub**: https://github.com/gophish/gophish
- **Evilginx2** (para pruebas avanzadas de AiTM): https://github.com/kgretzky/evilginx2
- **King Phisher**: https://github.com/rsmusllp/king-phisher

## Validación
- Desplegar correctamente GoPhish y acceder al panel de administración
- Crear y enviar un correo de phishing de prueba a un buzón de prueba
- Capturar credenciales simuladas en la página de aterrizaje
- Generar el informe de la campaña con tasas de apertura, clics y envíos
- Redirigir a los usuarios a la capacitación de concientización tras interactuar