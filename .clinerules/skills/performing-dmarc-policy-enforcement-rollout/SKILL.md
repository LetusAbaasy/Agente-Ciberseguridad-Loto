---
name: performing-dmarc-policy-enforcement-rollout
description: Ejecute un despliegue gradual de DMARC mediante el inventario de las fuentes de envío, la configuración
  de la alineación de SPF/DKIM y la progresi?n de la política DNS desde el monitoreo p=none, pasando por p=quarantine,
  hasta la aplicación de p=reject, garantizando que todas las fuentes legítimas de correo electrónico se autentiquen antes
  de bloquear a los remitentes no autorizados. ?selo al implementar o avanzar en la postura de una organización
  contra la suplantación de identidad con DMARC, o al cumplir los requisitos de autenticación para remitentes masivos
  de Google y Yahoo.
domain: cybersecurity
subdomain: phishing-defense
tags:
- dmarc
- spf
- dkim
- email-authentication
- anti-spoofing
- phishing
- dns
- email-security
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
---
# Ejecución del despliegue de la política DMARC

## Descripción general
La autenticación, los informes y la conformidad de mensajes basada en dominios (DMARC) es la piedra angular de la protección del correo electrónico contra la suplantación de identidad. Un despliegue de DMARC avanza por tres fases: monitoreo (p=none), cuarentena (p=quarantine) y aplicación completa (p=reject). Cuando se configura p=reject, cualquier correo electrónico que no supere las comprobaciones de SPF y DKIM se rechaza directamente. Google y Yahoo ahora exigen DMARC a los remitentes masivos (5,000+ correos electrónicos), lo que ha impulsado una reducci?n del 65 % de los mensajes no autenticados. El despliegue suele tardar entre 3 y 6 meses para realizarse de forma segura.


## Cuándo usarlo

- Al realizar evaluaciones de seguridad que impliquen la ejecución de un despliegue de aplicación de la política DMARC
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos
- Acceso administrativo a la gestión de DNS del dominio
- Conocimientos de los protocolos SPF, DKIM y DMARC (RFC 7208, 6376, 7489)
- Inventario completo de todas las fuentes legítimas de envío de correo electrónico
- Herramienta de análisis de informes DMARC (EasyDMARC, DMARCLY, Valimail o dmarcian)
- Pasarela de correo electrónico con capacidad de aplicación de DMARC

## Conceptos clave

### Niveles de la política DMARC
| Política | Comportamiento | Caso de uso |
|---|---|---|
| p=none | Solo monitorea; no realiza ninguna acción ante fallos | Fase de descubrimiento |
| p=quarantine | Env?a los mensajes fallidos a spam/correo no deseado | Fase de transici?n |
| p=reject | Bloquea por completo los mensajes fallidos | Aplicación completa |

### Estructura del registro DMARC
```
v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc-agg@company.com; ruf=mailto:dmarc-forensic@company.com; adkim=r; aspf=r; fo=1
```
- **p**: Política para el dominio de la organización
- **sp**: Política para los subdominios
- **pct**: Porcentaje de mensajes sujetos a la política (para el despliegue gradual)
- **rua**: Destino de los informes agregados (informes XML diarios)
- **ruf**: Destino de los informes forenses (informes por cada fallo)
- **adkim**: Modo de alineación de DKIM (r=relaxed, s=strict)
- **aspf**: Modo de alineación de SPF (r=relaxed, s=strict)
- **fo**: Opciones de informes de fallos (0=fallan ambos, 1=falla cualquiera)

### Alineación de SPF y DKIM
- **Alineación de SPF**: El dominio de Return-Path (remitente del sobre) debe coincidir con el dominio del encabezado From
- **Alineación de DKIM**: El dominio d= de la firma DKIM debe coincidir con el dominio del encabezado From
- **Relaxed**: Coincidencia del dominio de la organización (sub.example.com coincide con example.com)
- **Strict**: Se requiere una coincidencia exacta del dominio

## Flujo de trabajo

### Paso 1: Inventariar todas las fuentes de envío (Semana 1-2)
- Audite todos los sistemas que env?an correo electrónico usando su dominio (marketing, CRM, emisi?n de tickets y correo transaccional)
- Documente los servicios de terceros: Salesforce, Mailchimp, SendGrid, Zendesk, etc.
- Identifique los servidores de correo internos, las aplicaciones y los hosts de retransmisi?n
- Compruebe si existe envío de correo electrónico desde TI en la sombra (departamentos que utilizan servicios no autorizados)

### Paso 2: Configurar SPF y DKIM (Semana 2-4)
- Consolide el registro SPF con todas las IP de envío legítimas y las inclusiones
- Aseg?rese de que el registro SPF se mantenga por debajo del l?mite de 10 b?squedas DNS
- Genere y publique claves DKIM para cada fuente de envío
- Verifique que la firma DKIM funcione para todas las rutas de correo saliente
- Realice pruebas con los validadores de SPF/DKIM de MX Toolbox o dmarcian

### Paso 3: Implementar DMARC en modo de monitoreo (Semana 4-6)
- Publique el registro DMARC inicial: `v=DMARC1; p=none; rua=mailto:dmarc@company.com; fo=1`
- Espere entre 1 y 2 semanas para recopilar informes agregados representativos
- Analice los informes para identificar remitentes no autorizados y fallos de alineación
- Corrija SPF/DKIM para todas las fuentes legítimas que presenten fallos
- Repita el proceso hasta que todo el correo legítimo supere DMARC

### Paso 4: Pasar a cuarentena con la etiqueta pct (Semana 6-12)
- Actualice a cuarentena al 10 %: `v=DMARC1; p=quarantine; pct=10; rua=...`
- Monitoree los falsos positivos (correo legítimo enviado a cuarentena)
- Aumente pct gradualmente: 10% -> 25% -> 50% -> 75% -> 100%
- En cada aumento, espere entre 1 y 2 semanas y revise los informes antes de avanzar
- Corrija cualquier problema de alineación restante descubierto en cada etapa

### Paso 5: Avanzar a la política de rechazo (Semana 12-20)
- Después de mantener una cuarentena estable al 100 %, pase a rechazo al 10 %: `v=DMARC1; p=reject; pct=10; rua=...`
- Aumente pct gradualmente: 10% -> 25% -> 50% -> 100%
- Monitoree atentamente que no se rechace correo legítimo
- Establezca un procedimiento de reversión de emergencia (volver a cuarentena)
- Aplique la política de subdominios: `sp=reject` para los subdominios

### Paso 6: Monitoreo y mantenimiento continuos
- Monitoree continuamente los informes agregados de DMARC
- A?ada las nuevas fuentes de envío antes de que comiencen a enviar correo
- Revise los informes forenses para detectar intentos de suplantación
- Mantenga el registro SPF a medida que cambie la infraestructura de envío
- Rote las claves DKIM anualmente

## Herramientas y recursos
- **EasyDMARC**: Panel de monitoreo de DMARC con análisis de informes agregados/forenses
- **DMARCLY**: Monitoreo de SPF, DKIM y DMARC con actualizaciones automáticas de DNS
- **dmarcian**: Plataforma de despliegue y gestión de DMARC
- **Valimail**: Aplicación automatizada de DMARC con autenticación alojada
- **MX Toolbox**: B?squeda de registros DNS y validador de DMARC
- **Google Admin Toolbox**: Herramientas de comprobación y diagn?stico de DMARC

## Validación
- El registro DMARC est? publicado y se resuelve correctamente en _dmarc.domain.com
- Todas las fuentes de envío legítimas superan la alineación de SPF y/o DKIM
- Los informes agregados muestran que más del 99 % del correo legítimo supera DMARC
- Los mensajes suplantados de remitentes no autorizados se rechazan
- No se bloquea ningún correo legítimo después de aplicar p=reject por completo
- La política de subdominios (sp=) también est? configurada para rechazar
