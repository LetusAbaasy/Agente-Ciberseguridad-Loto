---
name: performing-dmarc-policy-enforcement-rollout
description: Ejecute un despliegue gradual de DMARC mediante el inventario de las fuentes de env?o, la configuraci?n
  de la alineaci?n de SPF/DKIM y la progresi?n de la pol?tica DNS desde el monitoreo p=none, pasando por p=quarantine,
  hasta la aplicaci?n de p=reject, garantizando que todas las fuentes leg?timas de correo electr?nico se autentiquen antes
  de bloquear a los remitentes no autorizados. ?selo al implementar o avanzar en la postura de una organizaci?n
  contra la suplantaci?n de identidad con DMARC, o al cumplir los requisitos de autenticaci?n para remitentes masivos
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
# Ejecución del despliegue de la pol?tica DMARC

## Descripci?n general
La autenticaci?n, los informes y la conformidad de mensajes basada en dominios (DMARC) es la piedra angular de la protecci?n del correo electr?nico contra la suplantaci?n de identidad. Un despliegue de DMARC avanza por tres fases: monitoreo (p=none), cuarentena (p=quarantine) y aplicaci?n completa (p=reject). Cuando se configura p=reject, cualquier correo electr?nico que no supere las comprobaciones de SPF y DKIM se rechaza directamente. Google y Yahoo ahora exigen DMARC a los remitentes masivos (5,000+ correos electr?nicos), lo que ha impulsado una reducci?n del 65 % de los mensajes no autenticados. El despliegue suele tardar entre 3 y 6 meses para realizarse de forma segura.


## Cu?ndo usarlo

- Al realizar evaluaciones de seguridad que impliquen la ejecución de un despliegue de aplicaci?n de la pol?tica DMARC
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar pruebas de seguridad o actividades de auditor?a programadas
- Al validar controles de seguridad mediante pruebas pr?cticas

## Prerrequisitos
- Acceso administrativo a la gesti?n de DNS del dominio
- Conocimientos de los protocolos SPF, DKIM y DMARC (RFC 7208, 6376, 7489)
- Inventario completo de todas las fuentes leg?timas de env?o de correo electr?nico
- Herramienta de an?lisis de informes DMARC (EasyDMARC, DMARCLY, Valimail o dmarcian)
- Pasarela de correo electr?nico con capacidad de aplicaci?n de DMARC

## Conceptos clave

### Niveles de la pol?tica DMARC
| Pol?tica | Comportamiento | Caso de uso |
|---|---|---|
| p=none | Solo monitorea; no realiza ninguna acci?n ante fallos | Fase de descubrimiento |
| p=quarantine | Env?a los mensajes fallidos a spam/correo no deseado | Fase de transici?n |
| p=reject | Bloquea por completo los mensajes fallidos | Aplicaci?n completa |

### Estructura del registro DMARC
```
v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc-agg@company.com; ruf=mailto:dmarc-forensic@company.com; adkim=r; aspf=r; fo=1
```
- **p**: Pol?tica para el dominio de la organizaci?n
- **sp**: Pol?tica para los subdominios
- **pct**: Porcentaje de mensajes sujetos a la pol?tica (para el despliegue gradual)
- **rua**: Destino de los informes agregados (informes XML diarios)
- **ruf**: Destino de los informes forenses (informes por cada fallo)
- **adkim**: Modo de alineaci?n de DKIM (r=relaxed, s=strict)
- **aspf**: Modo de alineaci?n de SPF (r=relaxed, s=strict)
- **fo**: Opciones de informes de fallos (0=fallan ambos, 1=falla cualquiera)

### Alineaci?n de SPF y DKIM
- **Alineaci?n de SPF**: El dominio de Return-Path (remitente del sobre) debe coincidir con el dominio del encabezado From
- **Alineaci?n de DKIM**: El dominio d= de la firma DKIM debe coincidir con el dominio del encabezado From
- **Relaxed**: Coincidencia del dominio de la organizaci?n (sub.example.com coincide con example.com)
- **Strict**: Se requiere una coincidencia exacta del dominio

## Flujo de trabajo

### Paso 1: Inventariar todas las fuentes de env?o (Semana 1-2)
- Audite todos los sistemas que env?an correo electr?nico usando su dominio (marketing, CRM, emisi?n de tickets y correo transaccional)
- Documente los servicios de terceros: Salesforce, Mailchimp, SendGrid, Zendesk, etc.
- Identifique los servidores de correo internos, las aplicaciones y los hosts de retransmisi?n
- Compruebe si existe env?o de correo electr?nico desde TI en la sombra (departamentos que utilizan servicios no autorizados)

### Paso 2: Configurar SPF y DKIM (Semana 2-4)
- Consolide el registro SPF con todas las IP de env?o leg?timas y las inclusiones
- Aseg?rese de que el registro SPF se mantenga por debajo del l?mite de 10 b?squedas DNS
- Genere y publique claves DKIM para cada fuente de env?o
- Verifique que la firma DKIM funcione para todas las rutas de correo saliente
- Realice pruebas con los validadores de SPF/DKIM de MX Toolbox o dmarcian

### Paso 3: Implementar DMARC en modo de monitoreo (Semana 4-6)
- Publique el registro DMARC inicial: `v=DMARC1; p=none; rua=mailto:dmarc@company.com; fo=1`
- Espere entre 1 y 2 semanas para recopilar informes agregados representativos
- Analice los informes para identificar remitentes no autorizados y fallos de alineaci?n
- Corrija SPF/DKIM para todas las fuentes leg?timas que presenten fallos
- Repita el proceso hasta que todo el correo leg?timo supere DMARC

### Paso 4: Pasar a cuarentena con la etiqueta pct (Semana 6-12)
- Actualice a cuarentena al 10 %: `v=DMARC1; p=quarantine; pct=10; rua=...`
- Monitoree los falsos positivos (correo leg?timo enviado a cuarentena)
- Aumente pct gradualmente: 10% -> 25% -> 50% -> 75% -> 100%
- En cada aumento, espere entre 1 y 2 semanas y revise los informes antes de avanzar
- Corrija cualquier problema de alineaci?n restante descubierto en cada etapa

### Paso 5: Avanzar a la pol?tica de rechazo (Semana 12-20)
- Despu?s de mantener una cuarentena estable al 100 %, pase a rechazo al 10 %: `v=DMARC1; p=reject; pct=10; rua=...`
- Aumente pct gradualmente: 10% -> 25% -> 50% -> 100%
- Monitoree atentamente que no se rechace correo leg?timo
- Establezca un procedimiento de reversión de emergencia (volver a cuarentena)
- Aplique la pol?tica de subdominios: `sp=reject` para los subdominios

### Paso 6: Monitoreo y mantenimiento continuos
- Monitoree continuamente los informes agregados de DMARC
- A?ada las nuevas fuentes de env?o antes de que comiencen a enviar correo
- Revise los informes forenses para detectar intentos de suplantaci?n
- Mantenga el registro SPF a medida que cambie la infraestructura de env?o
- Rote las claves DKIM anualmente

## Herramientas y recursos
- **EasyDMARC**: Panel de monitoreo de DMARC con an?lisis de informes agregados/forenses
- **DMARCLY**: Monitoreo de SPF, DKIM y DMARC con actualizaciones autom?ticas de DNS
- **dmarcian**: Plataforma de despliegue y gesti?n de DMARC
- **Valimail**: Aplicaci?n automatizada de DMARC con autenticaci?n alojada
- **MX Toolbox**: B?squeda de registros DNS y validador de DMARC
- **Google Admin Toolbox**: Herramientas de comprobaci?n y diagn?stico de DMARC

## Validación
- El registro DMARC est? publicado y se resuelve correctamente en _dmarc.domain.com
- Todas las fuentes de env?o leg?timas superan la alineaci?n de SPF y/o DKIM
- Los informes agregados muestran que m?s del 99 % del correo leg?timo supera DMARC
- Los mensajes suplantados de remitentes no autorizados se rechazan
- No se bloquea ning?n correo leg?timo despu?s de aplicar p=reject por completo
- La pol?tica de subdominios (sp=) tambi?n est? configurada para rechazar
