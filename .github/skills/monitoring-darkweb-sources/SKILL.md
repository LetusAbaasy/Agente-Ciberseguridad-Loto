---
name: monitorear-fuentes-de-la-dark-web
description: 'Monitorea foros de la dark web, mercados, sitios de paste y sitios
  de filtraciones de ransomware en busca de menciones a activos organizacionales,
  credenciales filtradas, amenazas de ataque y comunicaciones de actores de amenazas
  para proporcionar inteligencia de alerta temprana. Úsalo al establecer cobertura
  de monitoreo en la dark web, investigar afirmaciones específicas de brechas de datos
  o enriquecer investigaciones de incidentes con contexto de la dark web. Se activa
  para solicitudes relacionadas con OSINT en la dark web, monitoreo de sitios de filtración,
  exposición de credenciales, Recorded Future dark web o inteligencia en servicios
  ocultos de Tor.'
domain: cybersecurity
subdomain: threat-intelligence
tags:
- dark-web
- OSINT
- monitoreo-de-credenciales
- filtraciones-ransomware
- Recorded-Future
- SpiderFoot
- CTI
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
- T1003
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  techniques:
  - id: T1593
    name: Search Open Websites/Domains
    tactic: reconnaissance
    source: attack
  - id: T1650
    name: Acquire Access
    tactic: resource-development
    source: attack
  - id: T1555.003
    name: 'Credentials from Password Stores: Credentials from Web Browsers'
    tactic: reconnaissance
    source: attack
  - id: F1029
    name: Gather Customer Information
    tactic: reconnaissance
    source: f3
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
---

# Monitoreo de fuentes de la dark web

## Cuándo utilizarlo

Usa esta habilidad cuando:
- Establezcas un monitoreo continuo para nombres de dominio de la organización, nombres de ejecutivos y marcas de productos en foros de la dark web
- Investigues una presunta brecha de datos publicada en un sitio de filtraciones de ransomware o un sitio de paste
- Enriquezcas una investigación de incidentes con contexto sobre credenciales robadas o ataques planificados

**No uses** esta habilidad sin las medidas adecuadas de seguridad operativa (OPSEC): navegar por la dark web sin aislamiento expone la infraestructura del analista a la contrainteligencia del adversario.

## Requisitos previos

- Servicio comercial de monitoreo de la dark web (Recorded Future, Flashpoint, Intel 471 o Cybersixgill)
- Entorno operativo aislado: Whonix OS o Tails OS ejecutándose en una máquina virtual sin almacenamiento persistente
- Lista de palabras clave a vigilar: dominio de la organización, nombres de ejecutivos clave, marcas, rangos IP y credenciales conocidas
- Revisión legal que confirme que el monitoreo pasivo está autorizado en tu jurisdicción

## Flujo de trabajo

### Paso 1: Establecer monitoreo de palabras clave mediante servicios comerciales

Configura palabras clave de vigilancia en tu plataforma CTI (por ejemplo, el módulo Exposure de Recorded Future):
- Variaciones del dominio: `company.com`, `@company.com`, `company[dot]com`
- Nombres de ejecutivos: nombres completos del CEO, CISO, CFO
- Nombres de productos y marcas
- Nombres en clave internos o nombres de proyectos (si se sospecha una brecha amplia)
- Dominios de correo conocidos para el monitoreo de credenciales

La mayoría de los servicios comerciales (Flashpoint, Intel 471, Cybersixgill) rastrean foros como XSS, Exploit[.]in, BreachForums y comunidades ciberdelincuentes en idioma ruso sin exponer al analista.

### Paso 2: Investigación manual con seguridad operativa

Para investigaciones que requieran acceso directo a la dark web:

**Configuración del entorno**:
1. Utiliza una máquina física dedicada o una VM aislada (Whonix + VirtualBox)
2. Conéctate únicamente a través de Tor Browser; nunca mediante un navegador estándar
3. Usa una identidad de cobertura sin vínculos con la organización
4. Nunca inicies sesión con credenciales reales en ningún sitio de la dark web
5. Documenta todas las sesiones en el registro de investigación con marcas de tiempo

**Monitoreo de sitios de paste** (accesibles en la clearnet, sin Tor):
```bash
# Hunt paste sites via API
curl "https://psbdmp.ws/api/search/company.com" | jq '.data[].id'
curl "https://pastebin.com/search?q=company.com" # Rate-limited public search
```

### Paso 3: Investigar sitios de filtraciones de ransomware

Los grupos de ransomware mantienen sitios de filtración `.onion`. Supervísalos mediante servicios comerciales en lugar de acceder directamente. Cuando aparezca una publicación sobre tu organización:

1. Captura evidencia en pantalla mediante el servicio comercial (no accedas directamente)
2. Evalúa la legitimidad: ¿los datos reclamados por el actor coinciden con sistemas internos conocidos?
3. Comprueba la marca de tiempo: ¿la publicación es reciente o histórica?
4. Cruza la información con incidentes de seguridad o campañas de phishing conocidas de ese periodo
5. Involucra al equipo de respuesta a incidentes (IR) si la publicación parece creíble antes de su divulgación pública

Operadores activos conocidos de sitios de filtración de ransomware (a inicios de 2025): LockBit (interrumpido en feb 2024), ALPHV/BlackCat (interrumpido en dic 2023), Cl0p, RansomHub y Play.

### Paso 4: Monitoreo de exposición de credenciales

Para el monitoreo de credenciales filtradas:
- **Have I Been Pwned Enterprise**: Notificación a nivel de dominio sobre exposiciones de credenciales en conjuntos de datos de brechas
- **SpyCloud**: Monitoreo comercial de credenciales con descifrado y recuperación de contraseñas en texto plano desde mercados criminales
- **Flare Systems**: Monitoreo automatizado de sitios de paste y mercados de la dark web en busca de volcados de credenciales

Cuando se confirme la exposición de credenciales:
1. Fuerza el restablecimiento inmediato de contraseña para las cuentas afectadas
2. Verifica si las credenciales brindan acceso a sistemas organizacionales (SSO, VPN)
3. Revisa los registros de acceso del periodo comprendido entre la exposición y la detección en busca de actividad no autorizada

### Paso 5: Documentar y escalar los hallazgos

Para cada hallazgo en la dark web:
- Captura evidencia (captura del servicio comercial, archivo del sitio de paste)
- Clasifica la severidad: P1 (amenaza de ataque inminente o exposición activa de datos), P2 (exposición de credenciales), P3 (mención general)
- Notifica a las partes interesadas dentro de los SLA definidos
- Abre un ticket de investigación y enlaza los artefactos de evidencia
- Aplica `TLP:RED` a cualquier hallazgo que mencione ejecutivos por nombre o planes específicos de ataque

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Dark Web** | Servicios ocultos accesibles mediante Tor (dominios `.onion`) no indexados por buscadores estándar; albergan tanto contenido legítimo como criminal |
| **Sitio de paste** | Sitios públicos en la clearnet para compartir texto (Pastebin, Ghostbin) usados frecuentemente para publicar datos robados o configuraciones de malware |
| **Sitio de filtraciones de ransomware** | Sitio `.onion` operado por un grupo de ransomware para publicar datos robados de víctimas como herramienta de extorsión |
| **Seguridad operativa (OPSEC)** | Protección de la identidad del analista y la afiliación organizacional durante investigaciones en la dark web |
| **Credential Stuffing** | Uso automatizado de pares de usuario y contraseña filtrados contra sistemas de autenticación |
| **Stealer Logs** | Paquetes de datos exfiltrados por malware infostealer que contienen credenciales guardadas del navegador, cookies y tokens de sesión |

## Herramientas y sistemas

- **Recorded Future Dark Web Module**: Monitoreo automatizado de fuentes de la dark web con alertas basadas en palabras clave específicas de la organización
- **Flashpoint**: Monitoreo de foros de la dark web enriquecido con inteligencia humana para contextualizar comunidades criminales
- **Intel 471**: Acceso cerrado a comunidades ciberdelincuentes con inteligencia estructurada sobre actores de amenazas
- **SpyCloud**: Monitoreo de exposición de credenciales con contraseñas en texto plano recuperadas de mercados criminales
- **Have I Been Pwned Enterprise**: API de notificación de brechas a nivel de dominio para monitoreo de credenciales a escala

## Errores comunes

- **Acceso directo sin OPSEC**: Acceder a foros de la dark web sin Tor ni una identidad de cobertura puede exponer la IP del analista, la huella del navegador y la afiliación organizacional a los adversarios.
- **Sobrerreaccionar a afirmaciones no verificadas**: Los grupos de ransomware y usuarios de foros fabrican reclamos de ataque para extorsionar o ganar reputación. Verifica antes de escalar a respuesta a incidentes.
- **Omitir fuentes en la clearnet**: Muchos programas de inteligencia pasan por alto canales de Telegram, servidores de Discord y sitios de paste que operan en la clearnet y albergan gran actividad criminal.
- **Revisión legal inadecuada**: El monitoreo de la dark web debe revisarse con asesoría legal; el monitoreo pasivo suele ser lícito, pero la participación activa en mercados criminales no lo es.
- **No preservar la evidencia**: El contenido en la dark web desaparece rápidamente. Captura evidencia con marca de tiempo de inmediato mediante exportaciones de servicios comerciales.
