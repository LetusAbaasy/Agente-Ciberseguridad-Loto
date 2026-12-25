---
name: analizando-url-maliciosa-con-urlscan
description: URLScan.io es un servicio gratuito para escanear y analizar URLs sospechosas. Captura capturas de pantalla, contenido DOM, transacciones HTTP, comportamiento JavaScript y conexiones red de páginas web en un entorno aislado.
domain: cybersecurity
subdomain: phishing-defense
tags:
- phishing
- email-security
- social-engineering
- dmarc
- awareness
- url-analysis
- threat-intelligence
atlas_techniques:
- AML.T0052
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566.002
- T1204.001
- T1598.003
---
# Análisis de URL Maliciosa con URLScan

## Descripción general
URLScan.io es un servicio gratuito para escanear y analizar URLs sospechosas. Captura capturas de pantalla, contenido DOM, transacciones HTTP, comportamiento JavaScript y conexiones red de páginas web en un entorno aislado. Esta habilidad cubre mediante la interfaz web y API de URLScan investigar URLs phishing, páginas de recolección de credenciales y redirecciones maliciosas sin exponer el sistema del analista a riesgos.

## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran análisis de URL maliciosa con URLScan
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas de ataque relacionadas

## Requisitos previos
- Cuenta en URLScan.io (disponible tier gratuito, clave API para automatización)
- Python 3.8+ con biblioteca requests
- Conocimiento de protocolos HTTP y tecnologías web
- Familiaridad con patrones de URLs phishing

## Conceptos Clave

### Capacidades de URLScan
1. **Navegación segura**: Renderiza URLs en una instancia aislada de Chromium
2. **Captura de pantalla**: Snapshot visual de la página renderizada
3. **Análisis DOM**: contenido HTML completo después de la ejecución de JavaScript
4. **Registro red**: todas las solicitudes HTTP realizadas por la página (formato HAR)
5. **Análisis de certificados**: detalles del certificado SSL/TLS
6. **Detección de tecnologías**: identifica frameworks y bibliotecas web
7. **Mapeo IP/ASN**: inteligencia sobre infraestructura
8. **Veredicto**: clasificación automatizada y comunitaria

### Banderas de URL Phishing
- Dominios recientemente registrados (< 30 días)
- Servicios de alojamiento gratuitos (Wix, GitHub Pages, Firebase)
- Acortadores de URLs ocultando la dirección final
- Profundidad excesiva en subdominios (login.microsoft.com.evil.com)
- Nombre de marca en subdominio o ruta, no dominio principal
- Puertos no estándar
- Contenido con datos URI o codificado en base64
- Páginas JavaScript intensas con HTML minimalista

## Flujo de trabajo

### Paso 1: Enviar URL a URLScan
```
Web: Navigate to https://urlscan.io and submit the suspicious URL
API: POST https://urlscan.io/api/v1/scan/
     Header: API-Key: your-api-key
     Body: {"url": "https://suspicious-url.com", "visibility": "private"}
```

### Paso 2: Analizar Resultados
- Revisa la captura de pantalla para impersonación de marca
- Comprueba redirecciones y URL final destino
- Examina el DOM en busca de formularios de entrada de credenciales
- Revisa las solicitudes red para endpoints de exfiltración de datos
- Verifica validez del certificado SSL y emisor

### Paso 3: Extraer IOCs
- Dominios e IPs contactados
- URLs en la cadena de redirecciones
- Hashes SHA-256 de recursos de página
- Hashes de archivos JavaScript

### Paso 4: Cross-reference con inteligencia de amenazas
Utiliza el `scripts/process.py` para automatizar el escaneo de URL, extraer IOCs y cross-reference con VirusTotal, PhishTank y Google Safe Browsing.

## Herramientas & Recursos
- **URLScan.io**: https://urlscan.io/
- **API de URLScan**: https://urlscan.io/docs/api/
- **Escáner de URLs de VirusTotal**: https://www.virustotal.com/
- **PhishTank**: https://phishtank.org/
- **Google Safe Browsing**: https://transparencyreport.google.com/safe-browsing/search
- **cualquier.Ejecuta**: https://any.run/ (sandbox interactivo)
- **Hybrid Análisis**: https://www.hybrid-analysis.com/