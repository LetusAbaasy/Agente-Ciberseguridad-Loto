---
name: escaneo-de-aplicaciones-web-con-nikto
description: Ejecuta Nikto, un escáner de código abierto de servidores y aplicaciones web,
  para probar más de 7,000 archivos/programas potencialmente peligrosos, verificar versiones
  desactualizadas en más de 1,250 servidores e identificar XSS, inyección SQL, malas configuraciones,
  credenciales predeterminadas y scripts CGI vulnerables. Úsese al realizar escaneo de vulnerabilidades
  de aplicaciones web, evaluaciones de seguridad, pruebas de seguridad programadas o validación
  de controles de seguridad de servidores web.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- gestion-vulnerabilidades
- cve
- nikto
- escaneo-web
- owasp
- riesgo
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---
# Realización de escaneo de aplicaciones web con Nikto

## Descripción general
Nikto es un escáner de código abierto de servidores y aplicaciones web que evalúa más de 7,000 archivos/programas potencialmente peligrosos, verifica versiones desactualizadas de más de 1,250 servidores e identifica problemas específicos de versión en más de 270 servidores. Realiza pruebas exhaustivas que incluyen XSS, inyección SQL, malas configuraciones del servidor, credenciales predeterminadas y scripts CGI vulnerables conocidos.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren escaneo de aplicaciones web con Nikto
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos
- Nikto instalado (basado en Perl, incluido en Kali Linux)
- Autorización por escrito para escanear los servidores web objetivo
- Acceso de red a las aplicaciones web objetivo
- Comprensión de los protocolos HTTP/HTTPS

## Conceptos clave

### Qué detecta Nikto
- Malas configuraciones del servidor y archivos predeterminados peligrosos
- Versiones desactualizadas de software de servidor con CVEs conocidos
- Vulnerabilidades comunes en CGI y scripts peligrosos
- Credenciales predeterminadas y páginas de administración
- Métodos HTTP que deberían estar deshabilitados (PUT, DELETE, TRACE)
- Malas configuraciones de SSL/TLS y cifrados débiles
- Encabezados de seguridad faltantes (X-Frame-Options, CSP, HSTS)
- Divulgación de información a través de encabezados y páginas de error

### Nikto frente a otros escáneres web
| Característica | Nikto | OWASP ZAP | Burp Suite | Nuclei |
|----------------|-------|-----------|------------|--------|
| Licencia | Código abierto | Código abierto | Comercial | Código abierto |
| Enfoque | Servidor/Config | Lógica de app | Pentest completo | Basado en plantillas |
| Velocidad | Rápida | Media | Lenta | Muy rápida |
| Falsos positivos | Moderados | Bajos | Bajos | Bajos |
| Autenticación | Básica | Completa | Completa | Plantilla |
| Comunidad activa | Sí | Sí | Sí | Sí |

## Flujo de trabajo

### Paso 1: Escaneo básico
```bash
# Basic scan against a target
nikto -h https://target.example.com

# Scan specific port
nikto -h target.example.com -p 8443

# Scan multiple ports
nikto -h target.example.com -p 80,443,8080,8443

# Scan with SSL enforcement
nikto -h target.example.com -ssl

# Scan from a host list file
nikto -h targets.txt
```

### Paso 2: Opciones avanzadas de escaneo
```bash
# Comprehensive scan with all tuning options
nikto -h https://target.example.com \
  -Tuning 123456789abcde \
  -timeout 10 \
  -Pause 2 \
  -Display V \
  -output report.html \
  -Format htm

# Tuning options control test types:
# 0 - File Upload
# 1 - Interesting File / Seen in logs
# 2 - Misconfiguration / Default File
# 3 - Information Disclosure
# 4 - Injection (XSS/Script/HTML)
# 5 - Remote File Retrieval - Inside Web Root
# 6 - Denial of Service
# 7 - Remote File Retrieval - Server Wide
# 8 - Command Execution / Remote Shell
# 9 - SQL Injection
# a - Authentication Bypass
# b - Software Identification
# c - Remote Source Inclusion
# d - WebService
# e - Administrative Console

# Scan with specific tuning (XSS + SQL injection + auth bypass)
nikto -h https://target.example.com -Tuning 49a

# Scan with authentication
nikto -h https://target.example.com -id admin:password

# Scan through a proxy
nikto -h https://target.example.com -useproxy http://proxy:8080

# Scan with custom User-Agent
nikto -h https://target.example.com -useragent "Mozilla/5.0 (Security Scan)"

# Scan specific CGI directories
nikto -h https://target.example.com -Cgidirs /cgi-bin/,/scripts/

# Evasion techniques (IDS avoidance for authorized testing)
# 1-Random URI encoding, 2-Directory self-reference
# 3-Premature URL ending, 4-Prepend long random string
nikto -h https://target.example.com -evasion 1234
```

### Paso 3: Salida e informes
```bash
# Generate multiple output formats
nikto -h https://target.example.com -output scan.csv -Format csv
nikto -h https://target.example.com -output scan.xml -Format xml
nikto -h https://target.example.com -output scan.html -Format htm
nikto -h https://target.example.com -output scan.txt -Format txt

# JSON output (newer versions)
nikto -h https://target.example.com -output scan.json -Format json

# Save to multiple formats simultaneously
nikto -h https://target.example.com \
  -output scan_report \
  -Format htm
```

### Paso 4: Escanear múltiples objetivos
```bash
# Create targets file (one per line)
cat > targets.txt << 'EOF'
https://app1.example.com
https://app2.example.com:8443
http://internal-app.corp.local
192.168.1.100:8080
EOF

# Scan all targets
nikto -h targets.txt -output multi_scan.html -Format htm

# Parallel scanning with GNU parallel
cat targets.txt | parallel -j 5 "nikto -h {} -output {/}_report.html -Format htm"
```

### Paso 5: Evaluación de SSL/TLS
```bash
# Comprehensive SSL scan
nikto -h https://target.example.com -ssl \
  -Tuning b \
  -Display V

# Check for specific SSL vulnerabilities
# Nikto checks for:
# - Expired certificates
# - Self-signed certificates
# - Weak cipher suites
# - SSLv2/SSLv3 enabled
# - BEAST, POODLE, Heartbleed indicators
# - Missing HSTS header
```

### Paso 6: Integración con otras herramientas
```bash
# Pipe Nmap results into Nikto
nmap -p 80,443,8080 --open -oG - 192.168.1.0/24 | \
  awk '/open/{print $2}' | \
  while read host; do nikto -h "$host" -output "${host}_nikto.html" -Format htm; done

# Export to Metasploit-compatible format
nikto -h target.example.com -output msf_import.xml -Format xml

# Parse Nikto XML output with Python for custom reporting
python3 -c "
import xml.etree.ElementTree as ET
tree = ET.parse('scan.xml')
for item in tree.findall('.//item'):
    print(f\"[{item.get('id')}] {item.findtext('description', '')[:100]}\")
"
```

## Interpretación de resultados

### Clasificación de severidad
- **Referencias OSVDB/CVE**: Cruzar con NVD para obtener puntuaciones CVSS
- **Divulgación de información del servidor**: Banners de versión, pila tecnológica
- **Métodos HTTP peligrosos**: PUT, DELETE, TRACE habilitados
- **Archivos predeterminados/de respaldo**: .bak, .old, .swp, web.config.bak
- **Interfaces de administración**: /admin, /manager, /console expuestos
- **Encabezados de seguridad faltantes**: CSP, X-Frame-Options, HSTS

### Falsos positivos comunes
- Comprobaciones genéricas activadas por páginas 404 personalizadas
- Tokens anti-CSRF marcados como vulnerabilidades de formulario
- Respuestas de CDN/WAF identificadas erróneamente como vulnerables
- Páginas de verificación de estado de balanceadores de carga

## Mejores prácticas
1. Obtener siempre autorización por escrito antes de escanear
2. Ejecutar Nikto junto con escáneres a nivel de aplicación (ZAP, Burp)
3. Utilizar la bandera `-Pause` para reducir la carga en servidores de producción
4. Validar los hallazgos manualmente antes de informarlos
5. Combinar con herramientas de prueba SSL (`testssl.sh`, `sslyze`) para cobertura integral
6. Programar escaneos periódicos como parte de la gestión continua de vulnerabilidades
7. Mantener actualizada la base de datos de Nikto para obtener las últimas verificaciones
8. Utilizar ajustes de evasión únicamente para pruebas autorizadas de IDS

## Errores comunes
- Ejecutar Nikto sin autorización (responsabilidad legal)
- Tratar a Nikto como un escáner completo de aplicaciones web (se enfoca en problemas de servidor/configuración)
- No validar resultados, lo que deriva en informes con falsos positivos
- Escanear con demasiada agresividad contra sistemas en producción
- Ignorar hallazgos de SSL/TLS calificándolos como "informativos"

## Habilidades relacionadas
- scanning-infrastructure-with-nessus
- scanning-apis-for-security-vulnerabilities
- performing-network-vulnerability-assessment
