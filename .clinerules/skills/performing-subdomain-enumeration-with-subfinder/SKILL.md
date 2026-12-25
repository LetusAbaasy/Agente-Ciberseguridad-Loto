---
name: enumeracion-de-subdominios-con-subfinder
description: Enumera subdominios de dominios objetivo utilizando la herramienta de reconocimiento
  pasivo Subfinder de ProjectDiscovery para mapear la superficie de ataque durante evaluaciones
  de seguridad.
domain: cybersecurity
subdomain: web-application-security
tags:
- enumeracion-subdominios
- reconocimiento
- bug-bounty
- superficie-ataque
- subfinder
- reconocimiento-pasivo
- osint
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1505.003
- T1083
- T1595
---

# Realización de enumeración de subdominios con Subfinder

## Cuándo usar
- Durante la fase de reconocimiento de pruebas de penetración o búsqueda de recompensas (bug bounty)
- Al mapear la superficie de ataque externa de una organización objetivo
- Antes de realizar escaneos de vulnerabilidades en los subdominios descubiertos
- Al construir un inventario de activos para monitoreo continuo de seguridad
- Durante ejercicios de Red Team que requieran recopilación pasiva de información

## Requisitos previos
- Go 1.21+ instalado para compilar desde el código fuente
- Subfinder v2 instalado (`go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`)
- Claves de API configuradas para fuentes pasivas (Shodan, Censys, VirusTotal, SecurityTrails, Chaos)
- Archivo de configuración de proveedores en `$HOME/.config/subfinder/provider-config.yaml`
- Acceso de red a fuentes de DNS pasivo y transparencia de certificados
- `httpx` o `httprobe` para validar los subdominios descubiertos

## Flujo de trabajo

### Paso 1 — Instalar y configurar Subfinder
```bash
# Install subfinder
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Verify installation
subfinder -version

# Configure API keys for enhanced results
mkdir -p $HOME/.config/subfinder
cat > $HOME/.config/subfinder/provider-config.yaml << 'EOF'
shodan:
  - YOUR_SHODAN_API_KEY
censys:
  - YOUR_CENSYS_API_ID:YOUR_CENSYS_API_SECRET
virustotal:
  - YOUR_VT_API_KEY
securitytrails:
  - YOUR_ST_API_KEY
chaos:
  - YOUR_CHAOS_API_KEY
EOF
```

### Paso 2 — Ejecutar enumeración básica de subdominios
```bash
# Single domain enumeration
subfinder -d example.com -o subdomains.txt

# Multiple domains from a file
subfinder -dL domains.txt -o all_subdomains.txt

# Use all passive sources (slower but more thorough)
subfinder -d example.com -all -o subdomains_all.txt

# Silent mode for piping to other tools
subfinder -d example.com -silent | httpx -silent -status-code
```

### Paso 3 — Filtrar y personalizar la selección de fuentes
```bash
# Use specific sources only
subfinder -d example.com -s crtsh,virustotal,shodan -o filtered.txt

# Exclude specific sources
subfinder -d example.com -es github -o results.txt

# Enable recursive subdomain enumeration
subfinder -d example.com -recursive -o recursive_subs.txt

# Match specific patterns
subfinder -d example.com -m "api,dev,staging" -o matched.txt
```

### Paso 4 — Controlar limitación de tasa y formato de salida
```bash
# Rate limit to avoid API throttling
subfinder -d example.com -rate-limit 10 -t 5 -o rate_limited.txt

# JSON output for programmatic processing
subfinder -d example.com -oJ -o subdomains.json

# Output with source information
subfinder -d example.com -cs -o subdomains_with_sources.txt

# Collect results in a directory per domain
subfinder -dL domains.txt -oD ./results/
```

### Paso 5 — Validar subdominios descubiertos con httpx
```bash
# Pipe subfinder output to httpx for live validation
subfinder -d example.com -silent | httpx -silent -status-code -title -tech-detect -o live_hosts.txt

# Check for specific ports
subfinder -d example.com -silent | httpx -ports 80,443,8080,8443 -o web_services.txt

# Resolve IP addresses
subfinder -d example.com -silent | dnsx -a -resp -o resolved.txt
```

### Paso 6 — Integrar con un pipeline de reconocimiento más amplio
```bash
# Chain with nuclei for vulnerability scanning
subfinder -d example.com -silent | httpx -silent | nuclei -t cves/ -o vulns.txt

# Combine with amass for comprehensive enumeration
subfinder -d example.com -o subfinder_results.txt
amass enum -passive -d example.com -o amass_results.txt
cat subfinder_results.txt amass_results.txt | sort -u > combined_subdomains.txt

# Screenshot discovered hosts
subfinder -d example.com -silent | httpx -silent | gowitness file -f - -P screenshots/
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Enumeración pasiva | Descubrir subdominios sin consultar directamente los servidores DNS objetivo |
| Transparencia de certificados | Registros públicos de certificados SSL/TLS que revelan nombres de subdominios |
| Agregación DNS | Recopilación de datos de subdominios desde múltiples bases de datos DNS pasivas |
| Enumeración recursiva | Descubrimiento de subdominios de subdominios para una mayor cobertura |
| Proveedores de fuentes | APIs y bases de datos externas consultadas para inteligencia de subdominios |
| Registros CNAME | Registros de nombre canónico que pueden revelar infraestructura adicional |
| DNS comodín (Wildcard) | Configuración DNS que devuelve resultados para cualquier consulta de subdominio |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Subfinder | Motor principal de enumeración pasiva de subdominios |
| httpx | Herramienta de sondeo HTTP para validar subdominios activos |
| dnsx | Kit de herramientas de resolución y validación DNS |
| Nuclei | Escáner de vulnerabilidades basado en plantillas para hosts descubiertos |
| Amass | Enumeración complementaria de subdominios con modos activo y pasivo |
| gowitness | Utilidad de capturas de pantalla web para reconocimiento visual |
| Shodan | Base de datos de escaneo global en internet para inteligencia de subdominios |
| crt.sh | Motor de búsqueda de registros de transparencia de certificados |

## Escenarios comunes

1. **Reconocimiento de Bug Bounty** — Enumerar todos los subdominios del alcance de un programa para identificar activos olvidados o mal configurados que puedan contener vulnerabilidades
2. **Mapeo de superficie de ataque** — Construir un inventario integral de subdominios accesibles externamente para monitoreo continuo de seguridad y evaluación de riesgos
3. **Descubrimiento de activos en la nube** — Identificar subdominios que apuntan a servicios en la nube (AWS, Azure, GCP) que puedan ser vulnerables a secuestro de subdominio (subdomain takeover)
4. **Integración CI/CD** — Automatizar el monitoreo de subdominios en pipelines para detectar nuevos subdominios y alertar sobre cambios en la superficie de ataque
5. **Debida diligencia en fusiones y adquisiciones** — Mapear la huella externa completa de un objetivo de adquisición durante evaluaciones de seguridad

## Formato de salida

```
## Subdomain Enumeration Report
- **Target Domain**: example.com
- **Total Subdomains Found**: 247
- **Live Hosts**: 183
- **Unique IP Addresses**: 42
- **Sources Used**: crt.sh, VirusTotal, Shodan, SecurityTrails, Censys

### Discovered Subdomains
| Subdomain | IP Address | Status Code | Technology |
|-----------|-----------|-------------|------------|
| api.example.com | 10.0.1.5 | 200 | Nginx, Node.js |
| staging.example.com | 10.0.2.10 | 403 | Apache |
| dev.example.com | 10.0.3.15 | 200 | Express |

### Recommendations
- Remove DNS records for decommissioned subdomains
- Investigate subdomains with CNAME pointing to unclaimed services
- Restrict access to development and staging environments
```
