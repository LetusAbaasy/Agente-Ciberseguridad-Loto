---
name: performing-dns-enumeration-and-zone-transfer
description: 'Enumera registros DNS, intenta transferencias de zona, realiza fuerza bruta de subdominios
  y mapea la infraestructura DNS durante el reconocimiento autorizado para identificar la
  superficie de ataque, las configuraciones erróneas y la divulgación de información en los dominios de destino.

  '
domain: cybersecurity
subdomain: network-security
tags:
- network-security
- dns
- enumeration
- zone-transfer
- reconnaissance
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1040
- T1557
- T1071
- T1595
---
# Realización de enumeración DNS y transferencia de zona

## Cuándo utilizar

- Mapear la superficie de ataque externa de una organización objetivo durante pruebas de penetración autorizadas
- Descubrir subdominios ocultos, nombres de host internos y direcciones IP expuestas mediante registros DNS
- Comprobar si los servidores DNS permiten transferencias de zona no autorizadas que expongan el archivo de zona completo
- Identificar servidores de correo, servidores de nombres y registros de servicios para realizar pruebas dirigidas adicionales
- Validar las configuraciones de seguridad DNS, incluidos DNSSEC, SPF, DKIM y DMARC

**No utilizar** contra dominios que no tenga autorización para probar, para ataques de amplificación o reflexión DNS, ni para sobrecargar servidores DNS con volúmenes excesivos de consultas.

## Prerrequisitos

- Autorización escrita para realizar la enumeración DNS del dominio objetivo
- Herramientas de enumeración DNS instaladas: dig, nslookup, host, dnsrecon, dnsenum, subfinder, amass
- Acceso de red a los servidores DNS del objetivo (UDP/TCP port 53)
- Lista de palabras para realizar fuerza bruta de subdominios (SecLists dns-wordlist o similar)
- Conocimientos de los tipos de registro DNS (A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR)

## Flujo de trabajo

### Paso 1: Identificar servidores DNS y registros básicos

```bash
# Find authoritative name servers
dig NS example.com +short
# ns1.example.com.
# ns2.example.com.

# Get SOA record for zone metadata
dig SOA example.com +short
# ns1.example.com. admin.example.com. 2024031501 3600 900 604800 86400

# Enumerate all common record types
dig example.com ANY +noall +answer

# Get MX records (mail servers)
dig MX example.com +short
# 10 mail.example.com.
# 20 mail-backup.example.com.

# Get TXT records (SPF, DKIM, DMARC, verification)
dig TXT example.com +short

# Check for DMARC policy
dig TXT _dmarc.example.com +short

# Check for DKIM selectors
dig TXT default._domainkey.example.com +short
dig TXT selector1._domainkey.example.com +short
dig TXT google._domainkey.example.com +short

# Get SRV records for common services
dig SRV _sip._tcp.example.com +short
dig SRV _ldap._tcp.example.com +short
dig SRV _kerberos._tcp.example.com +short
```

### Paso 2: Intentar transferencias de zona

```bash
# Attempt AXFR zone transfer against each name server
dig AXFR example.com @ns1.example.com
dig AXFR example.com @ns2.example.com

# Use host command for zone transfer
host -t axfr example.com ns1.example.com

# Use dnsrecon for automated zone transfer attempts
dnsrecon -d example.com -t axfr

# If zone transfer succeeds, save the output
dig AXFR example.com @ns1.example.com > zone_transfer_results.txt

# Test for IXFR (incremental zone transfer)
dig IXFR=2024031500 example.com @ns1.example.com
```

### Paso 3: Enumerar subdominios mediante fuerza bruta

```bash
# Use dnsenum for comprehensive enumeration
dnsenum --dnsserver ns1.example.com --enum -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -r example.com -o dnsenum_output.xml

# Use dnsrecon with brute force
dnsrecon -d example.com -t brt -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Use gobuster for fast DNS brute forcing
gobuster dns -d example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -t 50 -o gobuster_dns.txt

# Use subfinder for passive subdomain discovery
subfinder -d example.com -all -o subfinder_results.txt

# Use amass for comprehensive enumeration (passive + active)
amass enum -d example.com -passive -o amass_passive.txt
amass enum -d example.com -active -brute -o amass_active.txt

# Combine and deduplicate results
cat subfinder_results.txt amass_passive.txt amass_active.txt gobuster_dns.txt | sort -u > all_subdomains.txt
```

### Paso 4: Enumerar DNS inverso y registros PTR

```bash
# Reverse DNS lookup on discovered IP ranges
dnsrecon -d example.com -t rvl -r 10.10.0.0/24

# PTR record enumeration for IP range
for ip in $(seq 1 254); do
  result=$(dig -x 10.10.1.$ip +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "10.10.1.$ip -> $result"
  fi
done

# Use Nmap for reverse DNS on a subnet
nmap -sL 10.10.0.0/24 | grep "(" | awk '{print $5, $6}'

# Check for DNS cache snooping (information about queried domains)
dig @ns1.example.com www.competitor.com +norecurse
```

### Paso 5: Analizar la configuración de seguridad DNS

```bash
# Check DNSSEC validation
dig example.com +dnssec +short
dig DNSKEY example.com +short
dig DS example.com +short

# Test for DNS rebinding vulnerability
# Check if the DNS server has a short TTL that could enable rebinding
dig example.com +noall +answer | grep -i ttl

# Check for open recursive resolver (misconfiguration)
dig @ns1.example.com google.com +recurse
# If it resolves, the server is an open resolver

# Check for wildcard DNS records
dig nonexistent-subdomain-xyz123.example.com +short
# If it resolves, a wildcard record exists

# Test DNS over HTTPS/TLS support
# DoH test
curl -s -H 'accept: application/dns-json' 'https://dns.google/resolve?name=example.com&type=A'

# Verify SPF record for email security
dig TXT example.com +short | grep "v=spf1"
# Check for overly permissive SPF (+all, ?all)
```

### Paso 6: Resolver y mapear todos los subdominios descubiertos

```bash
# Resolve all discovered subdomains to IP addresses
while read subdomain; do
  ip=$(dig +short A "$subdomain" | head -1)
  if [ -n "$ip" ]; then
    echo "$subdomain,$ip"
  fi
done < all_subdomains.txt > resolved_subdomains.csv

# Identify unique IP addresses and their locations
cut -d',' -f2 resolved_subdomains.csv | sort -u > unique_ips.txt

# Check for internal IP addresses leaked via DNS
grep -E "^10\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^192\.168\." resolved_subdomains.csv > internal_ip_leaks.txt

# Use httpx to probe web services on discovered subdomains
cat all_subdomains.txt | httpx -title -status-code -tech-detect -o httpx_results.txt

# Screenshot web services for documentation
cat all_subdomains.txt | httpx -screenshot -o screenshots/
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Zone Transfer (AXFR)** | Mecanismo DNS que replica el archivo de zona completo de un servidor primario a uno secundario; las transferencias no autorizadas exponen todos los registros de la zona |
| **Subdomain Enumeration** | Proceso de descubrir subdominios válidos mediante fuerza bruta, registros de transparencia de certificados, motores de búsqueda y bases de datos DNS pasivas |
| **DNSSEC** | Extensiones de seguridad DNS que añaden firmas criptográficas a las respuestas DNS, evitando ataques de envenenamiento de caché y suplantación |
| **SPF/DKIM/DMARC** | Protocolos de autenticación de correo electrónico definidos en registros DNS TXT que evitan la suplantación del correo y la suplantación de dominios |
| **Wildcard DNS** | Registro DNS que utiliza un asterisco (*) y coincide con cualquier consulta de subdominios inexistentes, lo que puede ocultar resultados de enumeración |
| **PTR Record** | Registro DNS inverso que asigna una dirección IP a un nombre de host, revelando a menudo convenciones internas de nombres y funciones de servidores |

## Herramientas y sistemas

- **dig**: Utilidad estándar de búsqueda DNS con compatibilidad completa con todos los tipos de registro, validación DNSSEC y consultas de transferencia de zona
- **dnsrecon**: Herramienta completa de enumeración DNS compatible con transferencias de zona, fuerza bruta, búsquedas inversas, inspección de caché y consultas Google dork
- **subfinder**: Herramienta rápida de descubrimiento pasivo de subdominios que consulta registros de transparencia de certificados, motores de búsqueda y bases de datos DNS
- **Amass (OWASP)**: Herramienta avanzada de mapeo de superficie de ataque con enumeración DNS pasiva y activa, análisis de grafos e integración de fuentes de datos
- **gobuster**: Herramienta rápida de fuerza bruta para la enumeración de subdominios DNS mediante listas de palabras configurables e hilos simultáneos

## Escenarios comunes

### Escenario: Reconocimiento externo para una prueba de penetración de una aplicación web

**Contexto**: Un consultor de seguridad realiza un reconocimiento externo para una prueba de penetración de una aplicación web. El dominio principal del cliente es example.com y el alcance incluye todos los subdominios y la infraestructura relacionada. El consultor tiene autorización para enumerar registros DNS y sondear los servicios web descubiertos.

**Enfoque**:
1. Consultar los registros NS, MX, TXT y SOA de example.com para mapear la infraestructura DNS
2. Intentar transferencias de zona contra ambos servidores de nombres; ns2 tiene éxito y revela 347 registros DNS, incluidos entornos internos de staging
3. Ejecutar subfinder y amass en modo pasivo para descubrir 89 subdominios adicionales a partir de registros de transparencia de certificados
4. Realizar fuerza bruta de subdominios con una lista de 20.000 palabras usando gobuster y descubrir 12 subdominios más que no aparecían en las fuentes pasivas
5. Resolver todos los subdominios e identificar 15 que resuelven a direcciones internas RFC1918 (divulgación de información)
6. Sondear todos los subdominios accesibles por web con httpx y descubrir un entorno de staging (staging.example.com) con credenciales predeterminadas
7. Informar al cliente de la vulnerabilidad de transferencia de zona, la divulgación de IP internas y el entorno de staging expuesto

**Errores frecuentes**:
- Enviar miles de consultas DNS por segundo y activar la limitación de velocidad o la protección contra DDoS basada en DNS
- No comprobar los registros DNS comodín, lo que produce falsos positivos en el descubrimiento de subdominios
- Omitir subdominios que utilizan proveedores DNS independientes o registros CNAME específicos de CDN
- Pasar por alto registros TXT que contienen claves de API, tokens de verificación o comentarios internos

## Formato de salida

```
## DNS Enumeration Report

**Target Domain**: example.com
**Authorized Nameservers**: ns1.example.com (203.0.113.10), ns2.example.com (203.0.113.11)

### Zone Transfer Status
| Nameserver | AXFR Result | Records Obtained |
|------------|-------------|------------------|
| ns1.example.com | REFUSED | 0 |
| ns2.example.com | SUCCESS | 347 records |

### Subdomain Discovery Summary
| Method | Subdomains Found |
|--------|-----------------|
| Zone Transfer | 347 |
| Passive (subfinder + amass) | 89 |
| Active Brute Force | 12 |
| **Total Unique** | **412** |

### Critical Findings
1. **Zone Transfer Allowed** (High): ns2.example.com allows AXFR from any source
2. **Internal IP Disclosure** (Medium): 15 subdomains resolve to RFC1918 addresses
3. **Exposed Staging Environment** (High): staging.example.com accessible with default credentials
4. **Missing DMARC Policy** (Medium): No DMARC record found, enabling email spoofing
5. **Weak SPF Record** (Low): SPF uses ~all (soft fail) instead of -all (hard fail)
```