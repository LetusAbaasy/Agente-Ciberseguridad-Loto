---
name: detección-de-escaneo-de-puertos-con-fail2ban
description: 'Configura Fail2ban con filtros y acciones personalizadas para detectar actividad
  de escaneo de puertos, intentos de fuerza bruta SSH y reconocimiento de red, bloqueando
  automáticamente las direcciones IP infractoras y alertando a los equipos de seguridad
  sobre sondeos de red sospechosos.

  '
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- seguridad-de-red
- fail2ban
- escaneo-de-puertos
- prevención-de-intrusiones
- defensa-automatizada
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
# Detección de Escaneo de Puertos con Fail2ban

## Cuándo Usar

- Bloquear automáticamente direcciones IP que realizan escaneos de puertos contra servidores expuestos a Internet
- Defender SSH, HTTP, FTP y otros servicios contra ataques de fuerza bruta mediante bloqueo automatizado de IP
- Crear filtros de detección personalizados para patrones de ataque específicos de la organización en archivos de registro
- Reducir el ruido de bots de escaneo automatizado antes de que el tráfico llegue al IDS/IPS para un análisis más profundo
- Implementar defensa en profundidad añadiendo respuesta automatizada basada en host al monitoreo de red

**No usar** como único control de seguridad de red, para proteger contra ataques distribuidos desde muchas IP de origen o como reemplazo de reglas de firewall y segmentación de red adecuadas.

## Requisitos Previos

- Fail2ban 0.11+ instalado (`fail2ban-client --version`)
- Acceso root/sudo para manipulación de iptables/nftables
- Servicios que registren intentos de conexión en archivos de log analizables (syslog, auth.log, access.log)
- iptables o nftables instalado y operativo como firewall del host
- Opcional: servidor SMTP para notificaciones por correo electrónico ante eventos de bloqueo

## Flujo de Trabajo

### Paso 1: Instalar y Configurar Fail2ban

```bash
# Install Fail2ban
sudo apt install -y fail2ban

# Create local configuration (never edit jail.conf directly)
sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local

# Configure global defaults
sudo tee /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
# Ban duration (1 hour default, escalates for repeat offenders)
bantime = 3600
# Detection window
findtime = 600
# Max failures before ban
maxretry = 5
# Ban action using iptables
banaction = iptables-multiport
banaction_allports = iptables-allports
# Email notifications
destemail = security@example.com
sender = fail2ban@example.com
mta = sendmail
action = %(action_mwl)s

# Ignore internal networks
ignoreip = 127.0.0.1/8 ::1 10.10.0.0/16

# Use systemd journal backend where available
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 7200
findtime = 300

[sshd-ddos]
enabled = true
port = ssh
filter = sshd-ddos
logpath = /var/log/auth.log
maxretry = 6
bantime = 3600
EOF
```

### Paso 2: Crear un Filtro Personalizado de Detección de Escaneo de Puertos

```bash
# Create iptables logging rule for dropped connections
sudo iptables -N PORTSCAN
sudo iptables -A PORTSCAN -j LOG --log-prefix "PORTSCAN_DETECTED: " --log-level 4
sudo iptables -A PORTSCAN -j DROP

# Log SYN packets to closed ports (indicates scanning)
sudo iptables -A INPUT -p tcp --tcp-flags SYN,ACK,FIN,RST SYN -m state --state NEW \
  -m recent --name portscan --set
sudo iptables -A INPUT -p tcp --tcp-flags SYN,ACK,FIN,RST SYN -m state --state NEW \
  -m recent --name portscan --rcheck --seconds 10 --hitcount 20 -j PORTSCAN

# Create Fail2ban filter for port scanning
sudo tee /etc/fail2ban/filter.d/portscan.conf << 'EOF'
[Definition]
# Match iptables port scan log entries
failregex = PORTSCAN_DETECTED: .* SRC=<HOST> DST=\S+ .* DPT=\d+
ignoreregex =
datepattern = {^LN-BEG}
EOF

# Create Fail2ban filter for Nmap detection via kernel logs
sudo tee /etc/fail2ban/filter.d/nmap-scan.conf << 'EOF'
[Definition]
# Detect rapid connection attempts to multiple ports from same source
failregex = kernel: \[.*\] PORTSCAN_DETECTED: .* SRC=<HOST>
            iptables: .* PORTSCAN .* SRC=<HOST>
ignoreregex =
datepattern = {^LN-BEG}
EOF

# Create filter for HTTP scanning/probing
sudo tee /etc/fail2ban/filter.d/http-scan.conf << 'EOF'
[Definition]
# Detect scanners probing for common vulnerabilities
failregex = ^<HOST> .* "(GET|POST|HEAD) /(wp-login|wp-admin|phpmyadmin|admin|.env|xmlrpc|wp-content/uploads).*" (403|404|444)
            ^<HOST> .* "(GET|POST) /.*\.(php|asp|aspx|jsp|cgi)\?.*" (403|404)
            ^<HOST> .* "() .*" 400
            ^<HOST> .* "(GET|POST) /.*" 400
ignoreregex =
datepattern = {^LN-BEG}
EOF
```

### Paso 3: Configurar la Jaula (Jail) para Escaneo de Puertos

```bash
# Add port scan jails to jail.local
sudo tee -a /etc/fail2ban/jail.local << 'EOF'

[portscan]
enabled = true
filter = portscan
logpath = /var/log/kern.log
maxretry = 10
findtime = 60
bantime = 86400
banaction = iptables-allports
action = %(action_mwl)s

[nmap-scan]
enabled = true
filter = nmap-scan
logpath = /var/log/kern.log
maxretry = 5
findtime = 30
bantime = 86400
banaction = iptables-allports
action = %(action_mwl)s

[http-scan]
enabled = true
filter = http-scan
logpath = /var/log/nginx/access.log
maxretry = 10
findtime = 300
bantime = 3600
banaction = iptables-multiport
port = http,https

[recidive]
enabled = true
filter = recidive
logpath = /var/log/fail2ban.log
bantime = 604800
findtime = 86400
maxretry = 3
banaction = iptables-allports
action = %(action_mwl)s
EOF
```

### Paso 4: Configurar Acciones Avanzadas de Bloqueo

```bash
# Create custom action that blocks and sends webhook notification
sudo tee /etc/fail2ban/action.d/iptables-webhook.conf << 'EOF'
[Definition]
actionstart = <iptables> -N f2b-<name>
              <iptables> -A f2b-<name> -j RETURN
              <iptables> -I <chain> -p <protocol> -j f2b-<name>

actionstop = <iptables> -D <chain> -p <protocol> -j f2b-<name>
             <iptables> -F f2b-<name>
             <iptables> -X f2b-<name>

actioncheck = <iptables> -n -L <chain> | grep -q 'f2b-<name>[ \t]'

actionban = <iptables> -I f2b-<name> 1 -s <ip> -j <blocktype>
            curl -s -X POST "<webhook_url>" \
              -H "Content-Type: application/json" \
              -d '{"text":"[Fail2ban] Banned <ip> from <name> jail (failures: <failures>)"}'

actionunban = <iptables> -D f2b-<name> -s <ip> -j <blocktype>

[Init]
chain = INPUT
blocktype = DROP
webhook_url = https://hooks.slack.com/services/XXXX/YYYY/ZZZZ
EOF

# Create escalating ban action for repeat offenders
sudo tee /etc/fail2ban/action.d/escalating-ban.conf << 'EOF'
[Definition]
actionban = <iptables> -I f2b-<name> 1 -s <ip> -j DROP
            echo "$(date) BAN <ip> jail=<name> failures=<failures> bantime=<bantime>" >> /var/log/fail2ban-bans.log

actionunban = <iptables> -D f2b-<name> -s <ip> -j DROP
              echo "$(date) UNBAN <ip> jail=<name>" >> /var/log/fail2ban-bans.log
EOF
```

### Paso 5: Probar y Validar la Detección

```bash
# Restart Fail2ban
sudo systemctl restart fail2ban

# Verify jails are active
sudo fail2ban-client status
sudo fail2ban-client status sshd
sudo fail2ban-client status portscan

# Test the port scan filter with a regex check
sudo fail2ban-regex /var/log/kern.log /etc/fail2ban/filter.d/portscan.conf

# Test the HTTP scan filter
sudo fail2ban-regex /var/log/nginx/access.log /etc/fail2ban/filter.d/http-scan.conf

# Simulate a port scan from a test machine (authorized)
# From the test machine:
nmap -sS -p 1-1000 <target_ip>

# Verify the scanner gets banned
sudo fail2ban-client status portscan
# Should show the test IP in the banned list

# Check iptables for the ban rule
sudo iptables -L f2b-portscan -n

# Unban the test IP
sudo fail2ban-client set portscan unbanip <test_ip>
```

### Paso 6: Monitorear y Mantener

```bash
# View real-time ban activity
sudo tail -f /var/log/fail2ban.log | grep -E "Ban|Unban"

# Generate daily summary report
sudo tee /usr/local/bin/fail2ban-report.sh << 'SCRIPT'
#!/bin/bash
echo "=== Fail2ban Daily Report $(date) ==="
echo ""
echo "Active Jails:"
sudo fail2ban-client status | grep "Jail list"
echo ""
echo "Currently Banned IPs:"
for jail in $(sudo fail2ban-client status | grep "Jail list" | sed 's/.*://;s/,//g'); do
    count=$(sudo fail2ban-client status "$jail" | grep "Currently banned" | awk '{print $NF}')
    if [ "$count" -gt 0 ]; then
        echo "  $jail: $count banned"
        sudo fail2ban-client status "$jail" | grep "Banned IP"
    fi
done
echo ""
echo "Last 24 hours - Ban count by jail:"
grep "Ban " /var/log/fail2ban.log | grep "$(date +%Y-%m-%d)" | awk '{print $NF}' | sort | uniq -c | sort -rn
SCRIPT
chmod +x /usr/local/bin/fail2ban-report.sh

# Schedule daily report
echo "0 8 * * * root /usr/local/bin/fail2ban-report.sh | mail -s 'Fail2ban Report' security@example.com" | sudo tee /etc/cron.d/fail2ban-report

# Persist iptables rules across reboots
sudo apt install iptables-persistent
sudo netfilter-persistent save
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Jail (Jaula)** | Unidad de configuración de Fail2ban que combina un filtro (qué detectar), una acción (qué hacer) y parámetros (umbrales, tiempos) para un servicio específico |
| **Filter (Filtro)** | Patrones de expresiones regulares que Fail2ban aplica a archivos de registro para identificar intentos fallidos de autenticación, escaneos u otra actividad maliciosa |
| **Recidive Jail** | Metajaula que monitorea el propio registro de Fail2ban para detectar reincidentes, aplicando duraciones de bloqueo crecientes a IPs bloqueadas varias veces |
| **Find Time** | Ventana de tiempo en segundos durante la cual Fail2ban cuenta entradas coincidentes; alcanzar `maxretry` fallos dentro de `findtime` activa un bloqueo |
| **Ban Action** | Comando o script ejecutado cuando se bloquea una IP; típicamente agrega reglas de firewall pero puede extenderse a webhooks, alertas SIEM o listas de bloqueo |
| **Ignore IP** | Lista blanca de direcciones IP o rangos CIDR que nunca se bloquean, evitando el bloqueo accidental de redes confiables y sistemas de monitoreo |

## Herramientas y Sistemas

- **Fail2ban 0.11+**: Marco de prevención de intrusiones basado en análisis de registros que bloquea direcciones IP según coincidencia de patrones en cualquier archivo de log
- **iptables/nftables**: Firewall del kernel de Linux utilizado por las acciones de bloqueo de Fail2ban para bloquear direcciones IP infractoras en la capa de red
- **fail2ban-regex**: Utilidad de prueba para validar expresiones regulares de filtros contra archivos de registro reales antes de desplegar en producción
- **fail2ban-client**: Herramienta de línea de comandos para consultar el estado de las jaulas, bloquear/desbloquear IPs manualmente y recargar la configuración
- **rsyslog/syslog-ng**: Demonios de registro del sistema que generan los archivos de log que Fail2ban monitorea para detectar ataques

## Escenarios Comunes

### Escenario: Defensa de un Servidor Web Público Contra Escaneos Automatizados

**Contexto**: Una empresa opera un servidor web público que recibe miles de intentos de escaneo automatizado diarios de bots que sondean rutas vulnerables (/wp-admin, /phpmyadmin, /.env). El equipo de seguridad quiere bloquear automáticamente a los escáneres permitiendo el tráfico legítimo. El servidor ejecuta Nginx en Ubuntu 22.04.

**Enfoque**:
1. Instalar Fail2ban y configurarlo para monitorear los registros de acceso de Nginx en busca de patrones de escaneo (respuestas 404/403 a rutas de vulnerabilidades conocidas)
2. Crear un filtro `http-scan` personalizado que coincida con firmas comunes de escáneres y URIs de sondeo de vulnerabilidades
3. Configurar `maxretry` en 10 dentro de un `findtime` de 5 minutos, con un `bantime` de 1 hora para la primera infracción
4. Habilitar la jaula `recidive` para escalar la duración del bloqueo a 7 días para reincidentes
5. Configurar notificaciones mediante webhook a Slack para visibilidad en tiempo real de la actividad de bloqueo
6. Agregar reglas de registro de iptables para paquetes SYN a puertos cerrados con el fin de detectar escaneos de puertos
7. Crear un script de informe diario que muestre las IPs bloqueadas, los patrones de ataque y la distribución geográfica

**Errores Frecuentes**:
- Establecer `maxretry` demasiado bajo (por ejemplo, 1-2), causando que usuarios legítimos que escriben mal URLs sean bloqueados
- No incluir en la lista blanca sistemas de monitoreo (Nagios, UptimeRobot) que puedan activar filtros con sus comprobaciones de estado
- Olvidar persistir las reglas de iptables, perdiendo todos los bloqueos tras un reinicio
- No probar los filtros con `fail2ban-regex` antes de desplegarlos, lo que provoca ausencia de coincidencias o falsos positivos excesivos

## Formato de Salida

```
## Fail2ban Port Scan Defense Report

**Server**: web-prod-01 (203.0.113.50)
**Reporting Period**: 2024-03-15 00:00 to 2024-03-16 00:00 UTC

### Active Jails

| Jail | Filter | Max Retry | Ban Time | Currently Banned |
|------|--------|-----------|----------|------------------|
| sshd | sshd | 3 | 2 hours | 12 IPs |
| portscan | portscan | 10 | 24 hours | 47 IPs |
| http-scan | http-scan | 10 | 1 hour | 89 IPs |
| recidive | recidive | 3 | 7 days | 8 IPs |

### 24-Hour Summary
- Total ban events: 347
- Unique IPs banned: 156
- Top attacking country: CN (67 IPs), RU (34 IPs), US (21 IPs)
- Most targeted service: HTTP scanning (214 bans)
- Recidive escalations: 8 IPs banned for 7 days

### Top 5 Banned IPs
| IP Address | Jail | Ban Count | First Seen | Last Seen |
|------------|------|-----------|------------|-----------|
| 45.33.32.156 | portscan | 12 | 00:15 | 23:47 |
| 198.51.100.23 | http-scan | 8 | 02:30 | 18:22 |
| 203.0.113.100 | sshd | 6 | 05:12 | 21:33 |
```
