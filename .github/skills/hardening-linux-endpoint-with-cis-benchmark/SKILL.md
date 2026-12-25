---
name: hardening-linux-endpoint-with-cis-benchmark
description: 'Endurece endpoints Linux utilizando recomendaciones del Benchmark CIS para Ubuntu, RHEL y CentOS con el fin de reducir la superficie de ataque, aplicar líneas base de seguridad y cumplir con requisitos de cumplimiento. Usar al desplegar nuevos servidores Linux, remediar hallazgos de auditoría o establecer líneas base de seguridad para infraestructura Linux. Se activa para solicitudes relacionadas con hardening de Linux, benchmarks CIS para Linux, líneas base de seguridad de servidores o cumplimiento de configuración en Linux.'
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- hardening
- linux-security
- CIS-benchmark
- Ubuntu
- RHEL
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
---
# Endurecimiento de Endpoint Linux con Benchmark CIS

## Cuándo Usar

Utilizar esta habilidad cuando:
- Se endurezcan servidores Linux (Ubuntu, RHEL, CentOS, Debian) frente a benchmarks CIS
- Se automaticen líneas base de seguridad en Linux mediante Ansible, OpenSCAP o scripts de shell
- Se cumplan requisitos de cumplimiento (PCI DSS, HIPAA, SOC 2) para endpoints Linux
- Se remedien hallazgos de escaneos de vulnerabilidades o auditorías de seguridad

**No usar** para endurecimiento de Windows (utilizar `hardening-windows-endpoint-with-cis-benchmark`).

## Requisitos Previos

- Acceso root o sudo en los endpoints Linux objetivo
- PDF del Benchmark CIS para la distribución objetivo (desde cisecurity.org)
- OpenSCAP o CIS-CAT para evaluación automatizada
- Ansible para remediación a escala empresarial (opcional)

## Flujo de Trabajo

### Paso 1: Configuración del Sistema de Archivos (Sección 1)

```bash
# 1.1.1 Disable unused filesystems
cat >> /etc/modprobe.d/CIS.conf << 'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
EOF

# 1.1.2 Ensure /tmp is a separate partition with nodev,nosuid,noexec
# /etc/fstab entry:
# tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0
systemctl unmask tmp.mount
systemctl enable tmp.mount

# 1.1.8 Ensure nodev option on /dev/shm
mount -o remount,nodev,nosuid,noexec /dev/shm
echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab

# 1.4 Secure boot settings
chown root:root /boot/grub/grub.cfg
chmod 600 /boot/grub/grub.cfg
# Set GRUB password
grub-mkpasswd-pbkdf2  # Generate hash, add to /etc/grub.d/40_custom
```

### Paso 2: Servicios y Red (Secciones 2-3)

```bash
# 2.1 Disable unnecessary services
systemctl disable --now avahi-daemon
systemctl disable --now cups
systemctl disable --now rpcbind
systemctl disable --now xinetd

# 2.2 Ensure NTP is configured
apt install chrony -y  # or systemd-timesyncd
systemctl enable --now chrony

# 3.1 Network parameters (host only, not router)
cat >> /etc/sysctl.d/99-cis.conf << 'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
sysctl --system

# 3.4 Configure firewall (UFW or firewalld)
ufw enable
ufw default deny incoming
ufw default allow outgoing
ufw allow ssh
```

### Paso 3: Control de Acceso (Secciones 4-5)

```bash
# 5.2 SSH Server Configuration (/etc/ssh/sshd_config)
sed -i 's/#Protocol 2/Protocol 2/' /etc/ssh/sshd_config
cat >> /etc/ssh/sshd_config << 'EOF'
LogLevel VERBOSE
MaxAuthTries 4
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
X11Forwarding no
MaxStartups 10:30:60
LoginGraceTime 60
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
EOF
systemctl restart sshd

# 5.3 Password policy (PAM)
# /etc/security/pwquality.conf
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1

# 5.4 User account settings
# /etc/login.defs
PASS_MAX_DAYS 365
PASS_MIN_DAYS 1
PASS_WARN_AGE 7

# Lock inactive accounts
useradd -D -f 30
```

### Paso 4: Auditoría y Registro (Sección 4)

```bash
# Install and configure auditd
apt install auditd audispd-plugins -y
systemctl enable --now auditd

# /etc/audit/rules.d/cis.rules
cat > /etc/audit/rules.d/cis.rules << 'EOF'
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/sudo.log -p wa -k actions
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k perm_mod
-a always,exit -F arch=b64 -S unlink -S rmdir -S rename -k delete
-w /sbin/insmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-e 2
EOF
augenrules --load

# Configure rsyslog for remote logging
echo "*.* @@syslog-server.corp.com:514" >> /etc/rsyslog.d/50-remote.conf
systemctl restart rsyslog
```

### Paso 5: Evaluar con OpenSCAP

```bash
# Install OpenSCAP
apt install openscap-scanner scap-security-guide -y

# Run CIS benchmark assessment
oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
  --results /tmp/cis_results.xml \
  --report /tmp/cis_report.html \
  /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml

# View HTML report in browser for detailed results
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **OpenSCAP** | Escáner SCAP (Security Content Automation Protocol) de código abierto para cumplimiento automatizado |
| **auditd** | Framework de auditoría de Linux para monitorear llamadas al sistema y acceso a archivos |
| **PAM** | Pluggable Authentication Modules; framework configurable de autenticación para Linux |
| **sysctl** | Configuración de parámetros del kernel Linux para ajuste de seguridad de red y sistema |
| **AIDE** | Advanced Intrusion Detection Environment; verificador de integridad de archivos para Linux |

## Herramientas y Sistemas

- **OpenSCAP**: Evaluación automatizada de benchmarks CIS para Linux
- **Ansible Lockdown**: Roles de Ansible para remediación automatizada de benchmarks CIS
- **Lynis**: Herramienta de auditoría de seguridad de código abierto para sistemas Linux/Unix
- **AIDE**: Monitoreo de integridad de archivos para endpoints Linux
- **auditd**: Framework de auditoría de Linux para monitoreo de llamadas al sistema

## Errores Comunes

- **Aplicar benchmarks de servidor a estaciones de trabajo**: CIS ofrece benchmarks separados para perfiles de servidor y estación de trabajo. Los de servidor deshabilitan servicios de escritorio.
- **Perder acceso SSH**: Configurar mal `sshd_config` (especialmente `PermitRootLogin` y `PasswordAuthentication`) puede bloquear a los administradores. Probar siempre los cambios SSH desde una segunda sesión.
- **No probar reglas de firewall**: Habilitar UFW sin permitir SSH primero desconectará las sesiones remotas de forma permanente.
- **Cambios de parámetros del kernel sin pruebas**: Algunas configuraciones de `sysctl` pueden afectar la red de las aplicaciones. Probar primero en entorno de pruebas (*staging*).
