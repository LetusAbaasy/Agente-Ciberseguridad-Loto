---
name: extracting-credentials-from-memory-dump
description: 'Extrae credenciales almacenadas en caché, hashes de contraseñas, tickets Kerberos y tokens de autenticación desde volcados de memoria de Windows utilizando Volatility 3, Mimikatz y pypykatz. Usar al realizar análisis forense de memoria o respuesta a incidentes sobre un volcado de LSASS o de memoria completa cuando se necesite recuperar credenciales o material Kerberos para la investigación.'
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- credential-extraction
- memory-forensics
- volatility
- mimikatz
- password-hashes
- incident-response
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1003
mitre_f3:
  tactics:
  - reconnaissance
  - positioning
  - initial-access
  techniques:
  - id: T1555
    name: Credentials from Password Stores
    tactic: reconnaissance
    source: attack
  - id: T1555.003
    name: 'Credentials from Password Stores: Credentials from Web Browsers'
    tactic: reconnaissance
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
---

# Extracción de Credenciales desde Volcado de Memoria

## Cuándo Usar
- Durante la respuesta a incidentes para determinar a qué credenciales tuvo acceso un atacante
- Al evaluar el alcance del compromiso de credenciales tras una brecha
- Para identificar cuentas que requieren restablecimiento inmediato de contraseña
- Al investigar movimiento lateral y ataques *pass-the-hash*/*pass-the-ticket*
- Para recuperar claves de cifrado o tokens de autenticación desde la memoria de procesos

## Requisitos Previos
- Volcado de memoria en formato raw, ELF o *crash dump*
- Volatility 3 con tablas de símbolos de Windows
- Mimikatz (para análisis fuera de línea de volcados LSASS extraídos)
- `pypykatz` (implementación en Python de Mimikatz para análisis en Linux)
- Comprensión de la autenticación en Windows (NTLM, Kerberos, DPAPI)
- Autorización legal apropiada para la extracción de credenciales

## Flujo de Trabajo

### Paso 1: Preparar Herramientas y Verificar el Volcado de Memoria

```bash
# Install analysis tools
pip install volatility3 pypykatz

# Verify memory dump integrity
sha256sum /cases/case-2024-001/memory/memory.raw

# Identify the OS version
vol -f /cases/case-2024-001/memory/memory.raw windows.info

# Verify LSASS process exists in memory
vol -f /cases/case-2024-001/memory/memory.raw windows.pslist | grep -i lsass

# Output:
# PID    PPID   ImageFileName   Offset(V)        Threads  Handles  SessionId
# 684    564    lsass.exe       0xffffe00123456   35       1234     0
```

### Paso 2: Extraer Hashes de Credenciales con Volatility

```bash
# Dump SAM database hashes from memory
vol -f /cases/case-2024-001/memory/memory.raw windows.hashdump \
   | tee /cases/case-2024-001/analysis/hashdump.txt

# Output format:
# User           RID    LM Hash                          NTLM Hash
# Administrator  500    aad3b435b51404eeaad3b435b51404ee  fc525c9683e8fe067095ba2ddc971889
# Guest          501    aad3b435b51404eeaad3b435b51404ee  31d6cfe0d16ae931b73c59d7e0c089c0
# DefaultAccount 503    aad3b435b51404eeaad3b435b51404ee  31d6cfe0d16ae931b73c59d7e0c089c0
# svcbackup      1001   aad3b435b51404eeaad3b435b51404ee  2b576acbe6bcfda7294d6bd18041b8fe

# Extract LSA secrets
vol -f /cases/case-2024-001/memory/memory.raw windows.lsadump \
   | tee /cases/case-2024-001/analysis/lsadump.txt

# Extract cached domain credentials
vol -f /cases/case-2024-001/memory/memory.raw windows.cachedump \
   | tee /cases/case-2024-001/analysis/cachedump.txt
```

### Paso 3: Volcar la Memoria del Proceso LSASS para Análisis Detallado

```bash
# Dump LSASS process memory (PID from Step 1)
vol -f /cases/case-2024-001/memory/memory.raw windows.memmap --pid 684 --dump \
   -o /cases/case-2024-001/analysis/lsass_dump/

# Alternative: Dump all files associated with LSASS
vol -f /cases/case-2024-001/memory/memory.raw windows.dumpfiles --pid 684 \
   -o /cases/case-2024-001/analysis/lsass_files/

# Use procdump plugin for cleaner process dump
vol -f /cases/case-2024-001/memory/memory.raw windows.dumpfiles \
   --pid 684 -o /cases/case-2024-001/analysis/

# Rename the dump file for pypykatz/mimikatz
mv /cases/case-2024-001/analysis/lsass_dump/pid.684.dmp \
   /cases/case-2024-001/analysis/lsass.dmp
```

### Paso 4: Extraer Credenciales con pypykatz

```bash
# Run pypykatz against the full memory dump
pypykatz lsa minidump /cases/case-2024-001/analysis/lsass.dmp \
   > /cases/case-2024-001/analysis/pypykatz_results.txt 2>&1

# Run pypykatz against the raw memory dump directly
pypykatz rekall /cases/case-2024-001/memory/memory.raw \
   > /cases/case-2024-001/analysis/pypykatz_full.txt 2>&1

# Parse pypykatz output for structured analysis
python3 << 'PYEOF'
import json

# pypykatz can also output JSON
import subprocess
result = subprocess.run(
    ['pypykatz', 'lsa', 'minidump', '/cases/case-2024-001/analysis/lsass.dmp', '-j'],
    capture_output=True, text=True
)

if result.stdout:
    data = json.loads(result.stdout)

    print("=== EXTRACTED CREDENTIALS ===\n")

    for session_key, session in data.get('logon_sessions', {}).items():
        username = session.get('username', 'Unknown')
        domain = session.get('domainname', '')
        logon_server = session.get('logon_server', '')
        logon_time = session.get('logon_time', '')
        sid = session.get('sid', '')

        if username and username != '(null)':
            print(f"Session: {domain}\\{username}")
            print(f"  SID: {sid}")
            print(f"  Logon Server: {logon_server}")
            print(f"  Logon Time: {logon_time}")

            # NTLM hashes
            msv = session.get('msv_creds', [])
            for cred in msv:
                nt = cred.get('NThash', '')
                lm = cred.get('LMHash', '')
                if nt:
                    print(f"  NTLM Hash: {nt}")
                if lm:
                    print(f"  LM Hash: {lm}")

            # Kerberos tickets
            kerb = session.get('kerberos_creds', [])
            for cred in kerb:
                password = cred.get('password', '')
                if password:
                    print(f"  Kerberos Password: {password}")
                tickets = cred.get('tickets', [])
                for ticket in tickets:
                    print(f"  Kerberos Ticket: {ticket.get('server', '')} (type: {ticket.get('enc_type', '')})")

            # WDigest (plaintext on older systems)
            wdigest = session.get('wdigest_creds', [])
            for cred in wdigest:
                pwd = cred.get('password', '')
                if pwd:
                    print(f"  WDigest Password: {pwd}")

            # DPAPI master keys
            dpapi = session.get('dpapi_creds', [])
            for cred in dpapi:
                mk = cred.get('masterkey', '')
                if mk:
                    print(f"  DPAPI Master Key: {mk[:40]}...")

            print()
PYEOF
```

### Paso 5: Extraer Tickets y Tokens Kerberos

```bash
# Extract Kerberos tickets from memory
python3 << 'PYEOF'
import subprocess, json

result = subprocess.run(
    ['pypykatz', 'lsa', 'minidump', '/cases/case-2024-001/analysis/lsass.dmp', '-j', '-k', '/cases/case-2024-001/analysis/kerberos/'],
    capture_output=True, text=True
)

# pypykatz exports .kirbi files to the specified directory
import os
kirbi_dir = '/cases/case-2024-001/analysis/kerberos/'
if os.path.exists(kirbi_dir):
    for f in os.listdir(kirbi_dir):
        if f.endswith('.kirbi'):
            filepath = os.path.join(kirbi_dir, f)
            size = os.path.getsize(filepath)
            print(f"  Kerberos ticket: {f} ({size} bytes)")
PYEOF

# Search process memory for authentication tokens and API keys
vol -f /cases/case-2024-001/memory/memory.raw windows.strings --pid 684 | \
   grep -iE '(bearer |authorization:|api[_-]key|token=|password=|secret=)' \
   > /cases/case-2024-001/analysis/auth_strings.txt

# Search for cloud credentials in memory
vol -f /cases/case-2024-001/memory/memory.raw windows.strings | \
   grep -iE '(AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|aws_secret_access_key)' \
   > /cases/case-2024-001/analysis/aws_credentials.txt

# Search for browser session tokens
vol -f /cases/case-2024-001/memory/memory.raw windows.strings | \
   grep -iE '(session_id=|PHPSESSID=|JSESSIONID=|_ga=|sid=)' \
   > /cases/case-2024-001/analysis/session_tokens.txt
```

### Paso 6: Compilar Informe de Hallazgos de Credenciales

```bash
# Generate credential compromise assessment
python3 << 'PYEOF'
print("""
CREDENTIAL EXTRACTION REPORT
==============================
Case: 2024-001
Source: memory.raw (16 GB Windows 10 memory dump)
Analysis Date: 2024-01-20

COMPROMISED ACCOUNTS:
=====================

1. Local Accounts (SAM):
   - Administrator (RID 500): NTLM hash extracted
   - svcbackup (RID 1001): NTLM hash extracted
   - SQLService (RID 1002): NTLM hash extracted

2. Domain Accounts (LSASS):
   - CORP\\admin.user: NTLM hash + Kerberos TGT
   - CORP\\svc.backup: NTLM hash + plaintext password (WDigest)
   - CORP\\domain.admin: Kerberos TGS tickets for 3 services

3. Cached Domain Credentials:
   - CORP\\helpdesk.user: DCC2 hash
   - CORP\\it.manager: DCC2 hash

4. Cloud Credentials:
   - AWS Access Key: AKIA... found in process memory (PID 3456)
   - Azure AD token found in browser process memory

IMMEDIATE ACTIONS REQUIRED:
- Reset passwords for all listed accounts
- Revoke and rotate AWS access keys
- Invalidate all active Kerberos tickets (krbtgt reset)
- Review DPAPI-protected data for additional exposure
""")
PYEOF
```

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| LSASS (Local Security Authority) | Proceso de Windows que gestiona la autenticación y almacena credenciales en memoria |
| Hash NTLM | Hash NT LAN Manager de la contraseña de usuario utilizado para autenticación |
| Kerberos TGT | Ticket Granting Ticket que permite solicitar tickets de servicio |
| WDigest | Protocolo de autenticación heredado que almacenaba contraseñas en texto plano en memoria (pre-Win8.1) |
| DPAPI | Data Protection API que utiliza claves maestras derivadas de credenciales de usuario |
| DCC2 (Domain Cached Credentials) | Hashes de contraseñas de dominio en caché para inicio de sesión sin conexión |
| LSA Secrets | Contraseñas cifradas de cuentas de servicio y otros secretos almacenados por LSA |
| Pass-the-Hash | Técnica de ataque que utiliza hashes NTLM extraídos sin conocer la contraseña en texto plano |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Volatility 3 | Framework forense de memoria con plugins `hashdump`, `lsadump` y `cachedump` |
| pypykatz | Implementación en Python de Mimikatz para análisis LSASS multiplataforma |
| Mimikatz | Herramienta de extracción de credenciales de Windows (usada offline sobre volcados) |
| secretsdump.py | Herramienta de Impacket para extraer secretos desde SAM/SYSTEM/SECURITY |
| hashcat | Descifrado de hashes de contraseñas para NTLM y DCC2 recuperados |
| John the Ripper | Herramienta alternativa para descifrado de contraseñas |
| Rubeus | Herramienta de manipulación y extracción de tickets Kerberos |
| Impacket | Kit de herramientas Python para trabajar con protocolos de red y credenciales de Windows |

## Escenarios Comunes

**Escenario 1: Evaluación de Credenciales Post-Brecha**
Extraer todas las credenciales en caché de la memoria de LSASS para determinar qué cuentas quedaron expuestas, priorizar el restablecimiento de contraseñas según nivel de privilegio, verificar material para *golden ticket* (hash `krbtgt`) y evaluar si las credenciales en la nube eran accesibles.

**Escenario 2: Investigación de Movimiento Lateral**
Extraer hashes NTLM y tickets Kerberos para comprender cómo se desplazó el atacante entre sistemas, identificar artefactos de *pass-the-hash*/*pass-the-ticket* y correlacionar las credenciales extraídas con eventos de inicio de sesión de red en los registros de eventos.

**Escenario 3: Robo de Credenciales por Operadores de Ransomware**
Analizar volcados de memoria previos al cifrado en busca de evidencia de ejecución de Mimikatz, extraer todos los tipos de credenciales disponibles, determinar si se obtuvieron credenciales de administrador de dominio, evaluar si `krbtgt` fue comprometida (*golden ticket*) y planificar la estrategia de rotación.

**Escenario 4: Robo de Credenciales en la Nube desde Endpoint**
Buscar en la memoria del endpoint claves de acceso de AWS, tokens de Azure y claves de cuentas de servicio de GCP almacenadas por herramientas CLI y navegadores, identificar permisos en la nube expuestos, rotar inmediatamente las credenciales descubiertas y auditar registros de auditoría en la nube por accesos no autorizados.

## Formato de Salida

```
Credential Extraction Summary:
  Source: memory.raw (16 GB, Windows 10 Build 19041)
  LSASS PID: 684

  Credentials Recovered:
    Local NTLM Hashes:        4 accounts
    Domain NTLM Hashes:       3 accounts
    Kerberos TGTs:             2 tickets
    Kerberos TGS:              5 service tickets
    Plaintext Passwords:       1 (WDigest - svc.backup)
    Cached Domain Creds:       2 DCC2 hashes
    LSA Secrets:               3 service account passwords
    DPAPI Master Keys:         4 keys recovered
    Cloud Credentials:         1 AWS access key, 1 Azure token

  Highest Privilege Compromised: Domain Admin (CORP\domain.admin)

  Recommended Actions:
    - Immediate: Reset all extracted account passwords
    - Immediate: Rotate AWS access key AKIA...
    - Urgent: Double krbtgt password reset (golden ticket mitigation)
    - High: Revoke all Kerberos tickets via krbtgt rotation
    - Medium: Audit DPAPI-protected data exposure
```
