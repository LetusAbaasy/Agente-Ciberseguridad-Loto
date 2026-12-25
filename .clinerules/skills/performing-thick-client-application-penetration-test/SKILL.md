---
name: prueba-de-penetracion-de-aplicaciones-cliente-grueso
description: Realiza una prueba de penetración de aplicaciones de cliente grueso (thick client)
  para identificar almacenamiento local inseguro, credenciales codificadas, secuestro de DLL (DLL hijacking),
  manipulación de memoria y comunicación insegura de API en aplicaciones de escritorio utilizando
  dnSpy, Procmon y Burp Suite.
domain: cybersecurity
subdomain: penetration-testing
tags:
- cliente-grueso
- aplicacion-escritorio
- dnSpy
- Procmon
- secuestro-dll
- analisis-binario
- intercepcion-api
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
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1003
---

# Realización de prueba de penetración de aplicaciones cliente grueso

## Descripción general

Las pruebas de penetración de cliente grueso (thick client o fat client) evalúan la seguridad de las aplicaciones de escritorio que se ejecutan localmente en las máquinas de los usuarios y se comunican con servidores backend. A diferencia de las aplicaciones web, los clientes gruesos presentan una superficie de ataque más amplia que incluye almacenamiento local de archivos, análisis binario, manipulación de memoria, inyección de DLL, intercepción de procesos y comunicación cliente-servidor. Entre los objetivos comunes se incluyen aplicaciones bancarias, clientes ERP (SAP GUI), plataformas de trading, sistemas de salud y software empresarial heredado.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren pruebas de penetración de aplicaciones de cliente grueso
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Instalador de la aplicación y credenciales válidas
- Máquina de pruebas Windows/Linux (aislada)
- Herramientas: dnSpy, Procmon, Process Hacker, Wireshark, Burp Suite, Echo Mirage, Fiddler, IDA Pro/Ghidra
- Acceso administrativo a la máquina de pruebas


> **Aviso legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no sean de su propiedad o para los cuales no tenga permiso por escrito es ilegal y puede violar las leyes de fraude informático.

## Fase 1 — Recopilación de información

### Análisis estático

```powershell
# Identify application technology
# Check file properties, signatures, framework (.NET, Java, C++, Electron)
file application.exe
# .NET -> dnSpy, JetBrains dotPeek
# Java -> JD-GUI, JADX
# C/C++ -> Ghidra, IDA Pro
# Electron -> extract asar archive

# Check for .NET framework
Get-ChildItem -Path "C:\Program Files\TargetApp" -Recurse -Filter "*.dll" |
  ForEach-Object { [System.Reflection.AssemblyName]::GetAssemblyName($_.FullName).FullName }

# Strings analysis
strings application.exe | findstr -i "password\|secret\|api\|key\|token\|jdbc\|connection"

# Check for hardcoded credentials
strings application.exe | findstr -i "username\|user=\|pass=\|pwd=\|admin"

# Review configuration files
type "C:\Program Files\TargetApp\app.config"
type "C:\Program Files\TargetApp\settings.xml"
type "%APPDATA%\TargetApp\config.json"

# Check for certificate pinning
strings application.exe | findstr -i "cert\|pin\|ssl\|tls"
```

### Descompilación .NET con dnSpy

```
# Open application in dnSpy
1. Launch dnSpy
2. File > Open > Select application.exe and DLLs
3. Search for:
   - "password", "secret", "connectionString"
   - Authentication methods
   - Encryption/decryption functions
   - API endpoints and keys
   - License validation logic

# Look for:
- Hardcoded credentials in source
- Insecure encryption (DES, MD5, base64 "encryption")
- SQL queries (potential injection)
- Disabled certificate validation
- Debug/verbose logging with sensitive data
```

## Fase 2 — Análisis dinámico

### Monitoreo de procesos

```powershell
# Monitor file system activity with Procmon
# Filters:
#   Process Name = application.exe
#   Operation = CreateFile, WriteFile, ReadFile, RegSetValue

# Key observations:
# - Where does the app store data? (AppData, temp, registry)
# - Does it write credentials to disk?
# - Does it create temporary files with sensitive data?
# - What registry keys does it access?

# Monitor with Process Hacker
# Check: loaded DLLs, network connections, handles, tokens

# Monitor network traffic
# Wireshark filter: ip.addr == <server_ip>
# Check for: unencrypted credentials, API keys, tokens
```

### Intercepción de tráfico

```bash
# Intercept HTTP/HTTPS traffic with Burp Suite
# Configure system proxy: 127.0.0.1:8080
# Install Burp CA certificate in Windows certificate store

# For non-HTTP protocols, use Echo Mirage
# Inject into process and intercept TCP/UDP traffic

# For HTTPS with certificate pinning:
# Method 1: Patch certificate validation in dnSpy
# Method 2: Use Frida to hook SSL validation
frida -l bypass_ssl_pinning.js -f application.exe

# Fiddler for .NET applications
# Enable HTTPS decryption
# Monitor API calls, request/response bodies
```

## Fase 3 — Pruebas de vulnerabilidades

### Evasión de autenticación

```
# Test local authentication bypass
1. Open dnSpy, find authentication method
2. Set breakpoint on credential validation
3. Modify return value to bypass (Debug > Set Next Statement)
4. Or: Patch binary to always return true

# Test for credential storage
# Check: registry, config files, SQLite databases, Windows Credential Manager
reg query "HKCU\Software\TargetApp" /s
type "%APPDATA%\TargetApp\user.db"
# SQLite: sqlite3 user.db ".dump"
```

### Secuestro de DLL (DLL Hijacking)

```powershell
# Identify DLL search order vulnerability
# Use Procmon to find DLLs loaded from writable paths
# Filter: Result = NAME NOT FOUND, Path ends with .dll

# Create malicious DLL
# msfvenom -p windows/exec CMD=calc.exe -f dll -o hijacked.dll
# Place in application directory or writable PATH directory

# DLL sideloading
# If app loads DLL without full path:
# 1. Create DLL with same exports
# 2. Place in app directory
# 3. DLL loads before legitimate version
```

### Análisis de memoria

```powershell
# Dump process memory
# Use Process Hacker > Process > Properties > Memory
# Search for plaintext credentials, tokens, session IDs

# Strings from memory dump
strings process_dump.dmp | findstr -i "password\|token\|session\|bearer"

# Modify memory values (license bypass, privilege escalation)
# Use Cheat Engine or x64dbg to:
# 1. Find memory address of authorization variable
# 2. Modify value (e.g., isAdmin = 0 -> isAdmin = 1)
```

### Validación de entradas

```
# SQL Injection in local database
# Test input fields with: ' OR 1=1--
# If app uses local SQLite/SQL Server Express

# Command injection
# Test fields that interact with OS:
# File paths: ..\..\..\..\windows\system32\cmd.exe
# Print/export: | calc.exe

# Buffer overflow
# Send oversized input to text fields
# Monitor with x64dbg for crashes
# Check for SEH-based or stack-based overflows
```

## Fase 4 — Pruebas de seguridad de API

```bash
# Capture API calls from thick client
# In Burp Suite, analyze:

# IDOR (Insecure Direct Object Reference)
# Change user IDs in requests to access other users' data
# GET /api/users/1001 -> GET /api/users/1002

# Authorization bypass
# Remove or modify JWT tokens
# Test role escalation: change role claim from "user" to "admin"

# Mass assignment
# Add additional parameters to API requests
# POST /api/profile {"name": "test", "isAdmin": true}

# Rate limiting
# Test for brute-force protection on login API
# Test for account lockout bypass
```

## Plantilla de hallazgos

| Hallazgo | Severidad | CVSS | Remediación |
|----------|-----------|------|-------------|
| Credenciales de base de datos codificadas en el binario | Crítica | 9.1 | Usar almacenamiento seguro de credenciales (DPAPI, bóveda) |
| Secuestro de DLL vía directorio de aplicación escribible | Alta | 7.8 | Usar rutas completas de DLL y validar firmas de DLL |
| Credenciales en texto plano en memoria | Alta | 7.5 | Limpiar la memoria tras su uso y emplear SecureString |
| Sin fijación de certificado (certificate pinning) | Media | 6.5 | Implementar certificate pinning |
| Base de datos SQLite local con contraseñas en texto claro | Crítica | 9.0 | Usar hashing bcrypt/Argon2 |
| Validación SSL deshabilitada en código | Alta | 8.1 | Habilitar validación adecuada de certificados |

## Referencias

- dnSpy: https://github.com/dnSpy/dnSpy
- Procmon: https://learn.microsoft.com/en-us/sysinternals/downloads/procmon
- OWASP Thick Client Testing Guide: https://owasp.org/www-project-thick-client-top-10/
- Ghidra: https://ghidra-sre.org/
- Echo Mirage: https://sourceforge.net/projects/echomirage/
