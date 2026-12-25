---
name: detección-de-movimiento-lateral-con-zeek
description: 'Detecta movimiento lateral en el tráfico de red mediante análisis de registros
  de Zeek (anteriormente Bro). Analiza conn.log, smb_mapping.log, smb_files.log, dce_rpc.log,
  kerberos.log y ntlm.log para identificar transferencias de archivos SMB, actividad de rociado
  de cuentas NTLM, ejecución remota de servicios y conexiones internas anómalas.

  '
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- zeek
- movimiento-lateral
- smb
- dce-rpc
- rociado-ntlm
- forense-de-red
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
- T1021
---

# Detección de Movimiento Lateral con Zeek

Analiza los registros de red de Zeek para identificar técnicas de movimiento lateral, incluyendo acceso a recursos compartidos administrativos SMB, creación remota de servicios DCE/RPC, rociado de cuentas NTLM, anomalías en tickets de Kerberos y grandes transferencias internas de datos que indiquen preparación (staging) o exfiltración entre hosts.

## Cuándo Usar

- Cazar movimiento lateral tras encontrar un indicador de compromiso inicial en un endpoint
- Investigar sospechas de rociado de cuentas NTLM o ataques Pass-the-Ticket en la red interna
- Monitorear tráfico SMB en busca de transferencias de archivos no autorizadas hacia recursos compartidos administrativos (`C$`, `ADMIN$`, `IPC$`)
- Detectar ejecución remota de servicios mediante DCE/RPC (PsExec, schtasks, patrones laterales de WMI)
- Construir reglas de alerta para anomalías de red interna en un despliegue NSMP basado en Zeek
- Realizar reconstrucción de línea de tiempo post-incidente utilizando registros de Zeek como fuente de evidencia a nivel de red

**No usar** como mecanismo de detección independiente. Zeek únicamente observa tráfico de red; combínalo con telemetría de endpoint (Sysmon, EDR) para obtener visibilidad completa. El tráfico SMB3 cifrado puede limitar la visibilidad de Zeek sobre los detalles a nivel de archivo.

## Requisitos Previos

- Zeek 6.0+ desplegado en un TAP de red o puerto SPAN que monitoree tráfico de VLAN interna
- Analizador SMB de Zeek habilitado (cargado por defecto: `@load base/protocols/smb`)
- Analizador DCE/RPC de Zeek habilitado (`@load base/protocols/dce-rpc`)
- Analizador Kerberos de Zeek habilitado (`@load base/protocols/krb`)
- Python 3.8+ (solo biblioteca estándar)
- Acceso al directorio de registros de Zeek (por defecto: `/opt/zeek/logs/current/`)
- Familiaridad con el formato de registro TSV de Zeek (campos separados por `\t`, líneas de encabezado con prefijo `#`)

## Flujo de Trabajo

### Paso 1: Verificar la Recopilación de Registros de Zeek

Confirma que Zeek está generando los archivos de registro requeridos para la detección de movimiento lateral:

```bash
# Check that all required analyzers are producing logs
ls -la /opt/zeek/logs/current/conn.log
ls -la /opt/zeek/logs/current/smb_mapping.log
ls -la /opt/zeek/logs/current/smb_files.log
ls -la /opt/zeek/logs/current/dce_rpc.log
ls -la /opt/zeek/logs/current/kerberos.log
ls -la /opt/zeek/logs/current/ntlm.log

# Quick field check on conn.log
zeek-cut id.orig_h id.resp_h id.resp_p proto service < /opt/zeek/logs/current/conn.log | head -20
```

### Paso 2: Analizar conn.log en Busca de Patrones Laterales Internos

Identifica conexiones entre hosts internos en puertos asociados con movimiento lateral:

```bash
# Extract SMB connections (port 445) between internal hosts
zeek-cut ts id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes \
  < /opt/zeek/logs/current/conn.log \
  | awk '$5 == 445 && $7 == "smb"'

# Extract DCE/RPC connections (port 135)
zeek-cut ts id.orig_h id.resp_h id.resp_p service \
  < /opt/zeek/logs/current/conn.log \
  | awk '$4 == 135'

# Extract WinRM connections (port 5985/5986)
zeek-cut ts id.orig_h id.resp_h id.resp_p service \
  < /opt/zeek/logs/current/conn.log \
  | awk '$4 == 5985 || $4 == 5986'
```

### Paso 3: Analizar el Acceso a Recursos Compartidos Administrativos SMB

Detecta el acceso a recursos compartidos administrativos (`C$`, `ADMIN$`, `IPC$`), que es el vector principal de herramientas como PsExec:

```bash
# Check smb_mapping.log for admin share access
zeek-cut ts id.orig_h id.resp_h path share_type \
  < /opt/zeek/logs/current/smb_mapping.log \
  | grep -iE '(C\$|ADMIN\$|IPC\$)'

# Check smb_files.log for file writes to admin shares
zeek-cut ts id.orig_h id.resp_h action path name size \
  < /opt/zeek/logs/current/smb_files.log \
  | grep -i 'SMB::FILE_WRITE'
```

Despliega el siguiente script de Zeek para generar alertas en `notice.log` ante acceso a recursos compartidos administrativos:

```zeek
@load base/protocols/smb
@load base/frameworks/notice

redef enum Notice::Type += {
    Admin_Share_Access
};

event smb1_tree_connect_andx_request(c: connection, hdr: SMB1::Header, path: string, service: string) {
    if ( /\$/ in path )
        NOTICE([$note=Admin_Share_Access,
                $msg=fmt("Admin share access: %s -> %s (%s)", c$id$orig_h, c$id$resp_h, path),
                $conn=c]);
}
```

### Paso 4: Detectar Operaciones Remotas de Servicios DCE/RPC

Monitorea la creación remota de servicios y el registro de tareas programadas mediante DCE/RPC:

```bash
# Look for service control manager operations (PsExec pattern)
zeek-cut ts id.orig_h id.resp_h endpoint operation \
  < /opt/zeek/logs/current/dce_rpc.log \
  | grep -iE '(svcctl|atsvc|ITaskSchedulerService)'
```

### Paso 5: Detectar Rociado de Cuentas NTLM (NTLM Account Spray)

Analiza `ntlm.log` en busca de anomalías de autenticación que indiquen reutilización de credenciales. El archivo `ntlm.log` de Zeek no expone hashes de contraseñas, por lo que esta detección identifica una sola cuenta autenticándose contra muchos hosts en una ventana corta — la firma de red de herramientas de rociado de credenciales como CrackMapExec:

```bash
# Extract NTLM authentications
zeek-cut ts id.orig_h id.resp_h username domainname server_nb_computer_name success \
  < /opt/zeek/logs/current/ntlm.log

# Failed NTLM authentications (brute force or credential testing)
zeek-cut ts id.orig_h id.resp_h username success \
  < /opt/zeek/logs/current/ntlm.log \
  | awk '$5 == "F"'

# Sort by timestamp for timeline analysis
zeek-cut ts id.orig_h id.resp_h username success \
  < /opt/zeek/logs/current/ntlm.log \
  | sort -k1,1
```

Despliega el siguiente script de Zeek para generar alertas en `notice.log` cuando una sola cuenta toque más hosts que el umbral en una ventana móvil:

```zeek
@load base/protocols/ntlm
@load base/frameworks/notice

redef enum Notice::Type += {
    NTLM_Account_Spray
};

global ntlm_tracker: table[string] of set[addr] &create_expire=5min;
const spray_threshold = 3 &redef;

event ntlm_log(rec: NTLM::Info) {
    if ( ! rec?$username || rec$username == "-" )
        return;
    if ( rec$username !in ntlm_tracker )
        ntlm_tracker[rec$username] = set();
    add ntlm_tracker[rec$username][rec$id$resp_h];
    if ( |ntlm_tracker[rec$username]| >= spray_threshold )
        NOTICE([$note=NTLM_Account_Spray,
                $msg=fmt("NTLM account spray: %s -> %d hosts", rec$username, |ntlm_tracker[rec$username]|),
                $sub=rec$username,
                $conn=rec$id]);
}
```

### Paso 6: Ejecutar el Agente de Análisis Automatizado

Usa el script `agent.py` incluido para una detección integral de movimiento lateral:

```bash
python3 agent.py /opt/zeek/logs/current/
python3 agent.py /opt/zeek/logs/2026-03-18/  # Analyze a specific date
```

## Verificación

- Confirmar que `conn.log` captura conexiones internas SMB (puerto 445) y DCE/RPC (puerto 135) con análisis correcto de campos
- Verificar que `smb_mapping.log` registra correctamente las rutas de recursos compartidos administrativos (`C$`, `ADMIN$`, `IPC$`)
- Probar con una ejecución conocida de PsExec en laboratorio: se espera ver `SMB FILE_WRITE` del binario del servicio seguido de `DCE/RPC svcctl CreateService`
- Validar el análisis del registro NTLM realizando una autenticación de prueba y confirmando que se capturan los campos de usuario, dominio y éxito; verificar que el script `NTLM Account Spray` de Zeek genera una entrada en `notice.log` al superar el umbral
- Cruzar las alertas de Zeek con el Event ID 1 de Sysmon (Process Creation) en el host objetivo para confirmar la detección de extremo a extremo
- Verificar que el agente maneja correctamente los formatos de registro TSV y JSON de Zeek
