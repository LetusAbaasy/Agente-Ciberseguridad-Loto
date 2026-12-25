---
name: escaneo-infraestructura-con-nessus
description: Tenable Nessus es el escáner de vulnerabilidades líder en la industria
  utilizado para identificar debilidades de seguridad en la infraestructura de red, incluidos
  servidores, estaciones de trabajo, dispositivos de red y sistemas operativos.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- gestion-vulnerabilidades
- cve
- nessus
- tenable
- escaneo-infraestructura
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
- T1046
---
# Escaneo de infraestructura con Nessus

## Resumen
Tenable Nessus es el escáner de vulnerabilidades líder en la industria utilizado para identificar debilidades de seguridad en la infraestructura de red, incluidos servidores, estaciones de trabajo, dispositivos de red y sistemas operativos. Esta habilidad cubre la configuración de políticas de escaneo, la ejecución de escaneos autenticados y no autenticados, la interpretación de resultados y la integración de Nessus en flujos continuos de gestión de vulnerabilidades.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el escaneo de infraestructura con Nessus
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos
- Licencia de Nessus Professional o Essentials instalada y activada
- Acceso de red a los sistemas objetivo (reglas de firewall que permitan la IP del escáner)
- Credenciales administrativas para escaneo autenticado
- Conocimiento de redes TCP/IP y servicios comunes
- Autorización por escrito para escanear los entornos objetivo

## Conceptos fundamentales

### Arquitectura de Nessus
Nessus opera como una aplicación cliente-servidor donde el motor de escaneo se ejecuta como un servicio (`nessusd`) en el sistema host. Utiliza una arquitectura basada en complementos (plugins) con más de 200.000 plugins actualizados semanalmente por el equipo de investigación de Tenable. Cada plugin evalúa una vulnerabilidad específica, configuración incorrecta o comprobación de cumplimiento.

### Tipos de escaneo
1. **Descubrimiento de hosts (Host Discovery)** - Identifica hosts activos usando ICMP, TCP, UDP y ARP
2. **Escaneo básico de red (Basic Network Scan)** - Política predeterminada que cubre vulnerabilidades comunes
3. **Escaneo avanzado (Advanced Scan)** - Política personalizada con selección granular de plugins
4. **Auditoría de parches con credenciales (Credentialed Patch Audit)** - Escaneo autenticado que verifica parches instalados
5. **Pruebas de aplicaciones web (Web Application Tests)** - Escanea vulnerabilidades específicas de aplicaciones web
6. **Auditoría de cumplimiento (Compliance Audit)** - Verifica frente a puntos de referencia CIS, DISA STIG y PCI DSS

### Familias de plugins
Nessus organiza los plugins en familias que incluyen:
- **Sistemas operativos**: Windows, Linux, macOS, Solaris
- **Dispositivos de red**: Cisco, Juniper, Palo Alto, Fortinet
- **Servidores web**: Apache, Nginx, IIS, Tomcat
- **Bases de datos**: Oracle, MySQL, PostgreSQL, MSSQL
- **Servicios**: DNS, SMTP, FTP, SSH, SNMP

## Flujo de trabajo

### Paso 1: Configuración inicial
```bash
# Start Nessus service
sudo systemctl start nessusd
sudo systemctl enable nessusd

# CLI management with nessuscli
/opt/nessus/sbin/nessuscli update --all
/opt/nessus/sbin/nessuscli fix --list

# Verify plugin count
/opt/nessus/sbin/nessuscli update --plugins-only
```

### Paso 2: Crear política de escaneo
Configure una política de escaneo personalizada a través de la interfaz web de Nessus en https://localhost:8834:

1. Navegue a Policies > New Policy > Advanced Scan
2. Configure los ajustes generales: nombre, descripción, objetivos
3. Establezca los ajustes de Discovery:
   - Host Discovery: Métodos de ping (ICMP, TCP SYN en los puertos 22, 80, 443)
   - Port Scanning: Escaneo SYN en puertos comunes o en los 65535 puertos
   - Service Discovery: Sondear todos los puertos en busca de servicios
4. Configure los ajustes de Assessment:
   - Accuracy: Anular precisión normal (reducir falsos positivos)
   - Web Applications: Habilitar si se escanean servidores web
5. Seleccione las familias de plugins relevantes para el entorno objetivo

### Paso 3: Configurar credenciales
Para escaneo autenticado, configure las credenciales en la pestaña Credentials:
- **SSH**: Usuario/contraseña o par de claves SSH
- **Windows**: Credenciales de dominio mediante SMB, WMI
- **SNMP**: Cadenas de comunidad (v1/v2c) o credenciales USM (v3)
- **Bases de datos**: Cadenas de conexión Oracle, MySQL, PostgreSQL
- **VMware**: Credenciales de vCenter o ESXi

### Paso 4: Ejecutar el escaneo
```
# Using Nessus REST API via curl
# Authenticate and get token
curl -k -X POST https://localhost:8834/session \
  -d '{"username":"admin","password":"password"}' \
  -H "Content-Type: application/json"

# Create scan
curl -k -X POST https://localhost:8834/scans \
  -H "X-Cookie: token=<TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "uuid": "<TEMPLATE_UUID>",
    "settings": {
      "name": "Infrastructure Scan Q1",
      "text_targets": "192.168.1.0/24",
      "enabled": true,
      "launch": "ON_DEMAND"
    }
  }'

# Launch scan
curl -k -X POST https://localhost:8834/scans/<SCAN_ID>/launch \
  -H "X-Cookie: token=<TOKEN>"

# Check scan status
curl -k -X GET https://localhost:8834/scans/<SCAN_ID> \
  -H "X-Cookie: token=<TOKEN>"
```

### Paso 5: Analizar resultados
Nessus categoriza los hallazgos por severidad:
- **Crítica (CVSS 9.0-10.0)**: Remediación inmediata requerida
- **Alta (CVSS 7.0-8.9)**: Remediar en un plazo de 7 a 14 días
- **Media (CVSS 4.0-6.9)**: Remediar en un plazo de 30 días
- **Baja (CVSS 0.1-3.9)**: Remediar durante la siguiente ventana de mantenimiento
- **Informativa**: No requiere acción inmediata

### Paso 6: Exportar e informar
```bash
# Export via REST API
curl -k -X POST "https://localhost:8834/scans/<SCAN_ID>/export" \
  -H "X-Cookie: token=<TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"format":"nessus"}'

# Supported formats: nessus (XML), csv, html, pdf
```

## Mejores prácticas
1. Programe los escaneos durante ventanas de mantenimiento para minimizar el impacto en producción
2. Utilice escaneo autenticado para detectar entre un 45 % y un 60 % más de vulnerabilidades
3. Excluya sistemas frágiles (dispositivos médicos, SCADA heredados) de escaneos agresivos
4. Mantenga políticas de escaneo separadas para diferentes segmentos de red
5. Actualice los plugins antes de cada escaneo para detectar CVE divulgados recientemente
6. Valide manualmente los hallazgos críticos antes de escalarlos a los equipos de remediación
7. Implemente análisis de tendencias de resultados para rastrear el progreso de remediación en el tiempo
8. Almacene los resultados de escaneo en Tenable.sc o Tenable.io para gestión centralizada

## Errores comunes
- Ejecutar únicamente escaneos no autenticados (omiten entre el 45 % y el 60 % de las vulnerabilidades)
- Escanear sin autorización por escrito (violaciones legales y éticas)
- Ignorar el impacto de rendimiento del escaneo en sistemas de producción
- No ajustar los plugins, generando excesivos falsos positivos
- No validar la conectividad de red del escáner antes de lanzar los escaneos
- Utilizar políticas de escaneo predeterminadas sin personalizarlas para el entorno

## Habilidades relacionadas
- performing-authenticated-vulnerability-scan
- prioritizing-vulnerabilities-with-cvss-scoring
- implementing-continuous-vulnerability-monitoring
- performing-network-vulnerability-assessment