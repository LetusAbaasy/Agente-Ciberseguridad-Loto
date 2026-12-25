---
name: conducting-network-penetration-test
description: 'Realiza pruebas de penetración exhaustivas en entornos de red autorizados mediante la realización de descubrimiento de hosts, escaneo de puertos, enumeración de servicios, identificación de vulnerabilidades y explotación controlada para evaluar la postura de seguridad de la infraestructura de red. El tester sigue el método PTES desde la recolección de información hasta la fase de post-explotación y reporte. Se activa para solicitudes que involucren pruebas de penetración en redes, evaluaciones de seguridad de infraestructura, pruebas internas de redes o pruebas externas de perímetro.

  '
domain: cybersecurity
subdomain: penetration-testing
tags:
- network-pentest
- Nmap
- Metasploit
- vulnerability-exploitation
- infrastructure-security
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1046
- T1595.002
- T1190
- T1210
- T1021
- T1078
---
# Realizar Prueba de Penetración en Red

## Cuándo Usar

- Evaluar la postura de seguridad de infraestructuras internas o externas de red antes o después del despliegue
- Validar reglas de firewall, segmentación de redes y controles de acceso bajo condiciones realistas de ataque
- Identificar vulnerabilidades explotables en servicios, protocolos y configuraciones de red
- Cumplir requisitos de conformidad como PCI-DSS, HIPAA, SOC 2 o ISO 27001 que exigen pruebas de penetración periódicas
- Evaluar la efectividad de IDS/IPS, SIEM y equipos de SOC frente a tráfico real de ataque

**No usar** para probar redes sin autorización escrita previa del propietario del activo, contra sistemas productivos sin ventana de cambio pre-aprobada y plan de rollback, o para pruebas de denegación de servicio a menos que estén explícitamente definidas y autorizadas.

## Requisitos Previos

- Documento firmado de Reglas de Operación (RoE) especificando rangos IP objetivo, hosts excluidos, horarios de prueba y contactos de emergencia
- Carta de autorización escrita (carta de "salir del problema") del propietario de la red
- Portátil dedicado con Kali Linux o distribución equivalente con herramientas actualizadas
- Acceso VPN o directo a la red objetivo según definido en el RoE
- Canal de comunicación fuera de banda con el equipo de respuesta a incidentes del cliente
- Documento de alcance listando rangos IP, dominios incluidos y sistemas explícitamente excluidos (dispositivos médicos, SCADA, infraestructura crítica)

## Flujo de Trabajo

### Paso 1: Pre-Evaluación y Validación de Alcance

Validar el alcance confirmando rangos IP con el cliente. Verificar que todas las direcciones IP en el alcance sean propiedad del cliente mediante búsquedas WHOIS en ARIN/RIPE. Confirmar horarios de prueba, procedimientos de escalado y cualquier restricción de sensibilidad. Configurar el entorno de prueba con una máquina virtual dedicada, conexión VPN y registro activo en todas las herramientas. Crear un log de actividades timestamp que registre cada comando ejecutado, cada escaneo lanzado y cada explotación intentada durante la evaluación.

### Paso 2: Descubrimiento de Hosts y Mapeo de Red

Identificar hosts vivos dentro del alcance autorizado mediante técnicas de descubrimiento en capas:

- **Escaneo ICMP**: `nmap -sn -PE -PP -PM 10.10.0.0/16 -oA discovery_icmp` para encontrar hosts que responden a ping
- **Escaneo ARP** (redes internas): `nmap -sn -PR 10.10.0.0/24 -oA discovery_arp` o `arp-scan -l` para enumeración de subred local
- **Descubrimiento TCP SYN**: `nmap -sn -PS21,22,25,80,443,445,3389,8080 10.10.0.0/16 -oA discovery_tcp` para encontrar hosts con ICMP bloqueado
- **Descubrimiento UDP**: `nmap -sn -PU53,161,500 10.10.0.0/16 -oA discovery_udp` para hosts que solo responden en UDP

Consolidar los hosts vivos en una lista objetivo. Mapear la topología de red identificando gateways, límites de VLAN y relaciones de confianza usando traceroute y adivinanza de comunidades SNMP donde autorizado.

### Paso 3: Escaneo de Puertos y Enumeración de Servicios

Realizar escaneos detallados en los hosts descubiertos:

- **Escaneo completo TCP**: `nmap -sS -p- --min-rate 1000 -T4 -oA full_tcp <target>` para identificar todos los puertos TCP abiertos
- **Puertos UDP principales**: `nmap -sU --top-ports 200 -T4 -oA top_udp <target>` para servicios UDP comúnmente explotables
- **Detección de versiones de servicio**: `nmap -sV -sC -p <open_ports> -oA service_enum <target>` para fingerprinting de versiones y ejecución de scripts NSE predeterminados
- **Fingerprinting de OS**: `nmap -O --osscan-guess -oA os_detection <target>` para identificar sistemas operativos

Enumerar servicios descubiertos en profundidad usando herramientas específicas de protocolo:
- SMB: `enum4linux -a <target>`, `crackmapexec smb <target> --shares`
- SNMP: `snmpwalk -v2c -c public <target>`
- DNS: `dig axfr @<dns_server> <domain>` para intentos de transferencia de zonas
- LDAP: `ldapsearch -x -H ldap://<target> -b "dc=example,dc=com"`

### Paso 4: Identificación de Vulnerabilidades

Correlacionar versiones de servicios descubiertas con bases de datos de vulnerabilidades conocidas:

- Ejecutar `nmap --script vuln -p <ports> <target>` para scripts NSE de vulnerabilidad
- Usar `searchsploit <service> <version>` para consultar la base de datos Exploit-DB en modo offline
- Cruzar referencias con NVD (National Vulnerability Database) y registros CVE para vulnerabilidades confirmadas
- Comprobar credenciales predeterminadas en interfaces de gestión (Tomcat Manager, Jenkins, phpMyAdmin, consolas de bases de datos)
- Probar configuraciones comunes: FTP anónimo, relays SMTP abiertos, comunidades SNMP sin restricciones, exportaciones NFS sin autenticación

Priorizar vulnerabilidades por puntuación CVSS, explotabilidad y impacto empresarial. Documentar cada hallazgo con identificador CVE, host afectado, servicio y versión.

### Paso 5: Explotación Controlada

Intentar la explotación controlada de vulnerabilidades validadas usando el principio de acceso mínimo necesario:

- **Framework Metasploit**: `msfconsole` con módulos de explotación adecuados para vulnerabilidades confirmadas. Establecer RHOSTS, RPORT y opciones de payload. Preferir Meterpreter bind/reverse TCP para flexibilidad post-explotación.
- **Explotación manual**: Usar exploits públicos de prueba de concepto desde Exploit-DB tras revisión de código. Compilar y modificar según sea necesario para el entorno objetivo.
- **Ataques de credenciales**: Utilizar `hydra` o `crackmapexec` para "password spraying" contra servicios descubiertos (SSH, RDP, SMB, autenticación HTTP básica) usando listas comunes de credenciales. Respetar políticas de bloqueo.
- **Pass-the-hash / relay**: Si se obtienen hashes NTLM, intentar pass-the-hash con `impacket-psexec` o ataques de relé con `impacket-ntlmrelayx` donde el cifrado SMB esté deshabilitado.

Documentar cada intento de explotación incluyendo fallos. Capturar capturas de pantalla de compromisos exitosos mostrando nombre del host, IP, usuario actual y nivel de privilegio.

### Paso 6: Post-Explotación y Pivoting

Después de obtener acceso a un host, demostrar el impacto empresarial:

- **Escalado de privilegios**: Verificar rutas locales de escalado de privilegios usando `linpeas.sh` (Linux) o `winPEAS.exe` (Windows). Buscar servicios mal configurados, binarios SUID, rutas de servicio sin comillas, o exploits del kernel.
- **Recolección de credenciales**: Extraer credenciales almacenadas en memoria (`mimikatz`), archivos (archivos de configuración, almacenes de navegador) o hashes cacheados (`hashdump`).
- **Movimiento lateral**: Usar credenciales obtenidas para pivotear a sistemas adicionales. Probar segmentación de red intentando alcanzar redes fuera del alcance desde hosts comprometidos.
- **Acceso a datos sensibles**: Identificar datos sensibles accesibles desde sistemas comprometidos (bases de datos PII, compartimentos de archivos, archivos de respaldo) y documentar acceso sin exfiltrar datos reales.

Mantener notas detalladas sobre cada punto de pivot, credencial obtenida y sistema accedido para construir la narrativa del ataque.

### Paso 7: Limpieza y Reporte

Eliminar todos los artefactos de prueba de los sistemas comprometidos:

- Eliminar herramientas subidas, shells y archivos temporales
- Eliminar cualquier cuenta creada durante las pruebas
- Revertir cambios de configuración realizados durante la explotación
- Verificar la limpieza mediante reescaneo de hosts afectados

Preparar el informe de prueba de penetración con resumen ejecutivo, descripción del método, detalles de hallazgos con puntuaciones CVSS, evidencia de prueba de concepto y recomendaciones priorizadas de mitigación.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Reglas de Operación (RoE)** | Documento formal que define el alcance, límites, horarios de prueba, acciones autorizadas y procedimientos de escalado para una prueba de penetración |
| **Pivot** | Usar un host comprometido como punto de relé para acceder a segmentos adicionales de red no directamente accesibles desde la posición del tester |
| **Enumeración de Servicios** | Proceso de identificar servicios en ejecución, sus versiones y configuraciones en hosts descubiertos para mapear el área de ataque |
| **Spraying de Credenciales** | Probar un pequeño número de contraseñas comunes contra muchos cuentas simultáneamente para evitar umbrales de bloqueo de cuenta |
| **CVSS** | Sistema común de puntuación de vulnerabilidades; marco industrial estándar para calificar la gravedad de vulnerabilidades en una escala de 0 a 10 |
| **Movimiento Lateral** | Técnicas utilizadas para moverse de un sistema comprometido a otro dentro de una red, ampliando el alcance del acceso |
| **Post-Explotación** | Actividades realizadas tras la primera vulnerabilidad comprometida incluyendo escalado de privilegios, persistencia, recolección de credenciales y acceso a datos |

## Herramientas y Sistemas

- **Nmap**: Descubrimiento de red, escaneo de puertos, enumeración de servicios y detección de vulnerabilidades mediante el Motor de Scripting de Nmap (NSE)
- **Framework Metasploit**: Framework de explotación que proporciona módulos de explotación, payloads, codificadores y herramientas post-explotación para la explotación de vulnerabilidades validadas
- **CrackMapExec**: Herramienta versátil para entornos Windows/Active Directory que soporta enumeración y explotación mediante SMB, WinRM, LDAP y MSSQL
- **Impacket**: Biblioteca en Python que proporciona acceso programático a protocolos de red (SMB, MSRPC, Kerberos) utilizado para ataques de relé y ejecución remota
- **Burp Suite**: Proxy de aplicaciones web usado cuando servicios de red exponen interfaces de gestión basadas en HTTP

## Escenarios Comunes

### Escenario: Prueba de Penetración Interna en una Institución Financiera

**Contexto**: El cliente es un banco de tamaño mediano que requiere conformidad PCI-DSS. Alcance incluye la red corporativa interna (10.10.0.0/16), excluyendo sistemas de procesamiento de pagos en una VLAN separada. Ventana de prueba es lunes a viernes 20:00-06:00 para minimizar impacto en operaciones.

**Enfoque**:
1. Realizar descubrimiento basado en ARP en subredes accesibles y descubrimiento TCP SYN para hosts con ICMP deshabilitado
2. Ejecutar escaneos completos de puertos en todos los hosts descubiertos, priorizando servidores Windows y controladores de dominio
3. Enumerar compartimentos SMB, comunidades SNMP y interfaces web de gestión para "ganancias rápidas"
4. Identificar y explotar una instancia de Apache Tomcat no parcheada con credenciales predeterminadas para obtener punto inicial de acceso
5. Escalar privilegios mediante una vulnerabilidad local del kernel de Windows, luego extraer credenciales del dominio cacheado con Mimikatz
6. Demostrar movimiento lateral al servidor de base de datos que contiene registros de clientes, probando la falta de segmentación adecuada
7. Documentar el camino completo desde acceso inicial hasta acceso a datos sensibles, con pasos de mitigación para cada vulnerabilidad

**Errores comunes**:
- Escanear demasiado agresivamente durante horas laborales y activar alertas en IDS o interrumpir servicios
- No verificar que todas las IPs objetivo sean realmente propiedad del cliente antes de escanear
- No documentar intentos de explotación fallidos, perdiendo la oportunidad de reportar controles efectivos
- Olvidarse de limpiar sesiones Meterpreter y herramientas subidas tras las pruebas

## Formato de Salida

```
## Finding: Unpatched Apache Tomcat with Default Credentials

**ID**: NET-001
**Severity**: Critical (CVSS 9.8)
**Affected Host**: 10.10.5.23 (tomcat-prod.internal.corp)
**Service**: Apache Tomcat 8.5.31 on port 8080
**CVE**: CVE-2019-0232

**Description**:
The Apache Tomcat instance on 10.10.5.23:8080 is running version 8.5.31, which is
vulnerable to CVE-2019-0232 (remote code execution via CGI Servlet). Additionally,
the Tomcat Manager interface is accessible with default credentials (tomcat:tomcat),
allowing deployment of arbitrary WAR files.

**Proof of Concept**:
1. Accessed http://10.10.5.23:8080/manager/html with credentials tomcat:tomcat
2. Deployed malicious WAR file containing a reverse shell payload
3. Obtained command execution as NT AUTHORITY\SYSTEM

**Impact**:
Full system compromise of the Tomcat server. From this host, the tester
pivoted to 3 additional systems on the same subnet using harvested credentials,
ultimately accessing the customer database containing 50,000+ records.

**Remediation**:
1. Immediately change default Tomcat Manager credentials
2. Upgrade Apache Tomcat to the latest stable release (currently 10.1.x)
3. Restrict access to the Tomcat Manager interface to authorized management IPs only
4. Implement network segmentation between web servers and database tier
```