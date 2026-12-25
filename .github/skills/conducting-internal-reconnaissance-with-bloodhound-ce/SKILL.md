---
name: realizando-reconocimiento-interno-con-bloodhound-ce
description: Realizar reconocimiento interno de Active Directory utilizando la base de datos gráfica de BloodHound Community Edition con los recolectores SharpHound (AD) y AzureHound (Entra ID), mapeando ACLs, sesiones y pertenencias a grupos en rutas de ataque desde una posición de bajo privilegio hasta Domain Admin. Utilizar después de un primer punto de apoyo en AD para identificar cadenas de escalada de privilegios o validar que las medidas de endurecimiento del AD cerraron rutas conocidas de ataque.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- reconnaissance
- bloodhound
- active-directory
- attack-paths
- privilege-escalation
- graph-analysis
d3fend_techniques:
- Restore Access
- Password Authentication
- Biometric Authentication
- Strong Password Policy
- Restore User Account Access
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1087.002
- T1069.002
- T1482
- T1018
---
# Realizando Reconocimiento Interno con BloodHound CE


> **Aviso Legal:** Esta habilidad es para pruebas de seguridad autorizadas y fines educativos únicamente. Su uso no autorizado contra sistemas que no posees o sobre los cuales no tengas permiso escrito para probar es ilegal y puede violar leyes de fraude informático.

## Visión General

BloodHound Community Edition (CE) es una plataforma moderna, basada en web, para reconocimiento de Active Directory desarrollada por SpecterOps que utiliza teoría de grafos para revelar relaciones ocultas y rutas de ataque dentro de entornos AD. A diferencia de la aplicación legada BloodHound, BloodHound CE usa un backend PostgreSQL con una base de datos gráfica dedicada, ofreciendo mejor rendimiento, interfaz web moderna y capacidades API mejoradas. Los equipos rojos utilizan BloodHound CE para recopilar objetos AD, ACLs, sesiones, pertenencias a grupos y relaciones de confianza, luego visualizar rutas de ataque desde cuentas comprometidas de bajo privilegio hasta objetivos de alto valor como Domain Admins. El recolector SharpHound (v2 para CE) recopila datos del Active Directory, mientras que AzureHound recoge datos de entornos Azure AD / Entra ID.

## Cuándo Usar

- Cuando se realizan evaluaciones de seguridad que implican reconocimiento interno con BloodHound CE
- Cuando se siguen procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Cuando se realizan pruebas de seguridad programadas o auditorías
- Cuando se validan controles de seguridad mediante pruebas manuales

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Desplegar el servidor BloodHound CE usando Docker Compose
- Recopilar datos AD usando SharpHound v2 o BloodHound.py
- Importar los datos recopilados en BloodHound CE para análisis gráfico
- Identificar las rutas de ataque más cortas desde principios comprometidos hasta Domain Admins
- Descubrir rutas basadas en ACL, cuentas kerberoastables y abuso de delegación
- Ejecutar consultas personalizadas Cypher para análisis avanzado de rutas de ataque
- Generar informes de rutas de ataque para documentación de la actividad

## Mapeo MITRE ATT&CK

- **T1087.002** - Descubrimiento de Cuentas: Cuenta del Dominio
- **T1069.002** - Descubrimiento de Grupos de Permisos: Grupos del Dominio
- **T1482** - Descubrimiento de Confianzas del Dominio
- **T1615** - Descubrimiento de Group Policy
- **T1018** - Descubrimiento de Sistemas Remotos
- **T1033** - Descubrimiento de Propietario/Sistema Usuario
- **T1016** - Descubrimiento de Configuración de Red del Sistema

## Flujo de Trabajo

### Fase 1: Despliegue de BloodHound CE
1. Desplegar BloodHound CE usando Docker Compose:
   ```bash
   curl -L https://ghst.ly/getbhce -o docker-compose.yml
   docker compose pull
   docker compose up -d
   ```
2. Acceder a la interfaz web en https://localhost:8080
3. Iniciar sesión con las credenciales administrativas predeterminadas (mostradas en los logs de Docker):
   ```bash
   docker compose logs | grep "Initial Password"
   ```
4. Cambiar inmediatamente la contraseña del administrador por defecto

### Fase 2: Recolección de Datos con SharpHound v2
1. Transferir SharpHound v2 al host Windows comprometido:
   ```powershell
   # Execute full collection
   .\SharpHound.exe -c All --outputdirectory C:\Temp

   # DCOnly collection (LDAP only, stealthier)
   .\SharpHound.exe -c DCOnly

   # Session collection for logged-on user mapping
   .\SharpHound.exe -c Session --loop --loopduration 02:00:00

   # Collect from specific domain
   .\SharpHound.exe -c All -d child.domain.local
   ```
2. Alternativa: Usar BloodHound.py desde Linux:
   ```bash
   bloodhound-python -u user -p 'Password123' -d domain.local -ns 10.10.10.1 -c All
   ```
3. Exfiltrar el archivo ZIP generado a la estación de análisis

### Fase 3: Importación de Datos e Análisis Inicial
1. Subir los datos recopilados mediante la interfaz web de BloodHound CE (File Ingest)
2. Marcar cuentas comprometidas como "Owned" en la interfaz
3. Ejecutar consultas analíticas integradas:
   - Ruta más corta hacia Domain Admin
   - Usuarios kerberoastables con ruta al DA
   - Usuarios AS-REP Roastable
   - Usuarios con derechos DCSync
   - Computadoras con Delegación No Restringida

### Fase 4: Consultas Cypher Personalizadas
1. Ejecutar consultas Cypher personalizadas en la barra de búsqueda de BloodHound CE:
   ```cypher
   // Find shortest path from owned principals to Domain Admins
   MATCH p=shortestPath((n {owned:true})-[*1..]->(m:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}))
   RETURN p

   // Find Kerberoastable users with path to DA
   MATCH (u:User {hasspn:true})
   MATCH p=shortestPath((u)-[*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}))
   RETURN p

   // Find computers with sessions of DA members
   MATCH (c:Computer)-[:HasSession]->(u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"})
   RETURN c.name, u.name

   // Find ACL-based attack paths (GenericAll, WriteDACL, GenericWrite)
   MATCH p=(u:User)-[:GenericAll|GenericWrite|WriteDacl|WriteOwner|ForceChangePassword*1..]->(t)
   WHERE u.owned = true
   RETURN p

   // Find users who can DCSync
   MATCH (u)-[:MemberOf*0..]->()-[:DCSync|GetChanges|GetChangesAll*1..]->(d:Domain)
   RETURN u.name, d.name

   // Find computers with LAPS but readable by non-admins
   MATCH (c:Computer {haslaps:true})
   MATCH p=(u:User)-[:ReadLAPSPassword]->(c)
   RETURN p
   ```

### Fase 5: Priorización de Rutas de Ataque
1. Calificar las rutas de ataque identificadas por:
   - Número de saltos (menor = mayor prioridad)
   - Requisitos de stealth (evitar técnicas ruidosas)
   - Disponibilidad de herramientas para cada salto
   - Probabilidad de detección en cada paso
2. Crear un plan de ejecución para las rutas más prioritarias
3. Identificar las herramientas requeridas para cada paso de la cadena
4. Planificar consideraciones OPSEC para cada técnica

## Herramientas y Recursos

| Herramienta | Propósito | Plataforma |
|-------------|-----------|------------|
| BloodHound CE | Plataforma web de análisis gráfico | Docker |
| SharpHound v2 | Recolección de datos AD (.NET, para CE) | Windows |
| BloodHound.py | Recolección de datos AD (Python) | Linux |
| AzureHound | Colección de datos Azure AD / Entra ID | Multiplataforma |
| PlumHound | Informes automatizados de BloodHound | Python |
| BloodHound Query Library | Repositorio comunitario de consultas Cypher | Web |

## Tipos Clave de Rutas de Ataque

| Tipo de Ruta | Descripción | Ejemplo |
|--------------|-------------|---------|
| Abuso de ACL | Exploitar ACLs mal configuradas | GenericAll en grupo DA |
| Kerberoasting | Romper contraseñas de cuentas de servicio | Cuenta SPN → DA |
| AS-REP Roasting | Atacar cuentas sin pre-autenticación | Usuario sin preauth → crackeo de contraseña |
| Abuso de Delegación | Exploitar delegación no restringida/restringida | Computadora → impersonación del DA |
| Abuso de GPO | Modificar GPOs aplicadas a OUs privilegiados | Escritura en GPO → ejecución de código en DA |
| Hijacking de Sesión | Aprovechar sesiones DA en hosts comprometidos | Sesión administrativa → robo de token |

## Criterios de Validación

- [ ] BloodHound CE desplegado y accesible
- [ ] Datos SharpHound v2 recopilados de todos los dominios en alcance
- [ ] Datos importados exitosamente a BloodHound CE
- [ ] Principales comprometidos marcados en la interfaz
- [ ] Rutas más cortas hacia Domain Admin identificadas
- [ ] Rutas basadas en ACL documentadas
- [ ] Cuentas kerberoastables y AS-REP roastable listadas
- [ ] Consultas Cypher personalizadas ejecutadas para análisis avanzado
- [ ] Rutas de ataque priorizadas por factibilidad y stealth
- [ ] Informe generado con todas las rutas identificadas y evidencia