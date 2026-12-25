---
name: mapear-rutas-de-ataque-con-bloodhound-ce
description: Recopila datos de Active Directory con SharpHound y datos de Entra ID
  con AzureHound, los ingiere en BloodHound Community Edition y analiza rutas de
  ataque locales, en la nube e híbridas mediante consultas integradas y Cypher personalizado.
  Úsalo durante ejercicios autorizados de red team o pruebas de penetración para mapear
  cadenas de escalada de privilegios hacia el compromiso del dominio o inquilino.
domain: cybersecurity
subdomain: red-teaming
tags:
- bloodhound-ce
- sharphound
- azurehound
- active-directory
- entra-id
- rutas-de-ataque
- cypher
- identidad-hibrida
nist_csf:
- ID.AM-03
mitre_attack:
- T1069
---

# Mapeo de rutas de ataque con BloodHound CE

> **Aviso legal:** Esta habilidad está destinada únicamente a pruebas de seguridad autorizadas, ejercicios de red team y fines educativos. El reconocimiento de Active Directory y Entra ID revela cadenas de escalada de privilegios que pueden conducir al compromiso total del dominio o inquilino. Úsala únicamente en entornos que te pertenezcan o para los que cuentes con autorización explícita por escrito (reglas de enfrentamiento). El uso no autorizado infringe las leyes de fraude y abuso informático.

## Descripción general

BloodHound Community Edition (CE) es la plataforma de gestión de rutas de ataque basada en grafos de SpecterOps. Modela los principales de seguridad (usuarios, equipos, grupos, OU, GPO, usuarios/grupos/aplicaciones/roles de Entra ID) como nodos, y los permisos, membresías de grupos, sesiones, relaciones de confianza y ACL entre ellos como aristas. Al representar Active Directory y Entra ID como un grafo dirigido, BloodHound convierte la pregunta "¿puede esta cuenta de bajos privilegios alcanzar a Domain Admins / Global Administrator?" en una consulta de camino más corto que descubre cadenas de escalada que un revisor humano pasaría por alto.

BloodHound CE sustituyó la versión clásica basada solo en Neo4j por una pila en contenedores: una API en Go, un almacén relacional PostgreSQL y una base de datos de grafos Neo4j, todo detrás de una interfaz web moderna y una API REST. Dos recolectores mantenidos por SpecterOps recopilan los datos:

- **SharpHound** (el recolector CE/.NET ejecutado en o contra un host Windows unido al dominio) recopila AD local: objetos, membresías, ACL, sesiones, permisos de administrador local, confianzas, GPO, servicios de certificados (ADCS) y legibilidad de LAPS. Emite un ZIP con JSON.
- **AzureHound** (binario multiplataforma en Go) recopila datos de Entra ID y Azure Resource Manager mediante Microsoft Graph y las API REST de Azure: usuarios, grupos, registros de aplicaciones, entidades de servicio, roles de directorio, suscripciones/asignaciones de roles y Key Vaults. Emite un único archivo JSON.

En versiones recientes de CE, cuando se ingieren tanto un dominio AD como su inquilino Entra ID sincronizado, BloodHound muestra automáticamente **rutas de ataque híbridas**: cadenas que cruzan la frontera entre el entorno local y la nube. En MITRE ATT&CK, la actividad principal corresponde a **T1069 – Permission Groups Discovery**, respaldada por T1087, T1482 y T1018.

## Cuándo utilizarlo

- Durante una prueba de penetración interna autorizada o un ejercicio de red team tras obtener cualquier punto de apoyo en el dominio o credenciales de Entra
- Cuando necesites priorizar rutas de escalada desde principales comprometidos hacia activos Tier-0 (Domain Admins, Global Administrator)
- Al evaluar el riesgo de identidad híbrida donde AD local se sincroniza con Entra ID
- Durante ejercicios de purple team para validar que las detecciones se disparen ante la recopilación y la ejecución de rutas
- Al producir evidencia de rutas de ataque y guías de remediación para un cliente defensivo

## Requisitos previos

- Alcance autorizado que cubra reconocimiento de AD/Entra
- Un punto de apoyo: cualquier usuario válido del dominio (para SharpHound) y/o credenciales o token válido de Entra (para AzureHound)
- Docker + Docker Compose en la estación de análisis
- Los recolectores:
  ```bash
  # Deploy BloodHound CE (pulls Postgres, Neo4j, and the BloodHound API)
  curl -L https://ghst.ly/getbhce -o docker-compose.yml
  docker compose pull
  docker compose up -d
  # Reveal the randomly generated initial admin password
  docker compose logs bloodhound | grep -i "Initial Password"

  # AzureHound (download the release binary for your OS from the GitHub releases page)
  #   https://github.com/SpecterOps/AzureHound/releases
  chmod +x ./azurehound

  # SharpHound CE collector: download SharpHound.zip from the BloodHound CE
  # web UI (Administration -> Download Collectors), transfer to a domain-joined host.
  ```

## Objetivos

- Desplegar BloodHound CE y autenticarse en la interfaz web y la API
- Recopilar datos de AD con SharpHound y datos de Entra con AzureHound
- Ingerir ambos conjuntos de datos y marcar los principales comprometidos como Owned
- Ejecutar análisis integrados (Shortest Path to Domain Admins, cuentas susceptibles a Kerberoasting, abuso de ADCS)
- Escribir consultas Cypher personalizadas para rutas específicas e híbridas
- Priorizar y documentar las rutas de escalada para el informe del ejercicio

## Mapeo a MITRE ATT&CK

| ID | Técnica | Aplicación en esta habilidad |
|----|-----------|---------------------------|
| T1069 | Permission Groups Discovery | Enumeración de membresías de grupos de AD/Entra y permisos entre principales para construir el grafo de ataque |
| T1087 | Account Discovery | Enumeración con SharpHound/AzureHound de usuarios, equipos y entidades de servicio |
| T1482 | Domain Trust Discovery | Recopilación y análisis de relaciones de confianza de dominio/bosque como aristas del grafo |
| T1018 | Remote System Discovery | Enumeración de equipos del dominio y sus relaciones (sesiones, administrador local) |

## Flujo de trabajo

### Paso 1: Desplegar BloodHound CE e iniciar sesión

Levanta la pila, recupera la contraseña generada y cámbiala en el primer inicio de sesión.

```bash
docker compose up -d
docker compose logs bloodhound 2>&1 | grep -i "Initial Password"
# Browse to http://localhost:8080  (default user: admin)
```

### Paso 2: Recopilar datos locales de AD con SharpHound

En un host Windows unido al dominio (o mediante `runas`/token de un usuario del dominio), ejecuta el recolector CE. `-c All` recopila todos los métodos; `--outputdirectory` controla dónde se guarda el ZIP.

```powershell
# Full collection
.\SharpHound.exe -c All --outputdirectory C:\Temp

# Stealthier LDAP-only collection (no host touch for sessions/local-admin)
.\SharpHound.exe -c DCOnly --outputdirectory C:\Temp

# Looped session collection to map logged-on Tier-0 users over time
.\SharpHound.exe -c Session --loop --loopduration 02:00:00 --outputdirectory C:\Temp
```

Desde Linux, el recolector Python (`bloodhound-ce-python`) es una alternativa cuando solo tienes credenciales y acceso de red:

```bash
pip install bloodhound-ce
bloodhound-ce-python -u 'jdoe' -p 'Passw0rd!' -d corp.local -ns 10.0.0.10 -c All --zip
```

### Paso 3: Recopilar datos de Entra ID / Azure con AzureHound

Ejecuta `azurehound list` con credenciales, un JWT o un refresh token, generando un único archivo JSON.

```bash
# Username/password (where allowed by CA/MFA policy)
./azurehound list -u "user@corp.com" -p "$PASSWORD" -t "corp.com" -o entra.json

# Using a previously acquired JWT (e.g., from roadtx / device-code phishing)
./azurehound list --jwt "$JWT" -o entra.json

# Using a refresh token
./azurehound list --refresh-token "$REFRESH_TOKEN" -t "<tenant-id>" -o entra.json
```

### Paso 4: Ingerir datos en BloodHound CE

Sube el ZIP de SharpHound y el JSON de AzureHound mediante **Administration -> File Ingest**, o haz POST a la API.

```bash
# API ingest (after obtaining a JWT from /api/v2/login)
TOKEN=$(curl -s http://localhost:8080/api/v2/login \
  -H 'Content-Type: application/json' \
  -d '{"login_method":"secret","username":"admin","secret":"<password>"}' \
  | python -c "import sys,json;print(json.load(sys.stdin)['data']['session_token'])")

# Start a file-upload job, then PUT the collector ZIP/JSON to it
JOB=$(curl -s -X POST http://localhost:8080/api/v2/file-upload/start \
  -H "Authorization: Bearer $TOKEN" | python -c "import sys,json;print(json.load(sys.stdin)['data']['id'])")
curl -s -X PUT "http://localhost:8080/api/v2/file-upload/$JOB" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/zip' \
  --data-binary @C:/Temp/BloodHound.zip
curl -s -X POST "http://localhost:8080/api/v2/file-upload/$JOB/end" \
  -H "Authorization: Bearer $TOKEN"
```

### Paso 5: Marcar principales comprometidos (Owned)

En la interfaz web, busca cada cuenta o equipo comprometido, abre el nodo y activa **Mark as Owned**. Estos principales alimentan las consultas de búsqueda de rutas (`{owned:true}`).

### Paso 6: Ejecutar consultas de análisis integradas

Abre la pestaña **Cypher** o usa las consultas preconfiguradas en el panel de búsqueda:

- Shortest Path to Domain Admins
- Cuentas susceptibles a Kerberoasting con ruta hacia alto valor
- Usuarios susceptibles a AS-REP Roasting
- Principales con derechos de DCSync
- Configuraciones incorrectas de ADCS (aristas ESC1-ESC8 en CE)
- Equipos con delegación sin restricciones

### Paso 7: Escribir consultas Cypher personalizadas para rutas específicas

Usa Cypher para rutas que las consultas integradas no cubren, incluidas cadenas híbridas AD-a-Entra.

```cypher
// Shortest path from any owned principal to Domain Admins
MATCH p=shortestPath((n {owned:true})-[*1..]->(g:Group))
WHERE g.objectid ENDS WITH "-512"
RETURN p

// Kerberoastable users (SPN set) with a path to Domain Admins
MATCH (u:User {hasspn:true})
MATCH p=shortestPath((u)-[*1..]->(g:Group))
WHERE g.objectid ENDS WITH "-512"
RETURN p

// Principals who can DCSync the domain
MATCH (n)-[:MemberOf*0..]->()-[:DCSync|GetChanges|GetChangesAll*1..]->(d:Domain)
RETURN n.name, d.name

// ACL abuse from owned principals (GenericAll/WriteDacl/WriteOwner/ForceChangePassword)
MATCH p=(n {owned:true})-[:GenericAll|GenericWrite|WriteDacl|WriteOwner|ForceChangePassword*1..]->(t)
RETURN p

// Hybrid: on-prem user synced to an Entra account holding a privileged directory role
MATCH p=(u:User)-[:SyncedToEntraUser]->(:AZUser)-[:AZHasRole|AZGlobalAdmin*1..]->(r)
RETURN p
```

### Paso 8: Priorizar y documentar

Ordena las rutas por número de saltos, sigilo (evitando aristas ruidosas como `HasSession` que requieren tocar hosts) y disponibilidad de herramientas. Registra cada ruta con sus principales, aristas, acciones requeridas y nota de remediación.

## Herramientas y recursos

| Herramienta | Propósito | Origen |
|------|---------|--------|
| BloodHound CE | Plataforma de rutas de ataque basada en grafos (pila Docker) | https://github.com/SpecterOps/BloodHound |
| SharpHound (CE) | Recolector local de AD | https://github.com/SpecterOps/SharpHound |
| AzureHound | Recolector de Entra ID / Azure RM | https://github.com/SpecterOps/AzureHound |
| bloodhound-ce-python | Recolector AD en Python para Linux | https://github.com/dirkjanm/BloodHound.py |
| Guía rápida de CE | Documentación oficial de despliegue | https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart |
| Referencia Cypher de BloodHound | Documentación de aristas y consultas | https://bloodhound.specterops.io/ |

## Tipos clave de aristas y rutas

| Arista / Ruta | Significado | Ejemplo de escalada |
|-------------|---------|--------------------|
| `MemberOf` | Membresía de grupo | Un grupo anidado alcanza Domain Admins |
| `GenericAll` / `WriteDacl` | Control total / ACL sobre un objeto | Restablecer la contraseña de un usuario privilegiado |
| `ForceChangePassword` | Puede restablecer la contraseña de otro principal | Tomar el control de una cuenta Tier-0 |
| `HasSession` | Un usuario tiene sesión iniciada en un equipo | Robar un token DA desde un host comprometido |
| `ADCSESC1..ESC8` | Configuración incorrecta de servicios de certificados | Solicitar un certificado como principal privilegiado |
| `SyncedToEntraUser` / `AZGlobalAdmin` | Aristas de identidad híbrida | Punto de apoyo local -> Global Admin en la nube |

## Criterios de validación

- [ ] BloodHound CE desplegado y accesible; contraseña inicial de administrador rotada
- [ ] Datos de SharpHound recopilados de todos los dominios dentro del alcance
- [ ] JSON de AzureHound recopilado para el inquilino dentro del alcance (si aplica)
- [ ] Ambos conjuntos de datos ingeridos correctamente (sin trabajos fallidos)
- [ ] Principales comprometidos marcados como Owned
- [ ] Rutas más cortas hacia Domain Admins / Global Administrator identificadas
- [ ] Rutas de ADCS y abuso de ACL enumeradas
- [ ] Al menos una consulta Cypher personalizada ejecutada (incluida una híbrida si aplica)
- [ ] Rutas priorizadas por saltos/sigilo y documentadas con remediación
