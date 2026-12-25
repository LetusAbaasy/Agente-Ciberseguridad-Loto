---
name: inventario-de-activos-en-la-nube-con-cartography
description: Ejecute Cartography para sincronizar recursos de AWS, GCP o Azure en una base de datos de grafos Neo4j, mapeando relaciones como cadenas de permisos de IAM, rutas de red y confianza entre cuentas. Úsese al construir un inventario de activos en la nube, consultar el grafo para identificar rutas de ataque o generar informes de seguridad en infraestructura multinube.
domain: cybersecurity
subdomain: cloud-security
tags:
- cartography
- neo4j
- seguridad-en-la-nube
- inventario-de-activos
- rutas-de-ataque
- base-de-datos-de-grafos
- cncf
- lyft
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
---

# Inventario de activos en la nube con Cartography

## Descripción general

Cartography es un proyecto sandbox de CNCF (creado originalmente en Lyft) que consolida los activos de infraestructura y sus relaciones en una base de datos de grafos Neo4j. Consulta las APIs en la nube para descubrir recursos, mapea las relaciones entre ellos y permite a los equipos de seguridad identificar rutas de ataque, generar informes de activos y encontrar áreas de mejora en seguridad. El modelo de grafo revela conexiones ocultas como cadenas de permisos de IAM, rutas de red y relaciones de confianza entre cuentas.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren inventario de activos en la nube con Cartography.
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados.
- Al ejecutar pruebas de seguridad programadas o actividades de auditoría.
- Al validar controles de seguridad mediante pruebas prácticas.

## Requisitos previos

- Python 3.8 o superior.
- Base de datos Neo4j 4.x o 5.x.
- Credenciales de proveedor de nube (AWS, GCP, Azure).
- Docker (opcional, para desplegar Neo4j).
- Mínimo 4 GB de RAM para Neo4j; más para entornos grandes.

## Instalación

```bash
# Install Cartography
pip install cartography

# Verify installation
cartography --help
```

### Desplegar Neo4j con Docker

```bash
docker run -d \
  --name neo4j \
  -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/changethispassword \
  -e NEO4J_PLUGINS='["apoc"]' \
  -v neo4j_data:/data \
  neo4j:5-community
```

## Ejecución de Cartography

### Sincronización básica de AWS

```bash
# Sync AWS account data to Neo4j
cartography \
  --neo4j-uri bolt://localhost:7687 \
  --neo4j-user neo4j \
  --neo4j-password-env-var NEO4J_PASSWORD
```

### Sincronizar módulos específicos de AWS

```bash
cartography \
  --neo4j-uri bolt://localhost:7687 \
  --neo4j-user neo4j \
  --neo4j-password-env-var NEO4J_PASSWORD \
  --aws-sync-all-profiles
```

### Sincronización de GCP

```bash
cartography \
  --neo4j-uri bolt://localhost:7687 \
  --neo4j-user neo4j \
  --neo4j-password-env-var NEO4J_PASSWORD \
  --gcp-requested-syncs compute iam storage
```

## Consultas Cypher enfocadas en seguridad

### Encontrar todos los buckets de S3 con acceso público

```cypher
MATCH (b:S3Bucket)
WHERE b.anonymous_access = true
   OR b.anonymous_actions IS NOT NULL
RETURN b.name, b.anonymous_actions, b.region, b.arn
ORDER BY b.name
```

### Identificar usuarios de IAM con políticas de administrador

```cypher
MATCH (user:AWSUser)-[:POLICY]->(policy:AWSPolicy)
WHERE policy.name = 'AdministratorAccess'
   OR policy.arn CONTAINS 'AdministratorAccess'
RETURN user.name, user.arn, policy.name, user.password_last_used
```

### Encontrar instancias EC2 expuestas a Internet

```cypher
MATCH (instance:EC2Instance)-[:MEMBER_OF_EC2_SECURITY_GROUP]->(sg:EC2SecurityGroup)
      -[:MEMBER_OF_EC2_SECURITY_GROUP_RULE]->(rule:IpRule)
WHERE rule.fromport <= 22 AND rule.toport >= 22
  AND rule.protocol IN ['tcp', '-1']
  AND '0.0.0.0/0' IN rule.ipranges
RETURN instance.instanceid, instance.publicipaddress, sg.groupid, sg.name
```

### Descubrir relaciones de confianza entre cuentas

```cypher
MATCH (role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(principal:AWSPrincipal)
WHERE principal.arn CONTAINS ':root'
  AND NOT principal.arn CONTAINS role.accountid
RETURN role.arn, role.name, principal.arn AS trusted_account
ORDER BY role.name
```

### Encontrar rutas de ataque desde una EC2 pública hasta un S3 sensible

```cypher
MATCH path = (instance:EC2Instance)-[:STS_ASSUME_ROLE_ALLOWS|MEMBER_OF_EC2_SECURITY_GROUP|
  POLICY|INSTANCE_PROFILE*1..5]->(bucket:S3Bucket)
WHERE instance.publicipaddress IS NOT NULL
  AND bucket.name CONTAINS 'sensitive'
RETURN path
LIMIT 25
```

### Identificar roles de IAM sin usar

```cypher
MATCH (role:AWSRole)
WHERE role.last_used IS NULL
   OR role.last_used < datetime().epochMillis - (90 * 24 * 60 * 60 * 1000)
RETURN role.name, role.arn, role.last_used
ORDER BY role.last_used
```

### Encontrar funciones Lambda con roles con privilegios excesivos

```cypher
MATCH (func:AWSLambda)-[:STS_ASSUME_ROLE_ALLOWS]->(role:AWSRole)-[:POLICY]->(policy:AWSPolicy)
WHERE policy.name = 'AdministratorAccess'
RETURN func.name, func.arn, role.name, policy.name
```

### Análisis de rutas de red

```cypher
MATCH (vpc:AWSVpc)-[:RESOURCE]->(subnet:EC2Subnet)-[:MEMBER_OF_SUBNET]->(instance:EC2Instance)
WHERE instance.publicipaddress IS NOT NULL
RETURN vpc.id, subnet.subnetid, subnet.cidr_block, instance.instanceid,
       instance.publicipaddress, instance.state
```

## Programación de sincronizaciones regulares

### Sincronización basada en cron

```bash
# Add to crontab - sync every 6 hours
0 */6 * * * /usr/local/bin/cartography \
  --neo4j-uri bolt://localhost:7687 \
  --neo4j-user neo4j \
  --neo4j-password-env-var NEO4J_PASSWORD \
  >> /var/log/cartography/sync.log 2>&1
```

### Despliegue con Docker Compose

```yaml
services:
  neo4j:
    image: neo4j:5-community
    ports:
      - "7474:7474"
      - "7687:7687"
    environment:
      NEO4J_AUTH: neo4j/securepwd123
      NEO4J_PLUGINS: '["apoc"]'
      NEO4J_dbms_memory_heap_max__size: 4G
    volumes:
      - neo4j_data:/data

  cartography:
    image: ghcr.io/cartography-cncf/cartography:latest
    depends_on:
      - neo4j
    environment:
      NEO4J_PASSWORD: securepwd123
      AWS_DEFAULT_REGION: us-east-1
    command: >
      --neo4j-uri bolt://neo4j:7687
      --neo4j-user neo4j
      --neo4j-password-env-var NEO4J_PASSWORD

volumes:
  neo4j_data:
```

## Descripción general del modelo de datos

### Tipos de nodos clave
- `AWSAccount`, `GCPProject`, `AzureSubscription`
- `EC2Instance`, `S3Bucket`, `RDSInstance`, `AWSLambda`
- `AWSUser`, `AWSRole`, `AWSGroup`, `AWSPolicy`
- `EC2SecurityGroup`, `EC2Subnet`, `AWSVpc`
- `GCPInstance`, `GCSBucket`, `GCPRole`

### Tipos de relaciones clave
- `RESOURCE`: la cuenta posee el recurso.
- `POLICY`: el principal tiene una política adjunta.
- `STS_ASSUME_ROLE_ALLOWS`: el principal puede asumir el rol.
- `MEMBER_OF_EC2_SECURITY_GROUP`: la instancia pertenece al grupo de seguridad.
- `TRUSTS_AWS_PRINCIPAL`: confianza entre cuentas.

## Referencias

- Cartography en GitHub: https://github.com/cartography-cncf/cartography
- Documentación de Cartography: https://cartography.dev
- Proyecto sandbox de CNCF
- Referencia del lenguaje de consultas Cypher de Neo4j
