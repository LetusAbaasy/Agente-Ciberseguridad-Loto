---
name: fleet-hunting-with-velociraptor
description: 'Despliega un servidor y agentes de Velociraptor, luego crea artefactos VQL (Velociraptor Query Language) y los ejecuta como búsquedas en toda la flota, recolecciones forenses bajo demanda o recolectores independientes sin conexión. Usar al buscar una TTP en cientos o miles de endpoints, recopilar artefactos forenses durante la respuesta a incidentes sin reinstalar imágenes o generar recolectores para hosts no administrados o aislados.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- velociraptor
- vql
- dfir
- endpoint-visibility
- incident-response
- fleet-collection
- digital-forensics
nist_csf:
- DE.CM-01
mitre_attack:
- T1059
---
# Búsqueda en Flota con Velociraptor

> **Uso autorizado únicamente:** Los agentes de Velociraptor proporcionan visibilidad profunda de los endpoints y recopilación remota. Despliégalos únicamente en activos que poseas o cuyo monitoreo estés autorizado a realizar, de acuerdo con tu política de monitoreo y la legislación aplicable.

## Descripción General

Velociraptor es una plataforma de código abierto de visibilidad de endpoints y análisis forense digital de Rapid7/Velocidex. Un único binario en Go actúa como servidor, cliente (agente) y CLI según cómo se invoque y configure. Su poder proviene de **VQL (Velociraptor Query Language)**, un lenguaje similar a SQL cuyos plugins consultan el estado en vivo de un endpoint (procesos, archivos, registro, registros de eventos, WMI, conexiones de red, prefetch, etc.). Las consultas VQL se empaquetan en **Artefactos** reutilizables, y los Artefactos se ejecutan a escala como **Hunts** (búsquedas) que se distribuyen a cada cliente conectado y transmiten los resultados de vuelta al servidor como filas estructuradas.

Esto hace que Velociraptor sea ideal para la caza de amenazas en toda la flota: una hipótesis ("¿hay hosts ejecutando PowerShell sospechoso?") se convierte en un artefacto VQL, se despliega como un hunt y sus resultados se agregan centralmente en minutos. También admite recolectores sin conexión (*offline collectors*, ejecutables independientes que recopilan y agrupan artefactos en hosts aislados o no administrados) y cuadernos forenses en vivo.

## Cuándo Usar

- Buscar una TTP en cientos o miles de endpoints desde una única consola.
- Recopilar artefactos forenses bajo demanda durante la respuesta a incidentes sin volver a crear las imágenes.
- Monitorear continuamente un indicador mediante artefactos de eventos del lado del cliente.
- Generar recolectores sin conexión independientes para hosts que no puedes registrar.

## Requisitos Previos

- Un host Linux o Windows para el servidor (Linux recomendado para producción).
- El binario de Velociraptor desde la página oficial de lanzamientos: https://github.com/Velocidex/velociraptor/releases
- Conectividad saliente/entrante de los clientes al puerto frontend del servidor (8000 de forma predeterminada) y a la GUI de administración (8889 de forma predeterminada).
- Hacer ejecutable el binario en Linux:
  ```bash
  chmod +x velociraptor-v0.*-linux-amd64
  sudo mv velociraptor-v0.*-linux-amd64 /usr/local/bin/velociraptor
  ```

## Objetivos

- Generar configuraciones de servidor y cliente.
- Ejecutar el frontend del servidor y la GUI de administración.
- Registrar clientes en toda la flota.
- Crear y probar hunts VQL.
- Lanzar un hunt en toda la flota y recopilar resultados.
- Producir un recolector sin conexión para hosts no administrados.

## Mapeo a MITRE ATT&CK

| ID | Nombre Oficial de la Técnica | Relevancia para esta Habilidad |
|----|------------------------------|--------------------------------|
| T1059 | Command and Scripting Interpreter | Un objetivo principal de búsqueda: los artefactos VQL revelan la ejecución anómala de intérpretes (PowerShell, cmd, wscript) en toda la flota para detección y triaje. |

Velociraptor es una plataforma defensiva de hunting; el mapeo refleja el comportamiento adversario que los hunts están diseñados para detectar.

## Flujo de Trabajo

### 1. Generar la configuración del servidor
El generador interactivo escribe una configuración del servidor (TLS, rutas del almacén de datos, usuarios de la GUI y URL del frontend). Usa `config generate` para una compilación de laboratorio autofirmada o el asistente interactivo `-i` para producción.
```bash
# Non-interactive: dump a default server config
velociraptor config generate > server.config.yaml

# Interactive wizard (recommended for production deployments)
velociraptor config generate -i
```

### 2. Añadir un usuario administrador de la GUI
Crea al menos un administrador para iniciar sesión en la consola.
```bash
velociraptor --config server.config.yaml user add admin --role administrator
```

### 3. Iniciar el frontend y la GUI del servidor
El frontend acepta conexiones de clientes; la GUI se sirve según la configuración (predeterminado `https://127.0.0.1:8889`).
```bash
velociraptor --config server.config.yaml frontend -v
```
Para un laboratorio local rápido todo en uno (servidor + frontend + un cliente local en un proceso):
```bash
velociraptor gui
```

### 4. Generar la configuración del cliente y desplegar agentes
Deriva la configuración del cliente de la configuración del servidor y ejecútala como cliente en cada endpoint.
```bash
# Produce the client config (embeds server URL + CA)
velociraptor --config server.config.yaml config client > client.config.yaml

# On a Linux endpoint, run as a client (or install as a service)
velociraptor --config client.config.yaml client -v
```
En Windows, crea un instalador MSI/servicio desde la GUI ("Server Artifacts" > deployment) o ejecuta:
```cmd
velociraptor.exe --config client.config.yaml service install
```

### 5. Probar VQL interactivamente antes del hunting
Valida una consulta localmente con `query` (`-q`) antes de desplegarla en toda la flota. VQL es similar a SQL: `SELECT ... FROM plugin(...) WHERE ...`.
```bash
# List running processes with their command lines
velociraptor query "SELECT Pid, Name, CommandLine FROM pslist()"

# Hunt for suspicious PowerShell command lines
velociraptor query "
SELECT Pid, Name, CommandLine
FROM pslist()
WHERE Name =~ 'powershell'
  AND CommandLine =~ '(?i)(-enc|frombase64string|downloadstring|-w hidden|iex)'
"
```

### 6. Enumerar y ejecutar un artefacto integrado
Los artefactos encapsulan VQL en recopilaciones reutilizables y parametrizadas.
```bash
# Show available artifacts
velociraptor artifacts list

# Collect a built-in artifact and write results to a directory
velociraptor artifacts collect Windows.System.Pslist --output results.zip
```

### 7. Lanzar un hunt en toda la flota (flujo de trabajo de la GUI)
En la GUI: **Hunt Manager** > **New Hunt** > selecciona el artefacto (por ejemplo, `Windows.Detection.Powershell` o uno personalizado) y los parámetros > **Launch**. El hunt se distribuye entre cada cliente coincidente; los resultados llegan a la tabla de resultados del hunt y pueden exportarse como CSV/JSON. VQL equivalente del lado del servidor:
```sql
-- Create a hunt programmatically via a server VQL notebook
SELECT hunt(
    description="Suspicious PowerShell fleet sweep",
    artifacts="Windows.Detection.Powershell"
) FROM scope()
```

### 8. Crear un artefacto personalizado
Los artefactos personalizados son documentos YAML que contienen parámetros y `sources` VQL. Guárdalos en el editor de Artifacts de la GUI o impórtalos mediante `artifacts`:
```yaml
name: Custom.Hunt.SuspiciousPowershell
description: Find encoded / download-cradle PowerShell across the fleet.
parameters:
  - name: regex
    default: "(?i)(-enc|frombase64string|downloadstring|-w hidden|iex)"
sources:
  - query: |
      SELECT Pid, Name, CommandLine, timestamp(epoch=now()) AS Collected
      FROM pslist()
      WHERE Name =~ "powershell" AND CommandLine =~ regex
```

### 9. Generar un recolector sin conexión
Para hosts no administrados o aislados, crea un recolector independiente desde la GUI ("Server Artifacts" > `Server.Utils.CreateCollector`) o mediante VQL; produce un único ejecutable que recopila los artefactos elegidos en un ZIP para importarlos posteriormente.

## Herramientas y Recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| Velociraptor releases | Binarios oficiales | https://github.com/Velocidex/velociraptor/releases |
| Documentation | Despliegue, VQL y artefactos | https://docs.velociraptor.app/ |
| VQL reference | Referencia de plugins/funciones | https://docs.velociraptor.app/vql_reference/ |
| Artifact Exchange | Artefactos de la comunidad | https://docs.velociraptor.app/exchange/ |
| Source | Repositorio de GitHub | https://github.com/Velocidex/velociraptor |

## Comandos Clave

| Comando | Propósito |
|---------|-----------|
| `config generate [-i]` | Crear configuración del servidor (interactivo opcional) |
| `config client` | Derivar la configuración del cliente de la del servidor |
| `user add <name> --role administrator` | Añadir un administrador de la GUI |
| `frontend -v` | Iniciar el frontend del servidor (comunicaciones de clientes + GUI) |
| `gui` | Instancia de laboratorio local todo en uno |
| `client -v` | Ejecutar como agente de endpoint |
| `service install` | Instalar el agente como servicio |
| `query "<VQL>"` | Ejecutar VQL ad hoc |
| `artifacts list` | Enumerar artefactos disponibles |
| `artifacts collect <name> --output <zip>` | Recopilar un artefacto localmente |

## Criterios de Validación

- [ ] Configuración del servidor generada y administrador de la GUI creado
- [ ] Frontend en ejecución y GUI accesible mediante TLS
- [ ] Configuración del cliente generada y al menos un agente registrado
- [ ] Consulta VQL validada localmente con `query`
- [ ] Artefacto integrado recopilado correctamente
- [ ] Hunt en toda la flota lanzado y resultados agregados
- [ ] Artefacto VQL personalizado creado y probado
- [ ] Recolector sin conexión producido para hosts no administrados cuando sea necesario
