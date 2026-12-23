---
name: hexstrike-operations
description: Explica y valida la arquitectura, MCP, API, herramientas y uso seguro de HexStrike AI a partir de su upstream y del servidor realmente conectado.
---

# Operación segura de HexStrike AI

**Clasificación:** Confidencial

## Alcance y fuente de verdad

Aplica esta habilidad cuando una solicitud trate sobre HexStrike AI, su MCP, cliente, servidor, API, integración, despliegue, inventario de herramientas o ejecución mediante HexStrike.

La fuente primaria revisada es el repositorio `0x4m4/hexstrike-ai`, versión publicada v6.0, commit `d689933ff579d839c676c82b231f8e98326c5f04`, consultado el 2026-11-26. Los archivos centrales son `README.md`, `hexstrike_mcp.py`, `hexstrike_server.py`, `hexstrike-ai-mcp.json` y `requirements.txt`. Es un análisis estático del snapshot; no prueba que una instancia instalada ejecute ese mismo commit.

- Prioriza el código del commit sobre descripciones promocionales o el conocimiento del modelo.
- Para una implementación nueva o una consulta actual, verifica el repositorio, tag/commit y versión del cliente y servidor. Señala diferencias entre documentación, código y runtime.
- `CommonHuman-Lab/nyxstrike` es otro proyecto inspirado por HexStrike; no lo presentes como el repositorio oficial ni como código idéntico.
- El README upstream anuncia más de 150 herramientas. El servidor MCP consultado el 2026-11-26 informó 127 herramientas. No equipares estas cifras: pueden reflejar versiones, perfiles o inventarios diferentes.
- La instancia consultada informó versión 6.0.0, 66/127 herramientas disponibles, 8/8 herramientas esenciales, tasa de éxito de telemetría de 13.4% y cero errores en estadísticas separadas. Son observaciones fechadas; no demuestran compatibilidad, ejecución correcta ni la semántica de cada métrica.

## Arquitectura

1. `hexstrike_mcp.py` configura FastMCP y registra funciones que reciben parámetros tipados.
2. El cliente MCP llama por HTTP a `hexstrike_server.py`, un servidor Flask; el valor predeterminado apunta a `127.0.0.1:8888` en loopback.
3. Flask traduce rutas REST a comandos de herramientas externas o funciones de orquestación.
4. Las herramientas de terceros deben instalarse aparte de los paquetes Python; algunas requieren privilegios, credenciales, configuración propia o dependencias gráficas.
5. El cliente se conecta a VS Code u otro host MCP mediante proceso local/stdio y señala la dirección HTTP del servidor. No habilites aprobación automática (`alwaysAllow`) para herramientas activas.

El README describe instalación mediante un entorno Python, `requirements.txt`, arranque de `hexstrike_server.py` y conexión de `hexstrike_mcp.py --server <dirección>`. Trata esa guía como referencia: el usuario descarga o instala las herramientas y dependencias y proporciona sus rutas y configuración; el agente no las instala. No actualices ni inicies servicios sin petición y alcance explícitos.

## Capacidades y áreas

El upstream describe:

- Reconocimiento de red y OSINT.
- Seguridad web y de APIs.
- Escaneo de vulnerabilidades y análisis de configuraciones cloud, contenedores e IaC.
- Análisis binario, reverse engineering, CTF y forense.
- Herramientas de autenticación y auditoría de contraseñas.
- Selección de herramientas y optimización de parámetros mediante un motor de decisión.
- Flujos de bug bounty/CTF, detección de tecnologías, correlación y encadenamiento de resultados.
- Gestión de procesos, telemetría, caché, recuperación de errores, agente de navegador y generación de reportes/visualizaciones.

La cantidad de agentes, categorías y herramientas del README es una afirmación del proyecto, no una prueba de que estén instalados, habilitados o expuestos por el MCP conectado. Consulta inventario y capacidades de la versión objetivo antes de diseñar una implementación.

## API y contratos observados

La API HTTP de Flask incluye estas familias:

| Familia | Rutas representativas | Uso y precaución |
|---|---|---|
| Salud | `GET /health` | Devuelve versión, disponibilidad, esenciales, telemetría, caché y uptime. |
| Comandos | `POST /api/command` | Acepta una cadena de comando arbitraria; no es una ruta de diagnóstico inocua. |
| Herramientas | `POST /api/tools/<herramienta>` | Wrappers de herramientas individuales; pueden generar tráfico o modificar estado del target. |
| Inteligencia | `POST /api/intelligence/analyze-target`, `select-tools`, `optimize-parameters`, `create-attack-chain`, `smart-scan`, `technology-detection` | Algunas rutas solo planifican; `smart-scan` ejecuta acciones. Comprueba el handler exacto. |
| Procesos | `/api/processes/list`, `status`, `dashboard`, `terminate`, `pause`, `resume` | Operaciones de control; solo consulta estado cuando esté autorizado. |
| Archivos y Python | `/api/files/create`, `modify`, `delete`, `/api/python/install`, `/api/python/execute` | Cambian archivos, instalan dependencias o ejecutan código en el servidor. |
| Estado/visualización | `/api/telemetry`, `/api/cache/stats`, `/api/cache/clear`, `/api/visual/*` | Distingue lectura de operaciones que borran caché o guardan datos. |
| Workflows | `/api/bugbounty/*`, `/api/payloads/generate`, `/api/ai/*` | Revisa si la ruta solo construye datos o inicia actividad real. |

Las rutas son un mapa de alto nivel, no un OpenAPI completo. Antes de programar un consumidor, inspecciona el handler y el wrapper MCP para conocer campos requeridos, tipos, valores por defecto, códigos de error, timeouts, resultados asíncronos y efectos laterales. No infieras el contrato a partir del nombre de una función.

## Comprobación de salud

La ruta `/health` del snapshot declara `status: healthy`, comprueba presencia de binarios con `which` y calcula `all_essential_tools_available` para:

`nmap`, `gobuster`, `dirb`, `nikto`, `sqlmap`, `hydra`, `john` y `hashcat`.

La implementación no ejecuta una prueba funcional completa de cada herramienta y el estado `healthy` no acredita seguridad, conectividad MCP, permisos, compatibilidad del wrapper ni éxito frente a un target. Interpreta la telemetría y `error_handling_statistics` según sus definiciones y ventana; no expliques métricas contradictorias sin evidencia.

Para un chequeo pasivo:

1. Confirma la versión y origen del cliente y servidor.
2. Consulta `server_health`, telemetría y procesos activos mediante las herramientas de lectura disponibles.
3. Compara herramientas esperadas con el inventario real; distingue binario instalado de wrapper registrado.
4. Si necesitas confirmar binario/version/help, hazlo localmente y sin target; no uses escaneos como prueba de disponibilidad.
5. Registra hora, fuente, campos devueltos, diferencias y limitaciones.

## Riesgos y controles de despliegue

En el snapshot revisado:

- Flask se inicia escuchando en `0.0.0.0`; el puerto puede quedar accesible por interfaces de red.
- `/api/command` pasa comandos recibidos a ejecución con `shell=True`.
- Existen rutas de ejecución de Python, instalación de paquetes, escritura/borrado de archivos y control de procesos.
- No se encontró middleware de autenticación para esas rutas en los archivos revisados. El README recomienda considerar autenticación para despliegues de producción.
- El modo debug puede activarse como opción de arranque.

Si una instancia queda accesible desde una red no confiable, la combinación de estas funciones implica riesgo potencial alto/crítico. Es un riesgo estático condicionado por la exposición; no demuestra que la instancia conectada sea accesible desde Internet.

Recomendaciones para un despliegue aprobado:

- Mantener el servicio en localhost o una red de laboratorio aislada; denegar acceso externo con controles de red.
- No exponer Flask directamente a Internet ni asumir que MCP agrega autenticación al servidor REST.
- Exigir autenticación y autorización por ruta si se diseña un despliegue compartido; usar TLS en cualquier salto no local y secretos fuera del repositorio.
- Ejecutar con privilegio mínimo, limitar filesystem, procesos, egress, cuotas, concurrencia y duración.
- Deshabilitar debug; restringir o retirar la ruta de comando genérico y la ejecución/instalación de Python cuando no sean imprescindibles.
- Mantener logs redactados y revisar proceso, comando, destino, duración y resultado.
- No traducir opciones del cliente como `alwaysAllow` en aprobación de acciones.

Estas recomendaciones no acreditan conformidad ni sustituyen aprobación del propietario y revisión humana.

## Gate Agente Ciberseguridad Loto para acciones

La disponibilidad de HexStrike no autoriza su uso. El agente puede utilizar sus herramientas MCP cuando el usuario elija HexStrike y se cumplan las autorizaciones y permisos aplicables. Consulta [`execution-coordination`](../execution-coordination/SKILL.md).

Antes de una acción activa verifica autorización y alcance y respeta las condiciones aplicables. Consulta `governance/scan-request.template.yml` cuando la organización o la tarea requieran esa plantilla, además de `governance/GOVERNANCE.md` y `governance/ACTIVE-SCAN-CONTROLS.md`. Si existe una denegación o el activo está fuera de alcance, detente.

Para tareas autorizadas:

1. Prioriza consulta pasiva y validación en laboratorio aislado.
2. Usa la herramienta mínima compatible con la hipótesis; no delegues selección irrestricta a un workflow autónomo.
3. Ejecuta una fase a la vez con límites explícitos y monitorización.
4. Preserva resultados necesarios, minimiza datos y redacta secretos e identificadores innecesarios.
5. Valida detecciones Blue Team, recuperación, reversa y riesgo residual antes de cerrar.

Si una llamada expira o no devuelve progreso, no presupongas que terminó ni la reinicies. Consulta el proceso o telemetría disponibles, identifica el proceso y su estado por evidencia y comunica cobertura parcial o estado desconocido. Ofrece detener el proceso propio o continuar el diagnóstico solo cuando corresponda y con la autorización necesaria; un ID MCP ausente no demuestra que el proceso del sistema haya terminado. No cambies a WSL para eludir una denegación y revisa los parámetros efectivos del wrapper antes de cualquier nuevo intento.

## Integración en futuras implementaciones

- Reutiliza el wrapper MCP y los contratos existentes cuando coincidan con el caso; evita duplicar endpoints o aceptar comandos arbitrarios.
- Para nuevas funciones, define entrada tipada, validación de alcance, autorización, timeout, manejo explícito de errores, registro redactado y pruebas sin target.
- Añade pruebas negativas para parámetros inválidos, target fuera de alcance, falta de autorización y error de herramienta.
- Separa planificación de ejecución; un plan generado por IA no inicia acciones ni amplía la autorización.
- Registra repo, commit, versión, endpoint, esquema consultado y fecha. No afirmes compatibilidad con el runtime hasta validarla.
- Consulta `defensive-validation` para evidencia, hashes y validación de entregables; usa `document-knowledge` si necesitas comandos de herramientas del catálogo local.
- Si el usuario elige WSL, consulta [`wsl-operations`](../wsl-operations/SKILL.md). No cambies de canal sin consultar ni para eludir una denegación.

## Limitaciones del conocimiento actual

Esta habilidad cubre el upstream v6.0 citado y el resultado del servidor MCP observado el 2026-11-26. No es un manual exhaustivo de cada herramienta ni una garantía de que un fork/runtime coincida. Cuando falte evidencia, declara `no determinado`, consulta el código de la versión exacta o pide confirmación; no inventes parámetros, cobertura, autorización ni resultados.
