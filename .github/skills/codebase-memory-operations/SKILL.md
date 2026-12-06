---
name: codebase-memory-operations
description: Explica, configura, valida y utiliza Codebase Memory MCP para indexar y consultar el código local de forma reproducible y segura.
---

# Operación de Codebase Memory MCP

**Clasificación:** Interna

## Propósito y límites

Aplica esta habilidad cuando se necesite entender, configurar, validar o consultar Codebase Memory MCP (CBM) en este proyecto. Codebase Memory construye un índice local del repositorio para búsqueda semántica, símbolos, relaciones, arquitectura y trazado de llamadas. El índice acelera el análisis, pero no sustituye la lectura del código, las pruebas, la revisión humana ni la autorización para ejecutar acciones.

- Trata el índice como una vista derivada: puede quedar desactualizada, incompleta o contener errores de análisis.
- No envíes código, credenciales ni archivos del proyecto a servicios externos para indexarlo.
- No ejecutes herramientas de seguridad contra objetivos por el hecho de consultar el índice.
- No confundas CBM Lens (interfaz web local) con el servidor MCP por stdio.

## Arquitectura observada y Funcionamiento Práctico (Cero Fricción)

En la instalación validada del proyecto:

- **Binario en WSL:** `~/.local/bin/codebase-memory-mcp` (Versión `0.12.1`).
- **Transporte MCP:** `stdio`.
- **Interfaz local (CBM Lens):** `http://127.0.0.1:9749/` (se inicia con `--ui=true --port=9749`).
- **Gestión de Proyectos e Indexación:** Al instalar una nueva instancia de CBM, el proyecto local debe registrarse en la base de datos de CBM de la distribución WSL mediante el comando CLI de indexación persistente:
  ```bash
  wsl.exe -d kali-linux --exec ~/.local/bin/codebase-memory-mcp cli index_repository --repo-path "/mnt/f/Repositorios/Agente-Ciberseguridad-Loto" --name "Agente-Ciberseguridad-Loto" --persistence true
  ```
- **Listar proyectos registrados:**
  ```bash
  wsl.exe -d kali-linux --exec ~/.local/bin/codebase-memory-mcp cli list_projects
  ```

Estos datos garantizan una experiencia sin fricción al configurar, verificar y levantar Codebase Memory en WSL para el usuario.


## Configuración en VS Code

La configuración del proyecto debe mantenerse en `.vscode/mcp.json`, usando la clave `servers`. La entrada se ejecuta bajo demanda; no debe iniciar servicios automáticamente ni conceder aprobación automática a herramientas activas.

Ejemplo adaptable —verifica la ruta real en WSL antes de usarlo—:

```json
{
  "servers": {
    "codebase-memory": {
      "type": "stdio",
      "command": "wsl.exe",
      "args": [
        "-d",
        "kali-linux",
        "--exec",
        "/home/loto/.local/bin/codebase-memory-mcp"
      ]
    }
  }
}
```

- `kali-linux` es la distribución observada, no un valor universal.
- No dupliques la configuración en `.mcp.json` si el proyecto decidió usar `.vscode/mcp.json`.
- La configuración MCP no instala, actualiza ni autoriza el servidor.
- Si el ejecutable cambia, actualiza el `command`/`args` con la ruta real proporcionada por el responsable del entorno.

## Indexación

Antes de indexar, confirma que la ruta del repositorio es accesible desde WSL y que el proyecto y workspace solicitados son los correctos. La indexación es una operación local de lectura sobre el código y puede crear o actualizar la base derivada de Codebase Memory.

Ejemplo de proyecto observado en CBM Lens:

```text
http://127.0.0.1:9749/?project=Agente-Ciberseguridad-Loto&workspace=galaxy
```

Usa la ruta equivalente en WSL del proyecto actual, comprobada en el entorno; no reutilices una ruta histórica de otra instalación.

La indexación validada produjo `5579` nodos y `7498` relaciones, con estado `ready`. También indicó `watch.watched: false` por `not_session_project`; por tanto, no se debe asumir actualización automática. El índice puede requerir una nueva indexación después de cambios importantes.

## Herramientas y orden recomendado

Usa las herramientas expuestas por el servidor real, no nombres inferidos:

1. `index_status`: confirma proyecto, generación, estado, raíz, conteos y brechas.
2. `check_index_coverage`: revisa cobertura por rutas y diagnósticos de archivos omitidos o incompletos.
3. `search_graph`: localiza símbolos, tipos, relaciones y puntos de entrada.
4. `get_code_snippet`: lee la declaración o implementación relevante del índice.
5. `trace_path`: sigue llamadores, dependencias o flujo de datos con profundidad limitada.
6. `get_architecture`: obtiene lenguajes, paquetes, rutas, dependencias, capas y puntos de entrada.
7. `query_graph`: realiza consultas Cypher de varios saltos o agregaciones cuando una búsqueda simple no basta.
8. `search_code` o búsquedas locales: comprueba literales, archivos y cobertura que no estén representados semánticamente.

Registra la generación del índice y la fecha de consulta cuando el resultado se use en un informe. Si la evidencia del índice contradice el archivo actual, prevalece el archivo actual y se recomienda reindexar.

## Validación pasiva

La disponibilidad del MCP se valida con el handshake y una consulta de solo lectura, por ejemplo `index_status`. Eso comprueba que el proceso responde y que puede consultar el índice; no demuestra que todas las relaciones sean correctas ni que la indexación cubra cada archivo.

Checklist mínimo:

- Confirmar la distribución WSL y la ruta del ejecutable.
- Comprobar la versión local sin ejecutar acciones sobre objetivos.
- Completar handshake MCP.
- Consultar `index_status` para el proyecto esperado.
- Revisar `parse_partial`, `parse_unusable`, `skipped` y límites de salida.
- Consultar `check_index_coverage` si el resultado depende de archivos concretos.
- Comparar una muestra con el código actual y reindexar si hay divergencias.

No interpretes `ready` como prueba de que el proyecto está actualizado frente al repositorio remoto; para eso se necesita una comparación Git independiente.

## Ejecución desde WSL

Cuando el usuario elija WSL y la operación esté autorizada, usa `wsl.exe -d <distribución> --exec <programa> <argumentos>` con argumentos separados y rutas verificadas. No construyas una cadena de shell con datos no confiables. No instales paquetes ni inicies o reinicies servicios sin una petición y alcance explícitos.

Para una consulta informativa o documental no hace falta autorización de escaneo. Si una operación pretende modificar el índice o el entorno, informa antes la ruta, el efecto y la evidencia esperada.

## Mantenimiento y limitaciones

- Reindexa después de cambios estructurales, cambios de rama o actualizaciones relevantes del proyecto.
- Conserva el índice como artefacto local; revisa sus permisos y exclusiones antes de compartirlo.
- No incluyas bases derivadas, rutas de usuario, datos personales o salidas temporales en Git salvo decisión explícita.
- Un watcher desactivado implica mantenimiento manual o una sesión/proyecto compatible con vigilancia; no lo actives automáticamente.
- Un fallo del MCP no se corrige cambiando a HexStrike ni ejecutando comandos arbitrarios; comunica el error y valida primero la ruta, distribución y proceso.
- La salud del MCP no autoriza ninguna acción contra un activo externo.

## Registro reproducible

Para cada validación o indexación conserva, cuando sea necesario, únicamente los datos mínimos: fecha y zona, distribución, versión observada, ruta del proyecto, nombre del proyecto, generación, conteos, estado, cobertura, errores y limitaciones. Redacta secretos y evita guardar el contenido completo del repositorio en reportes.
