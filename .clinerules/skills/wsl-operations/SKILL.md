---
name: wsl-operations
description: Ejecuta herramientas autorizadas en WSL cuando el usuario elige ese canal.
---

# Operación segura de WSL

**Clasificación:** Confidencial

## Alcance y prioridad

Aplica esta habilidad para consultas, diagnóstico o uso de herramientas en Windows Subsystem for Linux (WSL). El usuario elige WSL o HexStrike; si no indica canal, pregunta. WSL es un canal distinto: una IP compartida no demuestra identidad de instalación, origen autorizado ni equivalencia de capacidades.

Consulta primero [`document-knowledge`](../document-knowledge/SKILL.md) para localizar referencias y [`hexstrike-operations`](../hexstrike-operations/SKILL.md) cuando el caso involucre HexStrike. Identifica la distribución, proveedor, ruta y versión reales antes de aplicar una sintaxis. Las instantáneas de Kali incluidas en el proyecto son históricas, no acreditan el estado actual ni el de Parrot.

## Selección del canal y fallos

1. Identifica qué necesita el usuario y verifica si WSL y la acción concreta están autorizados.
2. Usa WSL cuando lo elija el usuario, el host ofrece ejecución local, la distribución es accesible y la acción está autorizada. No afirmes que HexStrike ejecutó el comando.
3. Una denegación del host, la acción o el objetivo debe comunicarse; no cambies de canal para eludir permisos o autorización.
4. Si WSL o la herramienta no están disponibles, informa el error y ofrece documentación o una propuesta no ejecutada. El usuario descarga o instala las herramientas necesarias y proporciona sus rutas; el agente no instala paquetes. No eleves privilegios, alteres configuraciones ni inicies servicios sin autorización específica.

## Diagnóstico sin objetivo

Ejemplos desde PowerShell, únicamente para distribuciones y herramientas aprobadas:

```powershell
wsl.exe --list --verbose
wsl.exe -d kali-linux --exec cat /etc/os-release
wsl.exe -d kali-linux --exec which nmap
wsl.exe -d kali-linux --exec man -w nmap
```

`kali-linux` y `nmap` son ejemplos, no valores universales. Comprueba el código de salida y comunica errores; `which` y `man -w` solo identifican rutas y no prueban funcionamiento. Una distribución detenida puede iniciarse al usar `wsl.exe -d`; no la inicies sin permiso si eso importa para el entorno. Consulta manuales, hashes y la ayuda únicamente de la herramienta y versión identificadas; no ejecutes masivamente `--help` de binarios desconocidos. `httpx` puede ser el cliente Python o el escáner de ProjectDiscovery: no intercambies sus opciones.

Evita construir comandos de shell a partir de texto no confiable; prefiere `wsl.exe --exec` con argumentos separados y rutas verificadas. No registres credenciales ni datos sensibles. Trabaja sobre copias autorizadas y conserva la evidencia fuera del paquete cuando corresponda.

## Gate para actividad y evidencia

Determina la raíz desde el workspace que contiene esta habilidad, no desde el directorio de la terminal: si existe `.github/loto/governance/SCAN-REQUEST-PROCEDURE.md`, la raíz del paquete es `.github/loto`; en una copia original del proyecto es la raíz del proyecto. Resuelve allí las rutas `governance` y `scripts`; no pidas al usuario una ruta que ya esté en ese paquete.

Consulta [`execution-coordination`](../execution-coordination/SKILL.md), `governance/SCAN-REQUEST-PROCEDURE.md` y `governance/ACTIVE-SCAN-CONTROLS.md`. El agente puede ejecutar mediante WSL cuando el registro común y la autorización del objetivo lo permitan, sin exigir que una persona escriba el comando. El registro no demuestra autorización sobre terceros ni sustituye políticas institucionales.

Para cualquier operación permitida, registra canal WSL, distribución, proveedor y versión, objetivo autorizado, fecha, comando redactado, resultado, limitaciones y hash de evidencia. No reportes éxito si el proceso falla o se cancela. Para análisis forense usa `dfir-evidence`; para reportes y hallazgos aplica `defensive-validation`.
