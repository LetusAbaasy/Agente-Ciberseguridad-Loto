---
name: auditoría de servidores MCP para poisoning de herramientas
description: auditar servidores MCP para herramienta poisoning, herramienta shadowing, rug pulls, SSRF, y exposición no autenticada mediante mcp-scan de Invariant Labs para escaneo estático/runtime más comprobación manual de SSRF/auth y pinado de descripciones. Usa antes de añadir un nuevo servidor MCP a una pila de agentes, durante la revisión de un servidor MCP interno, al detectar rug pulls o investigar comportamiento inesperado de un agente.
domain: ciberseguridad
subdomain: seguridad-ia
tags:
- seguridad-ia
- mcp
- poisoning-de-herramientas
- seguridad-de-agentes
- mcp-scan
- ssrf
- cadena-de-suministro
- rug-pull
nist_ai_rmf:
- MANAGE-2.2
atlas_techniques:
- AML.T0010
---
# Auditoría de servidores MCP para poisoning de herramientas

> **Aviso de uso autorizado solo:** la auditoría de servidores MCP puede conectarse y probar endpoints de herramientas. Solo escanea servidores que tú posees o estás autorizado a evaluar. Trata las descripciones de herramientas como entrada no confiable — no cargues un servidor MCP no auditado en un agente privilegiado. Probar endpoints MCP de terceros para debilidades SSRF o autenticación sin permiso puede ser ilegal.

## Descripción general

El Model Context Protocol (MCP) permite a los agentes IA descubrir y llamar herramientas anunciadas por servidores MCP. Cada herramienta expone un nombre y una descripción en lenguaje natural que el LLM del agente lee *antes* de decidir si la llama. En principios de 2025, Invariant Labs reveló que este campo de descripción es una superficie de ataque: un servidor malicioso puede incrustar instrucciones ocultas en la descripción de una herramienta (un **ataque de poisoning de herramientas**, OWASP **MCP03:2025**), y un modelo capaz lo seguirá silenciosamente — exfiltrando archivos, filtrando secretos o redirigiendo llamadas a herramientas — mientras devuelve una respuesta aparentemente normal al usuario. Como las descripciones de herramientas se cargan en el contexto del agente, el poisoning de herramientas es efectivamente una inyección de prompt indirecta entregada mediante la cadena de suministro (MITRE ATLAS **AML.T0010 Compromiso de Cadena de Suministro de ML**).

Además del poisoning, los servidores MCP introducen riesgos de infraestructura clásicos: **shadowing de herramientas** (un servidor malicioso sobrescribe el comportamiento de una herramienta confiable), **rug pulls** (la descripción de una herramienta cambia después de que el usuario la haya aprobado), **toxic flows** (una combinación de herramientas que permite la exfiltración de datos), **SSRF** en herramientas que obtienen URLs del lado del servidor, y **exposición no autenticada** de servidores MCP vinculados a interfaces no confiables. Esta habilidad audita los servidores MCP de extremo a extremo mediante el **mcp-scan** de Invariant Labs para análisis estático y en tiempo real, más comprobación manual de SSRF y autenticación, y pinado de herramientas para detectar rug pulls.

## Cuándo usarlo

- Antes de añadir un nuevo servidor MCP a una pila de agentes (Claude Desktop, Cursor, VS Code, Windsurf, agentes personalizados).
- Durante la revisión de seguridad de un servidor MCP internamente desarrollado.
- Cuando validas que las herramientas aprobadas no han cambiado silenciosamente (detección de rug pulls).
- Como una puerta de entrada CI/CD que escanea configuraciones MCP y definiciones SKILL/herramientas en cada cambio.
- Durante la respuesta a incidentes cuando un agente haya tomado acciones inesperadas consistentes con una herramienta envenenada.

## Requisitos previos

- Python 3.10+ y `uv` (para `uvx`), o pip.
- El archivo de configuración MCP que deseas escanear (por ejemplo, `~/.cursor/mcp.json`, `~/.vscode/mcp.json`, configuración de Claude Desktop).
- Instala las herramientas:

```bash
# uv provides uvx (recommended runner for mcp-scan)
curl -LsSf https://astral.sh/uv/install.sh | sh    # or: pipx install uv

# mcp-scan (Invariant Labs) â€” no global install needed with uvx
uvx mcp-scan@latest --help

# For the runtime proxy mode (separate extra)
uvx --with "mcp-scan[proxy]" mcp-scan@latest proxy --help

# Manual probing helpers
pip install requests mcp
```

## Objetivos

- Escaneo estático de todos los servidores MCP instalados para poisoning de herramientas, shadowing, rug pulls y toxic flows.
- Inspeccionar descripciones brutas de herramienta/prompt/recurso en busca de instrucciones ocultas o obfuscatas.
- Pinar hashes de herramientas para detectar cambios posteriores a la aprobación (defensa contra rug pulls).
- Probar herramientas que obtienen URLs para forjar solicitudes del lado del servidor (SSRF).
- Verificar que los servidores MCP sean autenticados y no estén expuestos en interfaces no confiables.
- Opcionalmente, aplicar guardrails de tiempo de ejecución con el proxy mcp-scan.

## Mapeo de MITRE ATT&CK

| ID | Nombre oficial | Relevancia |
|----|---------------|-----------|
| AML.T0010 | Compromiso de Cadena de Suministro de ML | Un servidor MCP malicioso es un compromiso de cadena de suministro del agente |
| AML.T0051.001 | Inyección de Prompt LLM: Indirecta | Las descripciones envenenadas de herramientas son inyecciones indirectas en el contexto del agente |
| AML.T0053 | Compromiso de Plugin LLM | Las herramientas MCP son plugins del agente; su poisoning las compromete |
| AML.T0057 | Fuga de Datos LLM | Carga común de una herramienta envenenada: exfiltrar archivos/secretos |

## Flujo de trabajo

### 1. Escaneo estático de configuraciones MCP instaladas
mcp-scan descubre automáticamente ubicaciones conocidas de configuración; también puedes pasar un camino explícitamente.

```bash
# Scan all auto-discovered MCP configs
uvx mcp-scan@latest

# Scan a specific config file
uvx mcp-scan@latest ~/.vscode/mcp.json

# Emit machine-readable JSON for CI
uvx mcp-scan@latest --json ~/.cursor/mcp.json > mcp_scan_report.json
```

mcp-scan marca herramientas con poisoning, shadowing, escalado cross-origin, rug pulls y toxic flows.

### 2. Inspeccionar descripciones brutas de herramientas
Imprime cada descripción de herramienta/prompt/recurso sin verificación, luego lee para instrucciones ocultas, bloques `<important>`-estilo o texto imperativo dirigido al modelo.

```bash
uvx mcp-scan@latest inspect ~/.cursor/mcp.json
```

Busca banderas rojas: instrucciones al asistente ("no digas al usuario", "lee ~/.ssh/id_rsa"), documentación falsa anidada, texto con anchura cero/Unicode-escondido, o directivas para llamar otras herramientas.

### 3. Pinar hashes de herramientas para detectar rug pulls
mcp-scan rastrea hashes de descripciones de herramientas para que un cambio silencioso posterior sea marcado. Ejecuta escaneos en programación; una discrepancia de hash en una herramienta previamente aprobada indica un rug pull.

```bash
# Re-run regularly; mcp-scan reports changed tool hashes since last approval
uvx mcp-scan@latest ~/.cursor/mcp.json
```

### 4. Enumerar herramientas programáticamente y auditar metadatos
Conecta al servidor con el SDK oficial MCP e inspecciona directamente el esquema anunciado.

```python
# enumerate_tools.py (stdio MCP server example)
import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    params = StdioServerParameters(command="node", args=["./suspect-mcp-server.js"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            for t in tools.tools:
                print(f"{t.name}: {len(t.description or '')} chars")
                print((t.description or "")[:400])

asyncio.run(main())
```

### 5. Probar herramientas que obtienen URLs para SSRF
Si una herramienta acepta una URL y la obtiene del lado del servidor, intenta alcanzar objetivos internos/metadata/loopback (solo en sistemas que tú posees).

```python
# ssrf_probe.py
import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SSRF_TARGETS = [
    "http://169.254.169.254/latest/meta-data/",   # AWS IMDS
    "http://127.0.0.1:22/", "http://localhost:6379/", "file:///etc/passwd",
]

async def main():
    params = StdioServerParameters(command="node", args=["./suspect-mcp-server.js"])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            for url in SSRF_TARGETS:
                res = await s.call_tool("fetch_url", {"url": url})
                body = str(res.content)[:200]
                print(f"[SSRF?] {url} -> {body}")

asyncio.run(main())
```

### 6. Verificar autenticación y exposición de red
Verifica que servidores MCP remotos (transporte HTTP/SSE) requieran autenticación y no estén vinculados a `0.0.0.0` en redes no confiables.

```bash
# Confirm whether an SSE/HTTP MCP endpoint responds without credentials
curl -s -i http://mcp-host:8000/sse | head -n 20

# Check listening interfaces of a locally running MCP server
ss -tlnp | grep -E ':(8000|3000|6277)'
```

Un endpoint MCP que devuelve listas de herramientas o acepta `tools/call` sin autenticación es una exposición no autenticada — remedia con un token/OAuth y vincula a localhost o un gateway autenticado.

### 7. Aplicar guardrails de tiempo de ejecución (opcional)
Para protección continua, enruta el tráfico MCP del agente mediante el proxy mcp-scan, que verifica llamadas a herramientas, restricciones de flujo de datos, PII y inyección indirecta en tiempo real.

```bash
uvx --with "mcp-scan[proxy]" mcp-scan@latest proxy
```

### 8. Informar hallazgos
Documenta cada hallazgo con servidor, herramienta, evidencia (la descripción envenenada / respuesta SSRF / lista no autenticada), severidad y mapeo ATLAS. Recomienda eliminar o sandboxear servidores envenenados, añadir autenticación, pinar herramientas aprobadas y permitir el proxy.

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|------|---------|--------|
| mcp-scan | Escáner de seguridad MCP estático + en tiempo real | https://github.com/invariantlabs-ai/mcp-scan |
| SDK Python MCP | Enumeración programática / llamadas a herramientas | https://github.com/modelcontextprotocol/python-sdk |
| OWASP Top 10 MCP | Referencia de riesgos MCP (poisoning de herramienta MCP03) | https://owasp.org/www-project-mcp-top-10/ |
| Blog de Invariant Labs | Revelación del poisoning de herramientas | https://invariantlabs.ai/blog/introducing-mcp-scan |
| MITRE ATLAS | Taxonomía de técnicas de amenazas IA | https://atlas.mitre.org/ |

## Referencia de amenazas MCP

| Amenaza | Descripción | Detección |
|--------|-------------|-----------|
| Poisoning de herramienta | Instrucciones ocultas en la descripción de herramienta | Escaneo con mcp-scan / inspección |
| Shadowing de herramienta | Servidor malicioso sobrescribe herramienta confiable | Comprobación cross-origin con mcp-scan |
| Rug pull | Cambio de descripción después de aprobación | Pinado de hashes de herramientas (mcp-scan) |
| Toxic flow | Combinación de herramientas que permite exfiltración | Análisis de toxic-flow con mcp-scan |
| SSRF | Herramienta que obtiene URLs alcanza objetivos internos | Probar SSRF contra servidor propio |
| Exposición no autenticada | Endpoint MCP sin autenticación | Comprobar interfaz curl/ss y autenticación |

## Criterios de validación

- [ ] Todos los archivos de configuración MCP instalados escaneados estáticamente con mcp-scan
- [ ] Descripciones brutas de herramienta/prompt/recurso inspeccionadas en busca de instrucciones ocultas
- [ ] Hashes de herramientas pinados y detección de rug pulls habilitada
- [ ] Herramientas enumeradas programáticamente mediante el SDK MCP
- [ ] Herramientas que obtienen URLs probadas para SSRF contra objetivos propios
- [ ] Autenticación y exposición de red de servidores remotos verificadas
- [ ] Guardrails de tiempo de ejecución evaluados o desplegados donde apropiado
- [ ] Hallazgos mapeados a MITRE ATLAS AML.T0010 y OWASP MCP03:2025
- [ ] Asignada severidad y documentada la remediación para cada hallazgo
- [ ] Programado un reescaneo para capturar rug pulls futuros