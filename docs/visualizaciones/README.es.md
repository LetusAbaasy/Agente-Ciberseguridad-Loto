# Visualización del funcionamiento del Agente Loto

- **GIF principal:** [`agente-loto-funcionamiento-detallado.gif`](./agente-loto-funcionamiento-detallado.gif)
- **GIF compacto:** [`agente-loto-funcionamiento-moderno.gif`](./agente-loto-funcionamiento-moderno.gif)
- **Fuente Mermaid:** [`agente-loto-funcionamiento.mmd`](./agente-loto-funcionamiento.mmd)
- **Hash del GIF principal:** [`agente-loto-funcionamiento-detallado.gif.sha256`](./agente-loto-funcionamiento-detallado.gif.sha256)
- **Alcance:** representación conceptual ampliada de la documentación del proyecto; no es un diagrama de despliegue ni una prueba de que todos los agentes, skills o servicios estén activos simultáneamente.
- **Fecha de generación:** 2026-12-04
- **Clasificación:** Interna
- **Contenido:** sintético, generado localmente a partir de la documentación del repositorio.

## Lectura del flujo

1. El usuario plantea una necesidad desde VS Code.
2. La solicitud se estructura y se verifica su alcance y autorización.
3. El coordinador selecciona el agente especializado y sus skills.
4. El flujo se detiene si falta autorización o el alcance no está definido.
5. Si se elige **WSL**, se identifican distribución, proveedor y versión; se usan rutas verificadas, argumentos separados y límites explícitos.
6. Si se elige **HexStrike MCP**, VS Code se conecta por MCP/stdio a `hexstrike_mcp.py`; el wrapper comunica con el servidor Flask por HTTP local o de laboratorio y traduce la herramienta tipada a su handler.
7. Antes de ejecutar se comprueban alcance, timeout, efectos laterales y controles aplicables.
8. Los resultados se saneán y minimizan; después se calcula el hash, se prepara el informe y se realiza la revisión humana.

## Límites de interpretación

- La disponibilidad de WSL o HexStrike no implica autorización para actuar contra un objetivo.
- Un endpoint de salud o un inventario de herramientas no demuestra una ejecución exitosa contra un objetivo.
- El GIF no contiene capturas de ejecución real ni datos de objetivos.
- La fuente Mermaid es la referencia editable y revisable; el GIF es una ayuda visual para documentación y capacitación.
