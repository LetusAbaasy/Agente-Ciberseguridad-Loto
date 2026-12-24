# Análisis local de Windows Event Logs

## Alcance

Trabaja sobre una copia autorizada de `.evtx`, conserva SHA-256 y limita la extracción al caso y ventana definidos. La extracción no prueba por sí sola que un evento sea malicioso.

## Flujo

1. Registrar caso, origen, zona horaria y hash.
2. Extraer eventos con `Get-WinEvent` o el lector local aprobado.
3. Priorizar Security, Sysmon, PowerShell, Defender, Task Scheduler, WMI y logs de autenticación según hipótesis.
4. Correlacionar Event ID, cuenta, host, proceso, IP, parent process y ventana temporal.
5. Separar evento observado, interpretación, ausencia de datos y limitaciones del proveedor.
6. Generar indicadores y detecciones sin enviar el archivo fuera del workspace.

La capacidad actual de `Invoke-DfirFileInspection.ps1` es una extracción acotada de hasta 1.000 eventos y no sustituye un parser forense especializado.
