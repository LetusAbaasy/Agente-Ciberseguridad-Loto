# Migración del flujo de reportes a Python

El flujo Python sustituye el acoplamiento entre `New-SecurityAssessment.ps1`,
`Update-Manifest.ps1`, `Test-Assessment.ps1` y `Add-LotoChatHistory.ps1` sin
eliminar los scripts heredados de compatibilidad.

## Mapeo

| Script heredado | Operación Python |
|---|---|
| `New-SecurityAssessment.ps1` | `loto legacy generate <entrada> --output <carpeta> --root <raíz>` |
| `Update-Manifest.ps1 -Mode Create` | `loto legacy manifest-create --root <carpeta>` |
| `Update-Manifest.ps1 -Mode Verify` | `loto legacy manifest-verify --root <carpeta>` |
| `Test-Assessment.ps1` | `loto legacy validate <assessment.json>` |
| `Add-LotoChatHistory.ps1` | `loto legacy chat-history --root <workspace> --case-id <id> --summary <texto>` |

`src/loto/legacy_reporting.py` es la implementación común. Lee únicamente
archivos locales, usa el validador del esquema 1.1, genera Markdown/PDF y
`dashboard.html` offline, normaliza CRLF antes de calcular hashes de texto y
escribe manifiestos con revisión humana obligatoria. Las rutas de salida dentro
del repositorio solo se permiten bajo `.loto-local`; no se ejecutan escaneos,
subprocessos ni consultas externas.

## Compatibilidad y límites

- Se conservan `assessment.json`, `report.md`, `report.pdf`, `dashboard.html` y
  `MANIFEST.sha256.json`.
- El dashboard principal incluye un índice offline con enlaces relativos a los
  artefactos del caso, incluidos informes, JSON, SVG, Mermaid, imágenes y
  subcarpetas como `python-charts`.
- El manifiesto mantiene `size_bytes`, SHA-256 en mayúsculas y las exclusiones
  históricas del paquete público.
- El historial conserva `workspace.json`, idioma (`historial-chats` o
  `chat-history`), `INDEX.md` y su manifiesto local.
- Los scripts PowerShell siguen disponibles para consumidores Windows; la ruta
  recomendada y portable es `python -m loto legacy ...`.
- La generación no hace backup cifrado automático: el respaldo debe realizarse
  mediante una operación explícita y revisada.
