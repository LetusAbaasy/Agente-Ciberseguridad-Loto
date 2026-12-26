[English](CONTRIBUTING.md) | [Español](CONTRIBUTING.es.md)

# Contribuir

Gracias por considerar una contribución a Agente de Ciberseguridad Loto.

## Derechos de autor y licencia

- El proyecto se distribuye bajo Apache License 2.0. Los contribuyentes conservan los derechos de autor sobre sus propias contribuciones.
- Al enviar intencionalmente una contribución para inclusión, confirma que tiene derecho a enviarla y que, salvo que esté claramente marcada como «Not a Contribution», se envía bajo Apache-2.0 según la sección 5 de la licencia del proyecto.
- No envíe código, texto, imágenes, conjuntos de datos o metadatos derivados de terceros a menos que su licencia permita redistribución y la fuente y términos estén documentados en `docs/THIRD-PARTY-NOTICES.es.md`.
- No envíe credenciales, datos personales, evidencia de clientes, detalles privados de objetivos u otro material que no esté autorizado para publicación pública.

## Atribución

Conserve avisos existentes de derechos de autor y atribución. Al añadir un nuevo componente original del proyecto, identifique su autor y fuente en la documentación correspondiente y actualice `NOTICE` o `CITATION.cff` cuando proceda.

## Edición de definiciones canónicas y espejos de editores

Las definiciones canónicas de agentes, habilidades y hooks viven exclusivamente en `.github/agents/`, `.github/skills/` y `.github/hooks/`. Nunca edite directamente las copias generadas bajo `.clinerules/`.

Después de editar definiciones en `.github/`:

```powershell
python -m loto editors sync --root . --editor cline
python -m loto editors check --root . --editor cline
```

En Windows siguen disponibles los scripts equivalentes:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Sync-LotoClineRules.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
```

Si añade, elimina o renombra agentes o habilidades, regenere `docs/PROJECT-INVENTORY.json`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-ProjectInventory.ps1
```

## Validación

Antes de proponer un cambio, ejecute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoTextEncoding.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-RepositoryConsistency.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

Para cambios intencionales de archivos, regenere el manifiesto con `-Mode Create -Classification Pública` (según la clasificación pública actual del repositorio, o `Confidencial`/`Restringida` para copias privadas) y luego verifique. Nunca debilite una validación fallida para hacer que pase.
