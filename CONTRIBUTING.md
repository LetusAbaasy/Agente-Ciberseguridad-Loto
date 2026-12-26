[English](CONTRIBUTING.md) | [Español](CONTRIBUTING.es.md)

# Contributing

Thank you for considering a contribution to Agente de Ciberseguridad Loto.

## Copyright and license

- The project is distributed under Apache License 2.0. Contributors retain
  copyright in their own contributions.
- By intentionally submitting a contribution for inclusion, you confirm that
  you have the right to submit it and that, unless clearly marked "Not a
  Contribution", it is submitted under Apache-2.0 as described in section 5
  of the project license.
- Do not submit third-party code, text, images, datasets, or derived metadata
  unless their license permits redistribution and the source and terms are
  documented in `docs/THIRD-PARTY-NOTICES.md`.
- Do not submit credentials, personal data, customer evidence, private target
  details, or other material that is not cleared for public release.

## Attribution

Keep existing copyright and attribution notices. When adding a new original
project component, identify its author and source in the relevant documentation
and update `NOTICE` or `CITATION.cff` when appropriate.

## Editing canonical definitions and editor mirrors

Canonical agent, skill, and hook definitions live exclusively in `.github/agents/`, `.github/skills/`, and `.github/hooks/`. Never edit generated copies under `.clinerules/` directly.

After editing `.github/` definitions:

```powershell
python -m loto editors sync --root . --editor cline
python -m loto editors check --root . --editor cline
```

On Windows, the equivalent scripts remain available:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Sync-LotoClineRules.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
```

If agents or skills are added, removed, or renamed, regenerate `docs/PROJECT-INVENTORY.json`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-ProjectInventory.ps1
```

## Validation

Before proposing a change, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoTextEncoding.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-RepositoryConsistency.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

For intentional file changes, regenerate the manifest with `-Mode Create -Classification Pública` (matching the repository's current public classification, or `Confidencial`/`Restringida` for private copies), then verify it. Never weaken a failing validation to make a change pass.
