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

## Validation

Install the pinned development tools before running quality checks:

```powershell
python -m pip install -r requirements-dev.txt
```

Before proposing a change, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

For intentional file changes, regenerate the manifest with `-Mode Create
-Classification Confidencial`, then verify it. Never weaken a failing validation
to make a change pass.
