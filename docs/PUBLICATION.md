[English](PUBLICATION.md) | [Español](PUBLICATION.es.md)

# Public distribution and attribution

**Current repository classification:** Confidencial; private use only

The current tree may include private Kali observations and local JSON/OCR indexes
under the operator's stated permission for private use. This does not establish
permission for public release. Do not publish this tree or its history until
rights, sensitive data, and any necessary exclusions have been reviewed.

## Ownership and attribution

The original project material identified in `NOTICE` is attributed to Sergio
Martinez (`@LetusAbaasy`). The project requests attribution in publications
that use or discuss it; `CITATION.cff` supplies the preferred citation, and
GitHub can use that file to display a citation option.

Apache-2.0 does not transfer copyright ownership. It grants broad permissions
to use, modify, and redistribute the covered original material subject to its
terms. It requires preservation of applicable notices when redistributing,
but does not impose a universal academic-citation requirement on every
publication. This document is project guidance, not legal advice.

The project owner should keep the source repository, release tags, review
history, and copies of original work. Use signed commits/tags and protected
branches where available. Do not state that the project owner holds rights to
third-party material; keep third-party licensing and notices separate.

## Release gate

Before publishing a release:

1. Review `LICENSE`, `NOTICE`, `CITATION.cff`, `docs/THIRD-PARTY-NOTICES.md`,
   and [`docs/SECURITY-AUDIT-INTEGRATION.md`](SECURITY-AUDIT-INTEGRATION.md).
2. Confirm every distributed file is original, licensed for redistribution,
   or excluded. Acknowledgment alone does not grant permission.
3. Review the complete Git history, tags, and previous releases for deleted
   document knowledge-derived metadata, secrets, personal information, internal targets,
   private paths, and customer evidence. Removing a file from the current tree
   does not remove it from published history. Do not rewrite history without
   a backup and explicit owner approval.
4. Check current files for credentials, personal information, internal
   targets, private paths, customer evidence, and metadata in binary files.
5. Run `scripts\Test-Package.ps1`, `scripts\Test-Assessment.ps1`, and the
   workflow checks in `.github/workflows/validate.yml`.
6. Regenerate and verify the SHA-256 manifest with classification `Pública`.
7. Create a versioned release only after human review of the diff and
   third-party notices; retain the tag and release artifacts.

Operational records created from the templates can contain sensitive
information. Their classification is assigned when completed and may be
Confidencial or Restringida; this source repository is currently private and
classified Confidencial.
