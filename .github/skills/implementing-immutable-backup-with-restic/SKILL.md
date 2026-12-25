---
name: implementing-immutable-backup-with-restic
description: 'Implements ransomware-resistant backups using restic with S3-compatible
  Object Lock (AWS S3, MinIO, Backblaze B2), automating backup creation, integrity
  checks via restic check --read-data, retention enforcement, and restore testing.
  Use when building immutable backup infrastructure, adding a WORM copy to a
  3-2-1-1-0 strategy, or automating scheduled backup-verification workflows.

  '
domain: cybersecurity
subdomain: ransomware-defense
tags:
- restic
- backup
- immutable
- ransomware
- s3
- object-lock
- worm
- recovery
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1486
- T1490
---

# Implementing Immutable Backup con Restic

## Cu?ndo utilizarlo

- Establishing ransomware-resistant backup infrastructure con cryptographic integrity verification
- Implementing 3-2-1-1-0 backup strategy where el extra 1 is un immutable copy
- Automating backup verification workflows that test restore capability on a schedule
- Protecting backup repositories desde deletion o modification by compromised admin accounts
- Meeting compliance requirements para data retention con tamper-proof storage

**Do not use** as el sole backup solution sin also maintaining offline/air-gapped copies. Object lock protects against logical deletion but not physical storage failure.

## Requisitos previos

- restic binary installed (https://restic.readthedocs.io/)
- S3-compatible storage con Object Lock enabled (AWS S3, MinIO, Backblaze B2)
- Python 3.8+ con subprocess module
- AWS CLI o MinIO client (mc) configured para bucket access
- Sufficient storage para backup repository (typically 2-3x source data con deduplication)

## Workflow

### Step 1: Initialize Restic Repository con Encryption

Crear un encrypted restic repository on S3-compatible storage con object lock enabled. Restic uses AES-256-CTR para encryption con Poly1305-AES para authentication, ensuring backup data is both confidential y tamper-evident.

### Step 2: Configure Object Lock Retention

Habilitar S3 Object Lock in Compliance mode on el backup bucket to prevent any principal (including root) desde deleting o modifying objects durante el retention period. Set retention to match your backup window requirements (typically 30-90 days).

### Step 3: Automate Backup y Verification

Schedule backup operations con post-backup integrity verification mediante `restic check --read-data` which downloads y verifies every data blob against its stored checksum. Log results y alert on any integrity failures.

### Step 4: Test Restore Procedures

Periodically restore random files desde backup snapshots to a temporary location y compare checksums against el original to validate end-to-end backup integrity. Document restore times para RTO planning.

## Key Concepts

| Term | Definition |
|------|------------|
| **Object Lock** | S3 feature that prevents object deletion o overwrite para a specified retention period |
| **Compliance Mode** | Object Lock mode where even el root account cannot delete objects antes retention expires |
| **Deduplication** | Restic stores data in content-addressable chunks, deduplicating across all snapshots |
| **3-2-1-1-0** | 3 copies, 2 media types, 1 offsite, 1 immutable, 0 errors in verification |

## Herramientas & Systems

- **restic**: Fast, secure, cross-platform backup tool con built-in encryption y deduplication
- **resticpy**: Python wrapper para restic CLI operations
- **AWS S3 Object Lock**: WORM storage para tamper-proof backup retention
- **MinIO**: Self-hosted S3-compatible storage con Object Lock support

## Salida Format

```
BACKUP VERIFICATION REPORT
===========================
Repository: s3:s3.amazonaws.com/company-backups-immutable
Snapshots: 45
Total Size: 2.3 TiB (deduplicated from 8.7 TiB)
Last Backup: 2026-03-11T02:00:00Z
Integrity Check: PASSED (all packs verified)
Object Lock: Compliance mode, 90-day retention
Restore Test: PASSED (15 files verified)
```
