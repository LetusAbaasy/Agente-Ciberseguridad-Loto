**English** | [Español](COLLABORATION.es.md)

# Safe Collaboration between Analysts

This document specifies a workflow; Loto does not create repositories, accounts, shared services, or permissions. Adoption depends on a platform, classification, and policy approved by the organization. It does not enable execution against targets.

## Separate information and responsibilities

1. The case owner establishes scope, classification, owners, participants, retention, and approved locations. Avoid unnecessary secrets and personal data.
2. Use a private repository only for content whose classification permits use of that platform: templates, methodology, sanitized rules, and minimal references. A private repository does not guarantee appropriate encryption, complete deletion, or retention compliance. By default, do not include evidence, credentials, memory files, internal inventories, or sensitive reports.
3. Store sensitive evidence and deliverables in encrypted shared storage approved for their classification, with identity- and role-based access control, least privilege, and access logging. Loto's portable backup encryption protects the copy, not the originals; its password and recovery process must be managed through a secure organizational mechanism.
4. Assign real roles: case owner, analyst, reviewer, custodian, and approver as applicable. Separate author, reviewer, and approver if policy requires it. Define provisioning, deprovisioning, access expiry, revocation, service accounts, key rotation, and key protection.

## Proposed workflow

1. Create a case identifier and a minimal record containing classification, owner, scope, dates, version, and references to authorized evidence. When shared with unauthorized recipients, references must not contain sensitive paths, tokens, or names.
2. The analyst preserves the original evidence unchanged and documents provenance, time, custodian, and SHA-256. A hash detects changes but neither authenticates origin nor constitutes a signature or legal chain of custody by itself.
3. Work moves between profiles through native delegation when the host demonstrates it, or through Loto's local handoff where applicable. In Cline, `hooks/TaskResume.ps1` can recover a local handoff only when `workspace`, `caseId`, and `language` are explicitly provided; it does not search for cases, access the network, or replace handoff validation. The current handoff uses Windows local ACLs and does not by itself encrypt or coordinate a shared folder across systems; do not present it as a secure collaborative mechanism.
4. Network and Blue teams may prepare separate changes for review. The repository retains reviews and comments, but an author name, commit, or hash does not prove identity or approval. Use institutional identity, approval, and signing mechanisms where required.
5. Before executing an action, the authorized owner approves the target, method, source, limits, channel, and window. The common record only checks declared fields and validity. A reviewer or agent cannot approve on another person's behalf or automatically resolve scope contradictions.
6. Publish the report and manifest at an authorized location, link relevant reviews, and preserve actual decisions and results. Avoid overwriting previous evidence or reports; on conflicts, preserve both versions and request resolution from the owner.
7. The custodian reviews access, expiry, and backup, verifies restoration at an approved location, and documents whether to retain or delete each set. Do not purge automatically without applicable policy and authorization.

## Requirements for a future implementation

- Verifiable authentication and case- and classification-based authorization; transport and storage encryption with key management and recovery.
- Tamper-resistant access and decision logs, consistent synchronization, concurrency control, and conflicting-version handling.
- Minimization, access limits, error notification, and revocation and recovery procedures.
- Permission and isolation testing between cases, accidental disclosure, revoked access, conflicts, restoration, and availability before production.

Design and decisions depend on the selected platform and review by the owner, security, and privacy functions. None of these properties is obtained automatically by using Git or encrypting a file.

## Locally signed approvals

Loto can sign an approval JSON with Ed25519 and verify it against a public key supplied by the operator. The signature covers the declared identity, case, scope, destination, and expiry; validation also compares those fields with the expected request context.

```powershell
loto approval sign .\approval.json --private-key .\approver-private.pem --output .\approval.signed.json
loto approval verify .\approval.signed.json --public-key .\trusted-approver.pem
loto mcp request virustotal --indicator CVE-2026-1234 --approval-file .\approval.signed.json --approval-public-key .\trusted-approver.pem --require-signed-approval --identity analyst@example.test --case-id CASE-001 --scope-json '{"connector":"virustotal","indicator":"CVE-2026-1234"}'
```

Cryptographic verification proves that the signed bytes match the supplied public key; it does **not** by itself authenticate a person, validate that key's authority, issue institutional approval, or provide revocation. Obtain the public key through an approved trusted channel, protect the private key, and establish identity, revocation, and custody outside Loto. A signature does not execute a query: `--execute`, a secure channel, an allowlist, and the remaining controls are independent. This feature requires the optional `agente-loto[crypto]` extra.

`loto mcp request --profile` applies the configured profile's `external_queries` policy before preparing or executing a connector request. The `lab` profile requires a valid Ed25519 signature bound to the expected identity, case, scope, destination, and expiry; `--approved` alone is not sufficient. `fast-triage` and `production` retain their explicit approval-required policy. Profile selection is a local policy decision, not proof that the process is inside an authorized lab, and this gateway does not intercept host `web_fetch`, arbitrary shell commands, or unrelated MCP tools.
