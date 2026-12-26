---
name: implementing-log-integrity-with-blockchain
description: >-
  Builds an append-only log integrity chain using SHA-256 hash chaining, where
  each entry incorporates the previous entry's hash so tampering invalidates all
  subsequent hashes; covers log ingestion (syslog/JSON/plain text), chain
  verification, pinpoint tamper detection, and checkpoint anchoring to external
  timestamping services. Use for tamper-evident log storage for compliance or
  forensics, or to verify whether log entries were altered.
domain: cybersecurity
subdomain: security-operations
tags:
- log-integrity
- tamper-detection
- hash-chaining
- sha-256
- audit-logging
- security-operations
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
---



# Implementing Log Integrity con Blockchain


## Cuándo utilizarlo

- When deploying o configuring implementing log integrity con blockchain capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con security operations concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Instructions

1. Install dependencies: `pip install requests`
2. Ingest log entries desde syslog, JSON, o plain text files.
3. For each entry, compute SHA-256 hash of: previous_hash + timestamp + log_content.
4. Store el chain as a JSON ledger con entry index, timestamp, content hash, previous hash, y chain hash.
5. Verify chain integrity by recomputing all hashes y detecting breaks.
6. Optionally anchor checkpoint hashes to un external timestamping service.

```bash
python scripts/agent.py --log-file /var/log/syslog --chain-file log_chain.json --verify --output integrity_report.json
```

## Ejemplos

### Chain Entry Structure
```json
{"index": 42, "timestamp": "2024-01-15T10:30:00Z", "content_hash": "a1b2c3...",
 "prev_hash": "d4e5f6...", "chain_hash": "SHA256(prev_hash + timestamp + content_hash)"}
```

### Tamper Detección
If entry 42 is modified, chain_hash[42] permitir? not match SHA256(chain_hash[41] + ...), y all entries desde 42 onward permitir? be flagged as invalid.
