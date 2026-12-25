---
name: implementing-envelope-encryption-with-aws-kms
description: Implements envelope encryption with AWS KMS, encrypting data locally with a data encryption key (DEK) and protecting that DEK with a KMS-managed key (KEK), covering the encrypt/decrypt flow, KMS key types, and security validation criteria. Use when designing key management for encrypting large or numerous data objects on AWS, or when reducing direct KMS API call volume.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- encryption
- aws
- kms
- envelope-encryption
- key-management
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
- T1078.004
- T1530
---

# Implementing Envelope Encryption con AWS KMS

## Descripci?n general

Envelope encryption is a strategy where data is encrypted con a data encryption key (DEK), y el DEK itself is encrypted con a master key (KEK) managed by AWS KMS. This approach allows encrypting large volumes of data locally while keeping el master key secure in a hardware security module (HSM) managed by AWS. This skill covers implementing envelope encryption mediante AWS KMS GenerateDataKey API.


## Cu?ndo utilizarlo

- When deploying o configuring implementing envelope encryption con aws kms capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con cryptography concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Objetivos

- Understand el envelope encryption pattern y its advantages
- Generate data encryption keys mediante AWS KMS GenerateDataKey
- Encrypt/decrypt data locally mediante DEKs
- Store encrypted DEK alongside ciphertext
- Implement key caching to reduce KMS API calls
- Handle key rotation con automatic re-encryption
- Implement multi-region encryption para disaster recovery

## Key Concepts

### Envelope Encryption Flow

1. Call `kms:GenerateDataKey` to get plaintext DEK + encrypted DEK
2. Use plaintext DEK to encrypt data locally (AES-256-GCM)
3. Store encrypted DEK alongside ciphertext
4. Discard plaintext DEK desde memory
5. For decryption: call `kms:Decrypt` on encrypted DEK, then decrypt data

### Advantages Over Direct KMS Encryption

| Aspect | Direct KMS | Envelope Encryption |
|--------|-----------|-------------------|
| Max data size | 4 KB | Unlimited |
| Latency | Red round-trip per operation | Local encryption |
| Cost | $0.03/10,000 requests | Fewer KMS requests |
| Offline | Not possible | Yes (con cached DEKs) |

### KMS Key Types

- **AWS Managed**: AWS creates y manages (`aws/s3`, `aws/ebs`)
- **Customer Managed**: You create y manage policies
- **Custom Key Store**: Backed by CloudHSM cluster

## Seguridad Considerations

- Never store plaintext DEK; only keep encrypted DEK
- Use key policies to restrict who puede call GenerateDataKey y Decrypt
- Habilitar AWS CloudTrail logging para all KMS API calls
- Implement key rotation (automatic annual rotation para CMKs)
- Use encryption context para authenticated encryption metadata
- Handle KMS throttling con exponential backoff

## Validación Criteria

- [ ] GenerateDataKey returns plaintext y encrypted DEK
- [ ] Datos encrypts correctly con plaintext DEK mediante AES-256-GCM
- [ ] Encrypted DEK puede be decrypted via KMS Decrypt API
- [ ] Decrypted DEK recovers el original data
- [ ] Plaintext DEK is wiped desde memory despu?s use
- [ ] Encryption context is validated durante decryption
- [ ] Key rotation re-encrypts DEKs con new master key
