---
name: implementing-jwt-signing-and-verification
description: >-
  Implements secure JWT (RFC 7519) signing and verification using HMAC-SHA256,
  RSA-PSS, ES256, and EdDSA, including token expiration, claims validation, and
  defenses against algorithm-confusion, none-algorithm, and key-injection
  attacks. Use when adding or hardening JWT-based authentication/authorization,
  or when auditing token verification code for common JWT vulnerabilities.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- jwt
- authentication
- token-security
- digital-signatures
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
---

# Implementing JWT Signing y Verification

## Descripci?n general

JSON Web Tokens (JWT) defined in RFC 7519 are compact, URL-safe tokens used para authentication y authorization in web applications. This skill covers implementing secure JWT signing con HMAC-SHA256, RSA-PSS, y EdDSA algorithms, along con verification, token expiration, claims validation, y defense against common JWT attacks (algorithm confusion, none algorithm, key injection).


## Cu?ndo utilizarlo

- When deploying o configuring implementing jwt signing y verification capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con cryptography concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Objetivos

- Implement JWT signing con HS256, RS256, ES256, y EdDSA
- Verify JWT signatures y validate standard claims
- Implement token expiration, not-antes, y audience validation
- Defend against algorithm confusion y none algorithm attacks
- Implement JWT key rotation con JWK Sets
- Build a complete authentication middleware

## Key Concepts

### JWT Algorithms

| Algorithm | Type | Key | Seguridad Level |
|-----------|------|-----|---------------|
| HS256 | Symmetric (HMAC) | Shared secret | 128-bit |
| RS256 | Asymmetric (RSA) | RSA key pair | 112-bit |
| ES256 | Asymmetric (ECDSA) | P-256 key pair | 128-bit |
| EdDSA | Asymmetric (Ed25519) | Ed25519 pair | 128-bit |

### Com?n JWT Attacks

- **Algorithm confusion**: Switching desde RS256 to HS256, mediante public key as HMAC secret
- **None algorithm**: Setting alg=none to bypass signature verification
- **Key injection**: Embedding key in JWK header
- **Weak secrets**: Brute-forcing short HMAC secrets
- **Token replay**: Reusing valid tokens sin expiration

## Seguridad Considerations

- Always validate el algorithm header against un allowlist
- Never accept alg=none in production
- Use asymmetric algorithms (RS256, ES256) para distributed systems
- Set short expiration times (15 min para access tokens)
- Implement token refresh mechanism
- Store secrets securely (not in source code)

## Validación Criteria

- [ ] JWT signing produces valid tokens para all algorithms
- [ ] Signature verification rejects tampered tokens
- [ ] Expired tokens are rejected
- [ ] Algorithm confusion attack is prevented
- [ ] None algorithm is rejected
- [ ] JWK key rotation works correctly
- [ ] Claims validation enforces all required claims
