[English](OPERATIONAL-CONTEXT.md) | [Español](OPERATIONAL-CONTEXT.es.md)

# Operational Context for the Loto Cybersecurity Agent

**Distribution classification:** Public

Before preparing or executing a test, document an unambiguous source-to-target matrix.

| Field | Required value |
|---|---|
| Source | Exact workstation, VM, WSL instance, or container; owner and identifier |
| Target | Exact approved asset, environment, owner, hostname, and IP address |
| Route | Interfaces, NAT, VPN, proxy, DNS, and intermediate controls |
| Action | Exact approved value and associated technique |
| Tool | Product, approved version, hash, or provenance |
| Window | Start, end, and time zone |
| Limits | Rate, concurrency, budget, duration, and volume |
| Telemetry | Logs, SIEM/EDR/WAF/NGFW, and person responsible for monitoring |
| Stop | Criteria, authority, channel, and safe state |
| Rollback | Backup, steps, responsible person, and verification |

Do not move from Windows to WSL, VM, or container, or change an interface, IP, NAT, proxy, DNS, or destination, without updating and reapproving the matrix. Production requires additional explicit approval. In case of discrepancies, stop and preserve the state and records.
