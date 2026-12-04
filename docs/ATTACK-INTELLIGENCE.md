[English](ATTACK-INTELLIGENCE.md) | [Español](ATTACK-INTELLIGENCE.es.md)

# APT Group and TTP Intelligence Using MITRE ATT&CK

**Distribution classification:** Public

## Objective

The Loto Cybersecurity Agent can investigate APT groups, aliases, software, and techniques, and validate mappings against an official MITRE ATT&CK STIX 2.1 collection. The function supports reports, terminal output, JSON, incidents, hunting, rules, and Purple Team exercises.

The preferred public source is `mitre-attack/attack-stix-data`. The package does not include a copy of the dataset to avoid stale data, network dependence, and unnecessary growth. An authorized operator may preserve an Enterprise, Mobile, or ICS bundle locally, record provenance and date, calculate a SHA-256 hash, and use the offline scripts.

## Workflow

1. Obtain the STIX collection using an approved host HTTPS tool or corporate channel.
2. Record the repository, domain, version or date, file, size, SHA-256, and consultation date.
3. Search for the group by name, alias, or `G####`.
4. Resolve only current STIX `uses` relationships to `T####` techniques or `T####.###` sub-techniques.
5. Correlate each relationship with case evidence; ATT&CK by itself does not prove attribution.
6. Produce steps 1 through 10 for each TTP separately.
7. Validate the mapping JSON against the same bundle and retain the result.
8. Apply defensive validation, human review, and a manifest before distribution.

## Local search

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Search-AttackStix.ps1 -BundlePath .\evidencia-publica\enterprise-attack.json -Query APT29 -ObjectType group -IncludeTechniques
```

The output includes the bundle hash, group object, aliases, status, and related techniques. The script does not access the Internet.

## Mapping validation

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Test-AttackMapping.ps1 -Path .\evidencia-publica\mapeo.json -BundlePath .\evidencia-publica\enterprise-attack.json
```

The format is documented in `.github/skills/threat-actor-intelligence/schemas/attack-mapping.schema.json`. Validation checks:

- exact bundle hash;
- that the group and technique exist and are current;
- canonical names and identifiers;
- an active group → technique relationship;
- declared tactics;
- non-empty evidence;
- status `validated`;
- ten consecutive steps and their phases;
- mandatory human review.

## Required sequence for each TTP

Each technique must present exactly this sequence:

1. Context.
2. Preconditions.
3. Observed procedure.
4. Evidence.
5. Telemetry.
6. Detection.
7. Prevention and mitigation.
8. Safe validation.
9. Containment, rollback, and recovery.
10. Outcome and residual risk.

Unknown fields are recorded as `not determined`; they are never filled with silent assumptions.

## Interpretation

- **Validated group object:** MITRE maintains that object in the collection consulted.
- **Validated relationship:** the bundle contains a current `uses` relationship between the group and technique.
- **Validated incident TTP:** the case evidence also supports the behavior.
- **Validated attribution:** an identifiable primary source attributes the activity; it remains a claim of that source.
- **Validated coverage:** a rule or control was tested against appropriate real or synthetic telemetry; an ATT&CK label alone is insufficient.

## Limits

Automatic downloading of repositories, malware, or proof-of-concept code is not permitted. Internal evidence is not sent to external services. ATT&CK collections change and must be dated. A technique associated with a group does not demonstrate use in a specific incident. Emulation requires an isolated laboratory or specific authorization.
