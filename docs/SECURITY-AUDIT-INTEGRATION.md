[English](SECURITY-AUDIT-INTEGRATION.md) | [Español](SECURITY-AUDIT-INTEGRATION.es.md)

# Integration Assessment: Cloudflare `security-audit-skill`

**Distribution classification:** Public  
**Decision:** Compatible as a methodology reference; third-party code is neither incorporated nor executed.

## Sources reviewed

- [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill), reviewed at commit [`c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`](https://github.com/cloudflare/security-audit-skill/commit/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8).
- The skill [`README`](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/README.md), `security-audit` instructions, [`findings schema`](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/skills/security-audit/report-schema.json), coverage-ledger validator, and [MIT license](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/LICENSE).
- Cloudflare architecture article: [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness/), published June 18, 2026.

The review was static: public metadata, documentation, schema, license, and validation sources for the identified commit were consulted. External code was not cloned or executed, the skill was not installed, and no target was audited.

The repository includes tests for its validators, but they were not run locally. GitHub Actions shows an active CodeQL workflow and a successful result for the reviewed commit in [run 46115527656](https://github.com/cloudflare/security-audit-skill/actions/runs/46115527656). No test workflow was found for those validators; the CodeQL result does not mean its tests passed.

## Comparison

| Aspect | Loto Cybersecurity Agent | Cloudflare `security-audit-skill` |
|---|---|---|
| Focus | Blue, Red, Purple, AppSec, DFIR, and network profiles; governance, authorization, records, and defensive processes. | Code audit for a repository: reconnaissance, coverage, hunting, independent validation, and structured reports. |
| Status | Package oriented to VS Code/Copilot with templates, local scripts, and human gates; it does not initiate active scans. | Coding-agent skill that coordinates agents and produces a coverage ledger and finding logs with differentiated statuses. |
| Validation | Local PowerShell, JSON/templates, and procedures with human review. | Dependency-free Node.js validators for the findings schema and ledger, plus independent verification of candidates. |
| Execution | Package installation and validation do not require Node.js or execute target code. | Builds, tests, processes, and target fixtures require an OS-enforced sandbox, no external network, a sanitized environment, and resource/write limits. |
| Scale | Profile orchestration for cybersecurity tasks and documentary processes. | The skill focuses on one repository; the article's harness adds persistence, resumption, queues, deduplication, and cross-repository traceability. |

They are complementary, not equivalent: Cloudflare offers depth in code auditing and findings verification; Loto also covers response, operational governance, documentation, and specialized profiles.

## Integration decision

It is not advisable to copy the entire repository into the base package at this time:

1. It would add a Node.js dependency and a coding-agent workflow with subagents, conflicting with the current goal of a self-contained Windows PowerShell 5.1 installation.
2. Target code must not be executed without the strict sandbox required by the skill. `loto sandbox run` provides bounded offline Docker execution, but it does not meet or certify the skill's complete per-agent boundary, sanitized-environment, and write-isolation requirements.
3. Policies and scope differ: the skill is designed to find code defects; Loto maintains approval, classification, and limits for organization-environment activities.
4. The repository is MIT licensed and Loto's original material is Apache-2.0 licensed. A combined distribution must retain applicable notices and licenses separately; MIT permits reuse under its terms but does not transfer ownership.

Useful integration at present is to adopt ideas, not import the implementation: explicit coverage, `confirmed` / `needs_validation` / `rejected` states, traceable evidence, deterministic schema checks, and an independent verifier. Loto already requires human review and evidence, but it does not claim that these controls convert an analysis into a comprehensive audit.

## Is a harness needed?

Not for current use. The article recommends starting with a skill and adding a harness when lack of persistence, resumption, coverage tracking, or cross-repository analysis becomes a demonstrated problem. Loto does not yet run recurring autonomous audits or maintain a fleet of repositories requiring that infrastructure.

Reconsider it only if repeatable source-code audits with durable state and sufficient volume are requested. Before running a future proof of concept, at minimum the following would be required:

- verified OS-enforced sandbox, disabled network, limited resources, sanitized environment, and write isolation per agent;
- persistent ledger with stable identifiers, commit provenance, budget limits, and recoverable execution states;
- deterministic validator separate from the agent proposing findings, and independent verification of each confirmed finding;
- separation of confirmed, pending, and refuted findings, plus human review and approval;
- privacy, licensing, retention, and audit-database security review.

The recommendation is to keep the link as a methodological reference and reassess integration if that need emerges. No Cloudflare content is included in this package.
