[English](SCAN-REQUEST-PROCEDURE.md) | [Español](SCAN-REQUEST-PROCEDURE.es.md)

# Coordinated Execution Procedure

**Classification:** Public. This procedure does not grant authorization over assets.

## Channel and execution

The user chooses WSL or HexStrike for a request executed through those channels; if unspecified, the agent asks. Informational queries or document preparation do not require choosing a channel. The agent may execute the requested tool using the capabilities available to the host, without requiring a person to type the command. There is no documentary allowlist limiting tool names. WSL, MCP, or executable availability does not guarantee permissions or compatibility.

Actions and targets must be authorized by their responsible parties. The user installs external DFIR tools and provides their paths; the agent may install Vagrant and VirtualBox for laboratories after confirmation. The workspace profile determines friction: `Lab` allows automatic execution of authorized changes, installations, and deletions inside an isolated, authorized, reversible laboratory; `fast-triage` remains local and passive; `Production` batches operations and requires validations and approvals. General approval to use agents does not grant rights over third-party systems; organizational rules and host denials remain in effect. Do not change channels to bypass a denial. Do not modify firewalls to facilitate a scan.

## User guidance

The agent first explains whether the request requires only public information, server-local evidence, or traffic to the target, and what each option can demonstrate. If it lacks server evidence, it asks the responsible party to provide only what is necessary; it does not present statements as its own verification. For an active action, it explains the proposed action, target, method, and limits before requesting the next missing datum or decision.

The agent reuses applicable authorization and already provided data. If permission is missing or a contradiction exists, it identifies the concrete condition and who must resolve it. It may accept an explicit chat approval from someone who declares authority to authorize, attributing the statement without claiming identity authentication. It does not require email, records, images, or other attachments unless the organization or responsible person requires them. An email reference, valid record, or file with approved fields does not by itself authenticate approval or prove scope, non-revoked validity, or host permissions.

An applicable `manual-only` record does not authorize agent execution until a later explicit responsible-person decision authorizes the agent and resolves the restriction. Its `synthetic_only` field must be interpreted with the approved data-handling restrictions; it is neither changed nor assumed exempt. A responsible-person clarification must cover the method, target, and conditions intended for execution; verify its relationship to the applicable record before proceeding. Do not bypass restrictions by changing channels or records.

For example, one authorized `HEAD` request to an authorized path observes the response for that method, source, and moment: it is network activity, and a `403` response alone does not confirm that a vulnerability is fixed. Limits, redirects, retries, stopping, and evidence retention must be authorized; the method does not guarantee absence of effects.

## Reusable record

The agent guides the user to select a working folder and executes `scripts\Initialize-LotoWorkspace.ps1 -Workspace $selectedPath -Language $language`, with an absolute path and language `es` or `en`. The project saves the path and language in `.loto-local\workspace.json`; the space contains `plantillas`, `autorizaciones`, `resultados`, `inventario` for `es`, or `templates`, `authorizations`, `results`, `inventory` for `en`. Earlier configurations without language use `es`. Copied templates and fictional examples do not replace existing authorizations. Files are not overwritten. Inside the project, select `.loto-local` or a subfolder; an external folder is also accepted.

The fictional DOCX example is saved in the authorizations folder, separate from forms. Authorization approvals and records remain there. Unless the user directs otherwise, reports, execution logs, outputs, sanitized evidence, and hashes are saved together in the case results folder, with subfolders as needed. The case references relevant authorizations without unnecessarily duplicating them. Do not move or delete prior evidence or records without explicit instruction; if evidence must be copied, preserve provenance and verify hashes.

The `execution-authorization.json` record is required to execute through Loto, in addition to authorization applicable to the target and action. The agent creates it in the authorizations folder from [`execution-authorization.template.json`](./execution-authorization.template.json), filling `owner`, `approval_reference`, `valid_from`, and `valid_until` with time zone, and `channels` with `wsl`, `hexstrike`, or both. Only after explicit responsible-person approval and confirmation of the change may it write `enabled: true`. Approval may be received in chat if applicable policy permits; record a locatable local reference or confirmation attributed to the declared responsible person and its date/time with zone. Do not save secrets in it or present the reference as identity authentication. The template is delivered disabled. If an applicable authorization already exists, the agent consults and references it without copying it or claiming that the record verifies its content.

### Guided preparation of JSON and YAML

When the user requests both files, the agent prepares them in the configured authorizations folder; it does not transfer manual editing to the user. JSON is the record required for Loto execution; YAML is optional unless the organization requires it or the user requests it. Neither replaces approval of the target.

1. Reuse the target, purpose, responsible person, and window already provided; ask only for the next missing datum. A contact person is not necessarily an approver, and a contact email address is not approval.
2. Create `execution-authorization.json` with `enabled: false`; leave unconfirmed data empty and `channels: []` if no channel is selected. Record a real reference to the explicit approval, including an attributed chat confirmation with declared responsible person and date/time, without secrets. Date and time must include zone and seconds; for COT, use `-05:00`. `valid_until` is exclusive in the validator.
3. If requested, create `scan-request.yaml` from the template with the exact path and known data; retain the draft and restrictions and record pending items for human review. Do not invent actions, limits, signatures, approver, or exclusions. `manual-only` and `synthetic_only: true` do not authorize agent execution or handling of real data.
4. If existing drafts are present, report proposed changes and update them with confirmation; a separate draft may also be offered. Do not alter an existing approval or scope without explicit responsible-person decision and confirmation of the modification. Validate JSON and YAML structure with available tools; `Test-Governance.ps1` reviews the package template, not the user's YAML.
5. Report paths, incorporated content, and missing items. If a channel exists, run the JSON validator and explain that a disabled or incomplete draft fails. After applicable explicit approval, including by chat when appropriate, and confirmation of changes, the agent may enable the record. If the responsible person authorizes agent execution, record `status: "approved"`, `approver.decision: "approved"`, approval date/time, and `execution_mode: "agent-authorized"` in YAML; `completed` applies only to activity actually finished. Do not declare complete signatures if they are not present. Check window and restrictions before execution; no document preparation sends traffic.

Before executing through Loto, the agent verifies the record, with `$authorizationPath` corresponding to the configured workspace language:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-ExecutionAuthorization.ps1 -Path (Join-Path $authorizationPath 'execution-authorization.json') -Channel wsl
```

For HexStrike use `-Channel hexstrike`. If the record is missing, invalid, disabled, expired, or does not include the channel, report the reason and do not execute. An already existing applicable authorization may be referenced without duplicating the document. `record_valid` does not authenticate the approver or verify signatures, revocation, host permissions, or authorization of a target. Those facts are the responsibility of the user and applicable institutional mechanisms.

## Operation

- Consult [`execution-coordination`](../.github/skills/execution-coordination/SKILL.md) and the skill for the selected channel.
- Identify the tool and version, source, target, and request scope. Follow limits and conditions appropriate to the authorization.
- WSL executes via `wsl.exe --exec` and host permissions. HexStrike uses the MCP tools actually available; do not assume every command has a wrapper.
- Report failures and results without logging secrets; preserve relevant evidence in the configured workspace unless the user directs otherwise. Do not report success if execution did not occur.
- DOCX documents and `scan-request.template.yml` are optional unless the organization requires them. Their `manual-only` mode affects only a request using that template, not the preceding coordinated workflow.

Earlier observability profiles and their template are not the common execution record and are not activated automatically. The agent must neither replace nor invent authorizations.
