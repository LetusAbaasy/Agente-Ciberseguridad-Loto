[English](ACTIVE-SCAN-CONTROLS.md) | [Español](ACTIVE-SCAN-CONTROLS.es.md)

# Active Testing Controls

**Distribution classification:** Public

The [`SCAN-REQUEST-PROCEDURE.md`](./SCAN-REQUEST-PROCEDURE.md) workflow allows the agent to execute tools through the selected channel; it does not require manual execution and does not establish a documentary allowlist of tools.

Before acting, verify the authorization applicable to the target, the reusable record, and host permissions. Follow the authorization's conditions and limits; request explicit confirmation before configuration changes, installations, or deletions. The user installs external DFIR tools and provides their paths; Vagrant and VirtualBox may be installed for laboratories with confirmation. Do not disable or modify firewalls to facilitate the activity. Do not bypass denials by changing channels.

The record validator checks only its structure and declared validity. It does not establish a signature, identity, revocation, scope, or ownership of the target.
