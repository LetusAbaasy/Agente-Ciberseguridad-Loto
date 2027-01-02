# Agente Ciberseguridad Loto

[English](README.md) | **Español**

<p align="center">
  <strong>Agentes especializados de ciberseguridad para VS Code: GitHub Copilot y Cline</strong><br>
  Flujos locales, basados en evidencia y con revisión humana.
</p>

<p align="center">
  <strong>14 agentes</strong> · <strong>843 habilidades</strong> · <strong>Python 3.10+ (multiplataforma, stdlib)</strong> · <strong>Apache-2.0 para material original</strong>
</p>

Agente Ciberseguridad Loto es un paquete autocontenido para AppSec, SOC, DFIR, seguridad de red, GRC/auditoría, CTI, CloudSec/DevSecOps, seguridad de IA, ingeniería de detección, análisis de malware y ejercicios Red/Purple Team. `.github/agents`, `.github/skills` y `.github/hooks` son la fuente canónica; `.clinerules` es el espejo generado para Cline mediante `loto editors sync --editor cline`.

El proyecto prioriza el análisis local y la evidencia trazable. Sus instrucciones no acreditan autorización, no sustituyen a los responsables humanos y no ejecutan escaneos por sí solas. El inventario canónico de agentes y habilidades está en [PROJECT-INVENTORY.json](docs/PROJECT-INVENTORY.json); se regenera con `scripts\New-ProjectInventory.ps1`.

**Proyecto público:** esta copia conserva únicamente material original del proyecto y referencias locales con procedencia revisable. Los índices JSON/OCR pueden contener datos derivados o históricos; revise su clasificación y licencia antes de distribuirlos. Apache-2.0 no cubre material de terceros no incorporado al árbol.

## Inicio rápido

### Requisitos

- Visual Studio Code con GitHub Copilot Chat o Cline configurado para usar el workspace.
- Python 3.10+ para la CLI multiplataforma `loto` (Linux, macOS y Windows); el análisis XML usa `defusedxml`.
- Windows PowerShell 5.1 solo para los scripts heredados de compatibilidad en Windows (opcional).

### CLI multiplataforma

Instale con `pipx` o `uv` cuando esté publicado; durante el desarrollo use `python -m pip install -e .`. La CLI trabaja sobre archivos locales y no ejecuta escaneos ni consultas externas por sí sola:

```powershell
loto doctor
loto profile fast-triage
loto init --profile fast-triage --output assessment.json
loto quick .\resultado.json --profile fast-triage --output .\loto-resultados
loto graph .\loto-resultados\assessment.json --output .\loto-resultados\graficos
loto rule generate sigma --title "Regla candidata" --output .\loto-resultados\reglas\candidata.yml
loto rule validate sigma .\loto-resultados\reglas\candidata.yml
loto mcp list
loto mcp show virustotal
loto mcp request virustotal --indicator CVE-2026-1234 --retention 7d --audit-output .\loto-local\mcp-requests.jsonl
loto mcp cache --cache-action status
loto export .\loto-resultados\assessment.json --format dashboard --output .\loto-resultados\dashboard-dual.html
loto export .\loto-resultados\assessment.json --format pdf --graph .\loto-resultados\graficos\graph.mmd --output .\loto-resultados\informe.pdf
loto export .\loto-resultados\assessment.json --format docx --output .\loto-resultados\informe.docx
loto editors check --root .
loto editors sync --root . --editor cursor --editor claude --editor windsurf --editor cline
loto install --source . --workspace .\workspace-destino --profile Production --dry-run --all-editors
loto intel status
loto intel index-inventory .loto-local\inventario --encrypt
loto intel search-inventory "CVE-2026-1234"
loto intel ingest kev .\kev.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventario\biblioteca --dry-run
loto intel lookup "CVE-2026-1234"
loto intel enrich .\assessment.json --db .loto-local\intel\loto-intel.sqlite --output .\assessment-enriquecido.json
loto ssvc .\assessment-enriquecido.json --policy .\docs\ssvc-policy.example.yaml --output .\assessment-priorizado.json
loto quick .\resultado.json --intel-db .loto-local\intel\loto-intel.sqlite --ssvc-policy .\docs\ssvc-policy.example.yaml --output .\loto-resultados
loto handoff write .\handoff.json --case-id CASO-001 --input .\payload.json --encrypt
loto sbom --root . --output .\loto-local\sbom.json
loto release-check --root . --output .\loto-local\release-check.json
loto report .\loto-resultados\assessment.json --output .\loto-resultados\informe.md
loto privacy explain
loto privacy hook --host cline --event preToolUse --input .\evento.json
```

La carpeta `intel` y la base `loto-intel.sqlite` se crean de forma diferida al ejecutar una operación de escritura de `loto intel`; no forman parte de la creación inicial del workspace. Su ubicación respeta el workspace configurado.

La solicitud MCP queda en `approval-required` o `secure-channel-required` si el host no proporciona un canal seguro. Por defecto, `loto mcp request` no se conecta: registra destino, clasificación, minimización, retención y resultado para que el host autorizado decida la ejecución. Cuando se habilita explícitamente (`--execute` o `execute_request()` con `TransportPolicy(enabled=True)`), el adaptador de transporte exige HTTPS, allowlist estricta de destinos, bloqueo de hosts privados (salvo `--allow-private`), limitación de tasa por destino, backoff exponencial (`Retry-After`) y caché TTL (`IndicatorCache`). El hook solo cubre URLs cuando el host lo ejecuta; no intercepta shell, procesos, otros MCP ni herramientas sin URL.

Las solicitudes externas preparadas por la CLI pueden exigir una aprobación vinculada a identidad, caso, alcance, destino y expiración. Para reducir fricción, una aprobación puede reutilizarse dentro de esos límites usando un alcance explícito como `{"indicator": "*", "purpose": "vulnerability lookup"}`; no habilita otros destinos, casos, propósitos ni acciones. El agente debe actuar automáticamente dentro de ese límite y volver a pedir aprobación solo cuando cambie el riesgo o falte un dato obligatorio. Los conectores (`virustotal`, `shodan`, `github-advisories`, `wazuh`, `abuseipdb`, `misp`, `otx`, `urlhaus` y `malwarebazaar`) aplican una allowlist de destinos y permanecen deshabilitados por defecto (`enabled: False`), con consulta opcional de API key mediante `--api-key-env` y una caché local opcional con TTL (`--cache`, `--cache-ttl`, `--no-cache` y `loto mcp cache`). La auditoría JSONL usa hashes encadenados y permite verificación y purga por retención; esto aporta evidencia de alteración, pero no sustituye controles de acceso ni una firma externa.

El contrato `assessment-1.1` (retrocompatible con las extensiones `1.2` y `2.0` de triage y orígenes en `src/loto/data/assessment.schema.json`) y su compatibilidad están publicados en [.github/skills/defensive-validation/schemas](.github/skills/defensive-validation/schemas). Las versiones antiguas compatibles deben migrarse explícitamente. CI ejecuta lint, comprobación estricta global de tipos (`mypy --strict` sobre `src/loto`), cobertura y auditoría de dependencias; los releases generan SBOM y attestations verificables mediante GitHub Actions.

`loto validate` aplica formalmente el esquema `assessment 1.1` y devuelve errores estructurados. `loto seal` genera un manifiesto de integridad local y `loto verify` detecta cambios; el manifiesto no cifra ni sustituye un respaldo. `loto provenance <archivo>` registra origen, licencia, versión, tamaño y SHA-256, pero deja la redistribución pendiente de revisión humana. `loto import` y `loto quick` aceptan JSON/SARIF, CSV, Nmap XML y formatos JSON de herramientas como Nuclei, Burp, ZAP, Wazuh, BloodHound, Gitleaks, Checkov y Trivy; redactan secretos conocidos y no realizan conexiones de red. `loto intel` almacena el índice del inventario local y catálogos offline (KEV, EPSS, NVD, OSV y MITRE ATT&CK STIX 2.1) en SQLite + FTS5 (en `intel\loto-intel.sqlite` dentro del workspace configurado; `.loto-local\intel\loto-intel.sqlite` cuando el workspace es `.loto-local`); `loto handoff` gestiona traspasos de caso (esquema 1.0, revisiones, retención y purga confirmada). Ambos admiten cifrado autenticado opcional en reposo (`LOTOENC1`) mediante `--encrypt` y la variable de entorno `LOTO_ENCRYPTION_KEY` (o `--passphrase-env`). `loto library update` no se ejecuta automáticamente: requiere fuente, destino y aprobación explícitos. `loto editors sync` gestiona de forma unificada Cursor, Claude, Windsurf y `.clinerules` (Cline).

### Flujo rápido sin fricción

Cada comando es local por defecto, no sobrescribe salidas y devuelve JSON con el siguiente paso sugerido. Para iniciar un caso reproducible y continuar sin memorizar rutas:

```powershell
loto doctor
loto case init .\caso-001 --case-id CASO-001 --profile fast-triage
loto case inspect .\caso-001
loto validate .\caso-001\assessment.json
loto case verify .\caso-001
loto parsers list
loto mcp list
loto mcp serve --root .
loto mcp request virustotal --indicator CVE-2026-1234 --audit-output .\caso-001\audit\external.jsonl
```

`loto mcp serve --root <dir>` expone un servidor MCP ligero, local y de solo lectura JSON-RPC 2.0 por `stdio` o transporte opcional Streamable HTTP (`--transport http --host 127.0.0.1 --port 8765`, healthcheck en `/healthz`; contenedor reproducible no-root en `Dockerfile` y `docker-compose.yml`). Registrado en `.vscode/mcp.json`, `.mcp.json` y `docs/mcp.example.json`, expone **13 herramientas offline de solo lectura** (`loto_validate`, `loto_import`, `loto_intel_lookup`, `loto_intel_enrich`, `loto_rule_validate`, `loto_graph`, `loto_case_inspect`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview` y `loto_trends`), **Resources** (`loto://case/<archivo>`) y **Prompts** (`triage_executive`, `audit_vex_review`, `detection_engineering`). Además, se ofrece una TUI interactiva opcional con `agente-loto[tui]` (`src/loto/tui.py`). Los 9 conectores externos permanecen en `enabled: False` por defecto; la ejecución opt-in controlada desde CLI requiere `--execute` (con `--approved`, `--secure-channel` y opcionalmente `--allow-destination`, `--allow-private`, `--rate-limit`, `--max-retries`, `--timeout` y `--api-key-env`), aplicando allowlist estricta, limitación de tasa, backoff exponencial (`Retry-After`) y caché TTL (`IndicatorCache`).

`loto case init` crea automáticamente la estructura de carpetas y el manifiesto inicial. `loto case verify` detecta cambios; `loto parsers list` muestra formatos soportados, límites y garantías de no red/no ejecución; `loto mcp request` solo prepara o bloquea una solicitud salvo que se indique explícitamente `--execute`. La aprobación, la clasificación, la minimización, el destino visible, el canal seguro y la revisión humana siguen siendo obligatorios. El hook del host no ofrece interceptación global.

### Docker (contenedor MCP HTTP)

Ejecute el servidor MCP HTTP local y de solo lectura en un contenedor reproducible y sin privilegios (`Dockerfile`, `docker-compose.yml`, `.dockerignore`). Corre como usuario no-root `loto` (UID/GID `10001`), con sistema de archivos raíz de solo lectura, `tmpfs` `/tmp` (`noexec,nosuid,size=64m`), `cap_drop: [ALL]`, `no-new-privileges:true`, `/data` montado en solo lectura y healthcheck automático contra `/healthz` en el puerto `8765`.

```powershell
docker compose build
docker compose up -d
docker compose ps
# Verificar /healthz en 127.0.0.1:8765 (esperado: status = ok, server = loto-mcp, version = 1.2.0)
docker compose down
```

Si PowerShell en Windows no reconoce `docker`, agregue `C:\Program Files\Docker\Docker\resources\bin` al `PATH` (o ejecute los comandos desde WSL).

### Extras opcionales, esquema y arquitectura modular

- **TUI interactiva (`agente-loto[tui]`):** `pip install -e ".[tui]"` instala Textual para `src/loto/tui.py`, permitiendo explorar hallazgos, aplicar overrides SSVC/VEX, guardar cambios y lanzar resúmenes locales (`loto llm summarize`).
- **Exportación PDF Unicode (`agente-loto[pdf-unicode]`):** `pip install -e ".[pdf-unicode]"` añade WeasyPrint para `loto export --format pdf-unicode` (`src/loto/exporters/pdf_unicode.py`). Sin WeasyPrint, genera de forma segura un archivo imprimible UTF-8 `*.print.html` sin descargas de red.
- **PDF Unicode y UML:** `loto export --format pdf-unicode` genera una salida PDF nativa sin dependencias y adjunta el informe UTF-8 completo cuando WeasyPrint no está disponible. `loto graph <assessment> --format plantuml` exporta un modelo UML formal de componentes; `--format plantuml-sequence` exporta una vista de secuencia.
- **Esquema `1.1` / `1.2` / `2.0`:** `src/loto/data/assessment.schema.json` mantiene retrocompatibilidad con `1.1` y formaliza campos de triage (`ssvc_decision`, `vex_status`, `vex_justification`, `sla_due_date`, `sources` deduplicado) y orígenes modernos (`osv-scanner`, `terraform-plan`, `k8s-audit`, `cloudtrail`, `garak`, `pyrit`).
- **Configuración MCP de referencia:** consulte [docs/mcp.example.json](docs/mcp.example.json) con las 13 herramientas de solo lectura, Resources (`loto://case/<archivo>`), Prompts (`triage_executive`, `audit_vex_review`, `detection_engineering`) y los transportes `stdio` y Streamable HTTP.
- **Manifiesto y verificación de paquete multiplataforma:** `src/loto/manifest.py` (hash SHA-256 normalizado para CRLF y rechazo de symlinks) y `src/loto/package_check.py` portan a Python las verificaciones heredadas de PowerShell. `scripts/Invoke-LotoPython.ps1` ofrece un wrapper delgado para PowerShell 5.1 que delega `doctor`, `validate`, `import`, `install`, `manifest-verify`, `manifest-create` y `package-check`.
- **Backup configurable de evidencia:** `loto backup <source> --output <file> --dry-run --max-bytes 1073741824 --max-files 100000` previsualiza y limita backups de evidencia. La restauración aplica los mismos límites configurables de bytes y archivos.
- **Tendencias agregadas:** `loto trends assessment-a.json assessment-b.json --min-cases 2 --output trends.json` informa tendencias de severidad, estado y CWE sin IDs individuales, identidades ni tracking de activos.
- **Líneas de tiempo DFIR:** `loto timeline events.json events.jsonl --format stix --dedup-window 300 --correlate-window 300 --output timeline.json` exporta líneas de tiempo UTC normalizadas, deduplicadas y correlacionadas.
- **Modelado y colaboración de casos:** `loto case-model init case.json --case-id CASE-001`, `loto case-model entity case.json --type asset --label host-a` y `loto collaborate review-request collaboration.json --primary-reviewer analyst-a --secondary-reviewer analyst-b` soportan relaciones dirigidas, custodia de evidencia, comentarios y revisión por dos personas.
- **Registro de versiones de reglas:** `loto rule register yara rule.yar --registry rules.json --rule-id RULE-1 --version 1.0.0`, `loto rule compare yara --registry rules.json --rule-id RULE-1 --left-version 1.0.0 --right-version 1.0.1` y `loto rule regression yara --registry rules.json --rule-id RULE-1 --version 1.0.1 --fixtures fixtures.json`.
- **Dominios modulares y tipado estricto:** la implementación vive en `src/loto/exporters/`, `src/loto/parsers_domains/`, `src/loto/intel_domains/` y `src/loto/cli_domains/`, manteniendo en raíz fachadas de re-exportación retrocompatibles (`exports.py`, `import_parsers.py`, `intel.py`, `cli.py`). `pyproject.toml` exige `mypy` `strict = true` global sobre `src/loto` (sin `disable_error_code`).
- **Calidad y verificación:** ejecute localmente el chequeo de tipos y la suite de pruebas (incluye fuzzing/property tests en `tests/test_fuzz_parsers_sigma.py`, benchmarks en `tests/test_benchmarks.py` y pruebas de manifiesto/TUI/esquema en `tests/test_manifest_and_tui.py`):

```powershell
python -m mypy src/loto
$env:PYTHONPATH = "src"; python -m unittest discover -s tests -v
```

### Usar agentes con Copilot o Cline

Abra directamente este proyecto como workspace en VS Code. Copilot usa `.github`; Cline usa el espejo `.clinerules`. No edite ambas copias: actualice `.github` y regenere el espejo cuando cambien agentes, habilidades o hooks:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
```

`.github` es la fuente canónica de agentes, habilidades y hooks; `.clinerules` es el espejo generado para Cline. `hooks/TaskResume.ps1` recupera únicamente un handoff local cuando Cline proporciona explícitamente el workspace y el caso; no busca archivos ni realiza consultas externas. La configuración de proveedores y modelos se realiza localmente en Cline/LM Studio; no guarde tokens ni preferencias locales en el repositorio. El propietario del proyecto reporta una prueba manual satisfactoria con Cline, LM Studio, Hugging Face y Nemotron 3 Nano 4B; no se proporcionaron versiones, cuantización ni parámetros.

### Instalación opcional en otro workspace (multiplataforma)

Desde la raíz del paquete, ejecute primero una vista previa (`--dry-run`) y luego la instalación en un workspace existente (Linux, macOS o Windows, sin requerir PowerShell 5.1):

```bash
python -m loto install --source . --workspace ./workspace-seguridad --profile Lab --dry-run --all-editors
python -m loto install --source . --workspace ./workspace-seguridad --profile Lab --all-editors
```

Como compatibilidad heredada en Windows PowerShell 5.1, siguen disponibles `scripts\Install-AgenteCiberseguridadLoto.ps1` y `scripts\Initialize-LotoWorkspace.ps1`.

El instalador coloca los perfiles en `.github` y una copia autocontenida del paquete en `.github/loto`; no copia archivos a la raíz del workspace. Abra ese workspace en VS Code y seleccione **Agente Ciberseguridad Loto** o uno de los perfiles especializados. La copia contiene material privado y requiere espacio adicional; revise derechos antes de publicarla. Para reversa y uso del compendio local, consulte [docs/INSTALL.es.md](docs/INSTALL.es.md).

### Probar una solicitud

Describa el objetivo y el contexto disponible en Copilot Chat o Cline. Por ejemplo:

- “Revisa este resultado SARIF y separa los hallazgos confirmados de los pendientes.”
- “Ayúdame a priorizar esta alerta SOC con la evidencia que adjunto.”
- “Mapea estos controles a NIST CSF 2.0, ISO/IEC 27001:2022 y PCI DSS 4.0.1 con la evidencia que adjunto.”
- “¿Cómo se usa Nmap?” — consulta educativa; no debe crear hallazgos artificiales.

Cuando una tarea de seguridad produzca observaciones, los perfiles siguen el flujo común de validación y generación de informes. El host debe permitir crear archivos y ejecutar la CLI Python `loto` (o PowerShell en Windows) para producir el paquete; si no, el agente debe indicarlo y no afirmar que generó los informes.

La suite comprueba que los perfiles enlacen al procedimiento común y que el espejo de Cline coincida con la fuente canónica. Esas comprobaciones estructurales no prueban que cada host cargue los perfiles ni sustituyen sus permisos y controles.

### Guía paso a paso

Indique lo que desea hacer; el agente explica el siguiente paso y pregunta únicamente por la información que falte. Una consulta pública, revisar evidencia del servidor y enviar tráfico a un activo son actividades distintas: el agente debe indicar qué hará y qué puede concluir sin afirmar acceso o pruebas que no realizó.

Para ejecutar una acción mediante Loto, use la autorización aplicable, el registro común `execution-authorization.json` y el canal WSL o HexStrike elegido. Si falta una condición o hay una contradicción, el agente debe señalarla y ayudar a preparar la aclaración para el responsable. El YAML y las actas son opcionales salvo que los exija la organización o la tarea; el registro validado no autentica por sí solo la aprobación ni autoriza objetivos. Consulte [docs/PLANTILLAS.es.md](docs/PLANTILLAS.es.md) y [governance/SCAN-REQUEST-PROCEDURE.es.md](governance/SCAN-REQUEST-PROCEDURE.es.md).

### Inventario local

Guarde en `inventario` del espacio de trabajo archivos útiles para sus consultas: avisos CVE, correos, imágenes, textos o exportaciones de CMDB. Para espacios en inglés la carpeta se llama `inventory`. Los agentes pueden consultar localmente los archivos pertinentes cuando la tarea lo requiera, sin ejecutar su contenido ni enviarlo fuera; la lectura depende de los formatos y herramientas disponibles. Si un archivo no puede interpretarse, el agente debe indicarlo y puede solicitar una versión legible.

El inventario no verifica ni indexa automáticamente los archivos, no acredita autorizaciones y no cifra ni controla permisos. El usuario decide qué guardar y cómo protegerlo; evite secretos y datos innecesarios. Los archivos de un espacio existente se conservan al crear esta carpeta.

### Biblioteca de Conocimiento

El agente puede actualizar una biblioteca local de catálogos públicos de conocimiento, como CISA KEV, EPSS y NVD. Usa `.loto-local\inventario\biblioteca` en espacios en español y `.loto-local\inventory\library` en espacios en inglés. Puede pedirlo así: **“Actualiza la Biblioteca de Conocimiento usando las fuentes públicas configuradas y conserva el historial de la solicitud.”**

Antes de consultar Internet, el agente revisa `historial-chats` o `chat-history`, reutiliza las fuentes, el destino, el alcance y las restricciones ya preparados, y solicita únicamente la aprobación o los datos que falten. El historial reduce preguntas repetidas, pero no sustituye una aprobación vigente ni autoriza nuevas fuentes, destinos o recurrencia. Las actualizaciones crean instantáneas locales con manifiesto y hashes; la purga comienza en modo simulación y requiere aprobación explícita para borrar. Consulte [docs/KNOWLEDGE-LIBRARY-OPERATIONS.es.md](docs/KNOWLEDGE-LIBRARY-OPERATIONS.es.md) o la [guía en inglés](docs/KNOWLEDGE-LIBRARY-OPERATIONS.md) para rutas, fuentes exactas, comandos, retención, recuperación y validación.

## Perfiles especializados y capacidades

| Perfil (`.github/agents/`) | Enfoque principal | Habilidades clave y marcos |
|---|---|---|
| `agente-ciberseguridad-loto.agent.md` | Coordinación universal, gestión de vulnerabilidades, hardening, cumplimiento y respuesta | `agent-orchestration`, `execution-coordination`, `defensive-validation`, `vulnerability-intelligence`; CVE/CWE/OWASP/CAPEC, CVSS v3.1/v4.0, EPSS, CISA KEV, SSVC, PoC frente a explotación observada, NIST CSF 2.0, ISO/IEC 27001:2022 y 27002, CIS v8, MITRE ATT&CK y D3FEND |
| `appsec.agent.md` | Código, aplicaciones, APIs, modelado de amenazas, OWASP ZAP y Burp Suite | `api-security-assessment`, `offensive-reconnaissance`, `hexstrike-operations`; OWASP Top 10/ASVS/API Security, CWE y CAPEC |
| `blue-team.agent.md` | SOC, triage, threat hunting, SIEM/EDR, hardening y respuesta defensiva | `soc-incident-triage`, `safe-threat-deobfuscation`, `soc-specialist-committee`, `detection-engineering`; Google SecOps/Chronicle, YARA-L/UDM, Sigma, YARA y ATT&CK |
| `dfir.agent.md` | Preservación de evidencia, cadena de custodia, timelines de memoria/disco y forense | `dfir-evidence`, `safe-threat-deobfuscation`, `malware-analysis`; AXIOM, FTK/FTK Imager, Volatility, Autopsy, KAPE, Velociraptor y Plaso |
| `red-team.agent.md` | Emulación adversaria autorizada y validación controlada en laboratorio | `offensive-reconnaissance`, `adversary-emulation-lab`, `hexstrike-operations`; MITRE ATT&CK y D3FEND |
| `purple-team.agent.md` | Ejercicios conjuntos Red/Blue, cobertura ATT&CK/D3FEND y mejora medible de controles | `adversary-emulation-lab`, `detection-engineering`, `threat-actor-intelligence`; métricas MTTD/MTTC y validación TTP de 10 pasos |
| `network-security.agent.md` | Firewalls, segmentación, DNS/DNSSEC, VPN, perímetro y WiFi | `offensive-reconnaissance`, `cloud-security`, `detection-engineering`; Fortinet, Palo Alto, Cisco y Huawei |
| `grc-auditoria.agent.md` | Gobierno, políticas, matrices de riesgo, cuestionarios y auditorías basadas en evidencia | `compliance-assessment`, `cloud-security`, `vulnerability-intelligence`; ISO/IEC 27001:2022, PCI DSS 4.0.1, NIST CSF 2.0, Ley 1581 de 2012 (Colombia), además de habilidades especializadas para NIST 800-30/RMF, SOC 2 Type 2, GDPR, HIPAA, CMMC Level 2, IEC 62443 y NERC CIP |
| `cti.agent.md` | Actores de amenaza, campañas, APTs y correlación defensiva | `threat-actor-intelligence`, `vulnerability-intelligence`, `safe-threat-deobfuscation`; MITRE ATT&CK STIX 2.1, Diamond Model, Cyber Kill Chain, MISP y OpenCTI |
| `cloudsec-devsecops.agent.md` | Nube (AWS/Azure/GCP), Terraform, Kubernetes, contenedores y CI/CD | `cloud-security`, `defensive-validation`; benchmarks CIS, Trivy, Grype, Checkov y RBAC |
| `ai-security.agent.md` | Aplicaciones LLM, agentes de IA, RAG, tool poisoning y seguridad MCP | `ai-agent-security`, `execution-coordination`, `defensive-validation`; MITRE ATLAS, NIST AI RMF y red-teaming de inyección de prompts |
| `detection-engineering.agent.md` | Reglas de detección, contratos de campos, pruebas sintéticas y cobertura | `detection-engineering`, `defensive-validation`, `threat-actor-intelligence`; Sigma, YARA, YARA-L, KQL, SPL, EQL, Suricata, Snort, WAF y ATT&CK/D3FEND |
| `malware-analysis.agent.md` | Triage estático de malware, extracción de artefactos y desofuscación segura | `malware-analysis`, `safe-threat-deobfuscation`, `dfir-evidence`; Ghidra, YARA y análisis estático de PE/ELF/APK/macros |
| `adversary-emulation-lab.agent.md` | Ejercicios aislados Red/Purple Team en laboratorio y validación segura de controles | `adversary-emulation-lab`, `vagrant-lab`, `threat-actor-intelligence`; Atomic Red Team, snapshots y emulación inerte |

### Estándares, marcos y métricas de riesgo soportadas

- **Identificadores de vulnerabilidad y riesgo:** `CVE`, `CWE`, `OWASP` (Top 10, ASVS, API Security) y `CAPEC` estructurados por hallazgo en `assessment 1.1`.
- **Puntuación y priorización:** `CVSS v3.1` (calculado desde vectores base completos), `CVSS v4.0` (calculado localmente desde vectores completos mediante tabla MacroVector en `src/loto/cvss4.py` o importado desde la fuente), `FIRST EPSS`, `CISA KEV` (incluido ajuste de `due_date`) y `SSVC` declarativo (`Act`, `Attend`, `Track*`, `Track`) con políticas SLA en YAML/JSON (`loto ssvc`, `docs/ssvc-policy.example.yaml`).
- **Inteligencia de exploits y PoC:** distingue explícitamente entre *PoC público*, *exploit funcional* y *explotación observada*; nunca descarga ni ejecuta PoCs automáticamente.
- **Marcos de adversarios y defensa:** `MITRE ATT&CK` (validación STIX 2.1 y esquema TTP de 10 pasos), `MITRE D3FEND` (mapeos preventivos/defensivos) y `MITRE ATLAS` + `NIST AI RMF` (para evaluaciones de LLM, agentes y MCP).
- **Gobierno, auditoría y cumplimiento:** `NIST CSF 2.0`, `NIST SP 800-30`, `NIST RMF`, `ISO/IEC 27001:2022`, `ISO/IEC 27002`, `CIS Controls v8`, `PCI DSS 4.0.1`, `Ley 1581 de 2012` (Colombia), además de habilidades especializadas para `SOC 2 Type 2`, `GDPR`, `HIPAA`, `CMMC Level 2`, `IEC 62443` y `NERC CIP`.
- **Nota sobre normas ICONTEC / NTC:** los textos de normas ICONTEC/NTC **no** están precargados ni fijados en este paquete (ni Loto certifica conformidad). `grc-auditoria` puede mapear controles contra **listas de verificación o criterios ICONTEC/NTC aportados por el usuario** como evidencia, sin reproducir textos sujetos a licencia.

El coordinador usa delegación nativa cuando el host la ofrece. Para continuar un caso entre perfiles puede conservar un resumen mínimo protegido sin pedir al usuario que repita el contexto. Seleccionar un perfil no demuestra por sí solo delegación. Consulte [agent-orchestration](.github/skills/agent-orchestration/SKILL.md) y [docs/AGENTS-AND-WORKFLOWS.es.md](docs/AGENTS-AND-WORKFLOWS.es.md).

Para trabajo entre analistas, [docs/COLLABORATION.es.md](docs/COLLABORATION.es.md) separa contenido compartible de evidencia sensible; no instala ni habilita una plataforma compartida.

## Capacidades principales

- **Assessments y reportes:** esquema 1.1 con CVE/CWE, OWASP/CAPEC, CVSS v3.1/v4.0, EPSS, KEV, SSVC, ATT&CK, activos, evidencia, riesgo residual, remediación y gobernanza por hallazgo.
- **Importación local:** assessment 1.1 JSON; JSON con `findings[]`/`indicators[]`; CSV estándar; SARIF; Nmap XML; Nessus `.nessus` XML; Burp XML; alertas Wazuh JSON/JSONL; objetos y relaciones parciales de BloodHound JSON v5/v6; JSON headless de Legion (selección explícita); OpenVAS/GVM XML; OWASP ZAP JSON; Nuclei JSONL; vulnerabilidades Trivy JSON; Gitleaks; Checkov; texto de IoCs; y EML. Los importadores omiten algunos campos y tienen límites de tamaño y cantidad; consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md).
- **Grafo interactivo offline:** `loto graph` genera un Attack Path Graph en SVG offline (sin CDN) que enlaza nodos `asset`, `finding`, `cwe`, `capec` y `attack` con filtros por severidad/KEV/capa/choke-point, centralidad de Brandes y puntos de articulación de Tarjan.
- **Comparación histórica:** compara dos assessments locales sin modificarlos y señala coincidencias candidatas, observaciones nuevas, resultados no observados y ambigüedades. Un resultado ausente no demuestra cierre. Consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md#comparación-histórica-local).
- **Cierre de caso:** inspección heurística de todos los archivos, manifiesto verificado y respaldo cifrado con `age`; requiere Windows y revisión humana, y bloquea formatos no inspeccionables. Consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md#cierre-de-caso-con-respaldo-cifrado).
- **Inteligencia offline:** correlaciona CVE con catálogos locales SQLite + FTS5 (KEV, EPSS, NVD, OSV y MITRE ATT&CK STIX 2.1) sin enviar datos, con ingesta incremental (`added`, `updated`, `unchanged`, `skipped_older`) y `loto intel enrich`. Consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md#consulta-offline-de-copias-kev-epss-y-nvd).
- **Puente WSL:** prepara y ejecuta solicitudes estructuradas aprobadas, captura salidas y hashes y conserva los errores. Incluye un adaptador preparatorio Nmap TCP-connect; el puente se probó con una utilidad sintética sin red, no con escaneos. No aísla procesos ni valida por sí mismo el alcance. HexStrike sigue usando las herramientas MCP del host. Consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md#puente-wsl-estructurado).
- **Codebase Memory y Loto MCP:** documenta la configuración MCP externa, la indexación local, la validación pasiva, las consultas del grafo y sus limitaciones en [la habilidad de Codebase Memory](.github/skills/codebase-memory-operations/SKILL.md). `.vscode/mcp.json` y `.mcp.json` registran el servidor MCP stdio local de solo lectura `loto` (`python -m loto mcp serve`) con 13 herramientas offline (`loto_validate`, `loto_import`, `loto_intel_lookup`, `loto_intel_enrich`, `loto_rule_validate`, `loto_graph`, `loto_case_inspect`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview` y `loto_trends`). Servidores MCP externos como `codebase-memory` y `hexstrike-ai` se configuran únicamente en `.mcp.json` para clientes externos compatibles y no se habilitan en VS Code por defecto.
- **Paquete verificable:** assessment JSON, informe Markdown, PDF, DOCX, dashboard HTML interactivo y manifiesto SHA-256, sujeto a revisión humana.
- **Conocimiento operativo:** búsqueda local de referencias JSON/OCR verificadas aportadas por el usuario, inteligencia de vulnerabilidades y análisis ATT&CK/STIX con limitaciones documentadas.
- **SOC y DFIR:** triage, extracción estática de indicadores, preservación de evidencia y procedimientos trazables.
- **Cloud, Active Directory y cumplimiento:** guías locales para configuración cloud e IaC, exportaciones AD y evaluación de controles; no prueban estado desplegado ni certifican conformidad.
- **Visualización local:** Mermaid y gráficos SVG para diagramas, tendencias, mapas de calor y embudos.
- **Gobernanza de pruebas:** plantillas y gates para alcance, aprobación, límites, parada segura y reversa.
- **Continuidad y privacidad:** resúmenes locales revisados y filtro local de indicadores antes de solicitar aprobación para consultas externas. El filtro no intercepta automáticamente las herramientas del host; la clasificación, minimización, destino visible y aprobación siguen aplicando a cada consulta externa.
- **Diagnóstico e inventario:** reportes locales de espacio en disco, WSL, herramientas y definiciones de perfiles; índice local para documentos de texto compatibles. Los reportes HTML y el índice pueden contener información sensible.

### Garantías y no garantías

| Área | Garantía del paquete | No garantía / límite |
|---|---|---|
| Codificación | Los validadores rechazan UTF-8 inválido, U+FFFD, mojibake y sustituciones de tildes; la documentación española se comprueba junto con su pareja inglesa. | No corrige automáticamente archivos externos ni la codificación de la consola del host. |
| Privacidad | Las consultas preparadas registran clasificación, minimización, indicador y destino; el hook devuelve aprobación pendiente para `web_fetch`. | El hook solo examina `web_fetch` cuando el host lo ejecuta; no intercepta shell, procesos, otros MCP ni otras herramientas. |
| Procedencia | La salida marca la procedencia pública como no verificada cuando no existe evidencia independiente. | La sintaxis de una URL, su dominio o la clasificación declarada no prueban que la fuente sea pública o confiable. |
| Aprobación | Las consultas externas quedan bloqueadas o pendientes hasta la decisión aplicable del host o responsable. | Un registro local, una respuesta del modelo o `permissionDecision` no autentican por sí solos la autoridad, el alcance ni la autorización organizativa. |

### Importar un resultado existente

El importador no ejecuta la herramienta que produjo el archivo. Solo procesa el archivo local indicado. Hay utilidades portables de correlación y dashboard sin paquetes externos:

El importador Python experimental lee exportaciones locales sin PowerShell:

```sh
python3 scripts/loto_assessment_core.py import escaneo.xml --format nmap --output /ruta/privada/assessment.json
```

El archivo de salida debe ser nuevo y estar fuera del paquete público o dentro de `.loto-local`. El importador comprueba el esquema, pero todavía no realiza la validación semántica completa de PowerShell; por ello rechaza assessments existentes como entrada. No genera el informe, PDF ni respaldo cifrado del importador PowerShell. Mantenga privados la entrada y el resultado y revise todos los hallazgos.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-SecurityAssessment.ps1 `
  -InputPath "$env:USERPROFILE\Downloads\salida-nmap.xml" `
  -OutputDirectory "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001" `
  -InputFormat auto `
  -Classification Confidencial
```

La carpeta de salida debe estar vacía y fuera del paquete, o dentro de `.loto-local` si el usuario elige conservar el caso en la copia local del proyecto. El script rechaza otras rutas internas y enlaces; admite archivos CLOUD disponibles localmente. `.loto-local` se excluye del manifiesto del proyecto y del instalador; ignorar archivos en Git no los cifra ni controla sus permisos. Con `-BackupEvidence` se crea una copia cifrada local; no cifra el expediente original ni sustituye un respaldo recuperable fuera del equipo. Consulte [docs/VALIDATION.es.md](docs/VALIDATION.es.md) para formatos, valores calculados y limitaciones.

Para el flujo completo desde el dashboard offline:

```powershell
python scripts\loto_assessment_core.py dashboard assessment.json --output assessment-dashboard.html
python scripts\loto_assessment_core.py diff old.json new.json --output diff-dashboard.html
python scripts\loto_assessment_core.py correlate assessment.json --output assessment-correlated.json
python scripts\loto_assessment_core.py validate-refs assessment.json --output reference-validation.json
python scripts\loto_assessment_core.py remediate assessment.json --output remediation
python scripts\loto_assessment_core.py build-deliverable assessment-actualizado.json
python scripts\loto_assessment_core.py doctor --output .loto-local\env-capabilities.json
```

El dashboard es un único archivo HTML offline: no abre un servidor ni carga recursos de red. Los cambios de estado de revisión se exportan como una descarga JSON nueva y deben validarse antes de distribuirse. `remediate` genera instrucciones declarativas y comandos de re-test revisados por humanos; nunca los ejecuta. `build-deliverable` acepta el JSON descargado del dashboard, regenera el entregable y actualiza el manifiesto mediante las herramientas locales disponibles. `doctor` registra únicamente capacidades locales; no ejecuta escáneres ni consultas externas.

Inicialice un espacio de trabajo con un perfil de gobernanza explícito:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Initialize-LotoWorkspace.ps1 -Workspace "$env:USERPROFILE\security-case" -Profile Lab
```

`Lab` está destinado únicamente a un alcance CTF/laboratorio aislado y declarado: reduce la fricción de autorización interactiva conservando los metadatos de auditoría y no autoriza actividad sobre objetivos externos. `Production` conserva el flujo completo de autorización.

La tarea de VS Code **Loto: synchronize rules and verify manifest** se ejecuta al abrir la carpeta y también puede invocarse manualmente; no se dispara al guardar. Para instalar la plantilla del hook bloqueante en Windows, configure Git para usar `.githooks` y revise la primera ejecución:

```powershell
git config core.hooksPath .githooks
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .githooks\pre-commit.ps1 -Root .
```

En Linux y macOS, el ejecutable `.githooks/pre-commit` utiliza Python 3.10 o posterior:

```sh
git config core.hooksPath .githooks
python3 scripts/loto_cline_sync.py sync --root . --plan
python3 scripts/loto_cline_sync.py sync --root .
python3 scripts/loto_cline_sync.py manifest --mode Create --root .
```

Revise los cambios antes de crear el manifiesto. El hook sincroniza y comprueba el **árbol de trabajo**, no el índice preparado: no prepara archivos ni garantiza que el commit coincida con el manifiesto. Los hooks de Git pueden omitirse.

## Seguridad y límites operativos

- Los importadores son pasivos: no lanzan escáneres, no envían tráfico a objetivos y no consultan reputación externa.
- Cada consulta externa de un indicador requiere confirmación; no envíe informes, evidencia, datos internos, credenciales ni datos personales.
- CVSS v3.1 se calcula cuando existe un vector completo. CVSS v4, EPSS y KEV requieren datos de origen o consulta aprobada; ATT&CK, SSVC, riesgo residual, owner y SLA requieren evidencia y contexto.
- No se interpretan automáticamente PDF/DOCX arbitrarios ni formatos privados. La información faltante debe reportarse como pendiente, con revisión humana.
- El manifiesto SHA-256 detecta cambios en los archivos incluidos; no es firma digital ni cadena de custodia legal.
- Esta copia del paquete es Confidencial por su contenido; los expedientes creados durante su uso pueden tener otra clasificación.

Consulte [docs/LIMITATIONS.es.md](docs/LIMITATIONS.es.md), [governance/GOVERNANCE.es.md](governance/GOVERNANCE.es.md) y [governance/ACTIVE-SCAN-CONTROLS.es.md](governance/ACTIVE-SCAN-CONTROLS.es.md) antes de usarlo con datos sensibles o preparar actividad activa.

## Validación local

Desde la raíz del paquete:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-SecurityAssessment.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoHandoff.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoExternalIndicatorCases.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

Los validadores usan datos sintéticos y funcionan localmente. La validación estructural no demuestra eficacia de detección ni concede autorización. El flujo de CI está definido en [`.github/workflows/validate.yml`](.github/workflows/validate.yml) y ejecuta la CLI portable en Windows, Linux y macOS con Python 3.10, 3.11, 3.12 y 3.13. También valida los scripts con Windows PowerShell 5.1 y PowerShell 7, y construye e instala wheel y sdist en entornos virtuales fuera del repositorio. Para reproducir localmente la parte portable:

```powershell
python -m pip install --no-deps -e .
python -B -m unittest discover -s tests -p 'test_*.py'
python -B -m unittest discover -s scripts -p 'test_loto_*.py'
python -m loto.cli doctor
```

El diagnóstico recuerda las carpetas DFIR autorizadas, incluidas rutas a unidades extraíbles aprobadas; el índice consulta archivos locales y la pasarela prepara consultas públicas. La ruta se conserva en `%LOCALAPPDATA%\AgenteCiberseguridadLoto\diagnostics` con ACL privada; no demuestra que la unidad esté conectada ni protege su contenido. El respaldo portable cifrado con `age` permite verificar y restaurar en una carpeta nueva; requiere una consola interactiva y una contraseña robusta conservada de forma segura. Se verificó una copia real y su restauración con contraseña introducida interactivamente en Windows. Los comandos, limitaciones y el protocolo pendiente del host están en [docs/VALIDATION.es.md](docs/VALIDATION.es.md).

El hook de privacidad de Copilot intenta filtrar solo `web_fetch` cuando el host lo ejecuta; no intercepta procesos, shell, otros MCP ni herramientas diferentes. Para Cline, `.github/hooks/PreToolUse.ps1` (espejado en `.clinerules/hooks/PreToolUse.ps1` con `loto editors sync --editor cline`) y `loto privacy hook --host cline` filtran URLs salientes localmente y bloquean (`cancel: true`) IPs privadas, dominios internos, credenciales, query strings y fragmentos; tampoco interceptan shell ni herramientas sin URL. Antes de cada consulta externa clasifique y minimice datos, muestre el indicador y destino y obtenga la aprobación aplicable; la sintaxis no demuestra procedencia pública.

## Documentación y estructura del proyecto

| Recurso | Propósito |
|---|---|
| [`.github/agents/`](.github/agents/) | Agente principal y trece perfiles especializados |
| [`.github/skills/`](.github/skills/) | 843 habilidades, esquemas, procedimientos y utilidades |
| [`.clinerules/agents/`](.clinerules/agents/) | Espejo generado de agentes para Cline |
| [`.clinerules/skills/`](.clinerules/skills/) | Espejo generado de habilidades para Cline |
| [`governance/`](governance/) | Reglas de gobierno y solicitudes de pruebas activas |
| [`docs/AGENTS-AND-WORKFLOWS.es.md`](docs/AGENTS-AND-WORKFLOWS.es.md) | Agentes, habilidades, servidor MCP, SSVC/SLA, grafo y flujos canónicos |
| [`docs/INSTALL.es.md`](docs/INSTALL.es.md) | Instalación, referencias JSON/OCR locales y reversa |
| [`docs/VALIDATION.es.md`](docs/VALIDATION.es.md) | Validadores, assessments e importación de resultados |
| [`docs/SANDBOX.es.md`](docs/SANDBOX.es.md) | Sandbox offline de comandos Docker y sus límites |
| [`docs/LIMITATIONS.es.md`](docs/LIMITATIONS.es.md) | Límites técnicos y decisiones humanas pendientes |
| [`docs/PLANTILLAS.es.md`](docs/PLANTILLAS.es.md) | Índice de plantillas Word y criterios de uso |
| [`docs/ATTACK-INTELLIGENCE.es.md`](docs/ATTACK-INTELLIGENCE.es.md) | Búsqueda y validación de ATT&CK/STIX |
| [`docs/COLLABORATION.es.md`](docs/COLLABORATION.es.md) | Flujo propuesto para colaboración segura; sin despliegue |
| [`docs/SECURITY-AUDIT-INTEGRATION.es.md`](docs/SECURITY-AUDIT-INTEGRATION.es.md) | Compatibilidad y evaluación del harness |
| [`assessment.json`](assessment.json) | Assessment 1.1 histórico de ejemplo, con corte del 2026-11-20; actualizar y revisar antes de publicar |
| [`MANIFEST.sha256.json`](MANIFEST.sha256.json) | Hashes del paquete, excluyendo el propio manifiesto |

Esta copia conserva referencias JSON/OCR locales y observaciones históricas de Kali. El OCR debe contrastarse con el documento de origen y la sintaxis con la instalación real. Consulte [docs/PUBLICATION.es.md](docs/PUBLICATION.es.md).

Para preguntas sobre herramientas, la habilidad document knowledge puede consultar un segundo índice privado de fichas locales verificadas. La existencia de una ficha o paquete inventariado no garantiza la versión actual ni constituye un manual completo; la sintaxis debe contrastarse con el entorno real. Consulte [docs/INSTALL.es.md](docs/INSTALL.es.md).

De forma opcional, `scripts/Export-WslToolReferences.ps1` inventaría nombres de herramientas y referencias a manuales en una distribución WSL Debian/Kali; requiere Python 3, `man` y `dpkg-query` dentro de esa distribución. No ejecuta las herramientas ni copia manuales. Las dependencias opcionales de WSL no son necesarias para los validadores del paquete.

## Contribuir

Revise [CONTRIBUTING.es.md](CONTRIBUTING.es.md), ejecute las validaciones anteriores y actualice el manifiesto cuando cambie el contenido distribuible. Las contribuciones no deben agregar secretos, evidencia, datos personales ni material de terceros sin licencia y atribución verificables.

## Créditos

- **Autoría:** Sergio Martinez — [@LetusAbaasy](https://github.com/LetusAbaasy).
- **Repositorio:** [Agente-Ciberseguridad-Loto](https://github.com/LetusAbaasy/Agente-Ciberseguridad-Loto).
- **Licencia:** [Apache-2.0](LICENSE) para el material original. Consulte [NOTICE](NOTICE), [CITATION.cff](CITATION.cff) y los [avisos de terceros](docs/THIRD-PARTY-NOTICES.es.md).
