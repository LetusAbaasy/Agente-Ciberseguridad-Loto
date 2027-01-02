[English](AGENTS-AND-WORKFLOWS.md) | [Español](AGENTS-AND-WORKFLOWS.es.md)

# Agentes, habilidades y flujos de uso

**Clasificación de distribución:** Pública  
Esta guía documenta los flujos operativos de extremo a extremo para los **14 agentes canónicos**, las **843 habilidades canónicas**, el **servidor MCP stdio local de solo lectura**, el **grafo interactivo offline de rutas de ataque**, el **motor declarativo SSVC/SLA** y la **ingesta incremental de inteligencia**.

`.github/agents`, `.github/skills` y `.github/hooks` son la fuente única de verdad. Los espejos generados para editores (incluido `.clinerules`) deben sincronizarse siempre con `loto editors sync --editor cline` y no editarse manualmente.

## 1. Arquitectura de orquestación

Toda solicitud entra por **Agente Ciberseguridad Loto** (coordinador) o directamente por uno de los 13 perfiles especializados. El coordinador aplica [`agent-orchestration`](../.github/skills/agent-orchestration/SKILL.md) y [`execution-coordination`](../.github/skills/execution-coordination/SKILL.md):

1. **Clasificar datos y contexto** (`Pública`, `Interna`, `Confidencial`, `Restringida`; por defecto `Confidencial`).
2. **Determinar el tipo de actividad**: consulta educativa, revisión pasiva de evidencia local, preparación documental, consulta pública de indicadores o ejecución activa autorizada.
3. **Seleccionar el perfil mínimo necesario**: un perfil principal y perfiles de apoyo únicamente cuando exista una dependencia real.
4. **Descubrir y activar habilidades pertinentes** en paralelo cuando sean independientes; nunca cargar por defecto todo el catálogo de 843 habilidades.
5. **Resolver el workspace** mediante `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` (o `loto case init` / `loto case inspect`) antes de persistir resultados.
6. **Validar y consolidar** hechos frente a inferencias, confianza, mapeos ATT&CK, contradicciones, limitaciones y decisiones humanas pendientes.

| Archivo de agente | Perfil | Enfoque principal | Habilidades clave |
|---|---|---|---|
| `agente-ciberseguridad-loto.agent.md` | Agente Ciberseguridad Loto | Coordinación universal, triage, gobernanza e informes | `agent-orchestration`, `execution-coordination`, `defensive-validation`, `vulnerability-intelligence` |
| `appsec.agent.md` | AppSec | Código, APIs, OWASP, ASVS, ZAP/Burp | `api-security-assessment`, `offensive-reconnaissance`, `hexstrike-operations` |
| `blue-team.agent.md` | Blue Team | SOC, triage, hunting, SIEM/EDR y detección | `soc-incident-triage`, `safe-threat-deobfuscation`, `soc-specialist-committee`, `detection-engineering` |
| `dfir.agent.md` | DFIR | Preservación, cadena de custodia, timelines y forense | `dfir-evidence`, `safe-threat-deobfuscation`, `malware-analysis` |
| `red-team.agent.md` | Red Team | Emulación autorizada y validación en laboratorio | `offensive-reconnaissance`, `adversary-emulation-lab`, `hexstrike-operations` |
| `purple-team.agent.md` | Purple Team | Ejercicios conjuntos Red/Blue y cobertura ATT&CK/D3FEND | `adversary-emulation-lab`, `detection-engineering`, `threat-actor-intelligence` |
| `network-security.agent.md` | Seguridad de Red | Firewalls, segmentación, DNS, VPN y WiFi | `offensive-reconnaissance`, `cloud-security`, `detection-engineering` |
| `grc-auditoria.agent.md` | GRC / Auditoría | Políticas, matrices de riesgo y evidencia de cumplimiento | `compliance-assessment`, `cloud-security`, `vulnerability-intelligence` |
| `cti.agent.md` | Threat Intelligence (CTI) | Actores, campañas y correlación defensiva | `threat-actor-intelligence`, `vulnerability-intelligence`, `safe-threat-deobfuscation` |
| `cloudsec-devsecops.agent.md` | CloudSec / DevSecOps | AWS/Azure/GCP, Terraform, Kubernetes y CI/CD | `cloud-security`, `defensive-validation` |
| `ai-security.agent.md` | AI Security / Agent Security | LLM, agentes, MCP, MITRE ATLAS y NIST AI RMF | `ai-agent-security`, `execution-coordination`, `defensive-validation` |
| `detection-engineering.agent.md` | Detection Engineering | Reglas Sigma, YARA, YARA-L, SIEM, IDS/EDR | `detection-engineering`, `defensive-validation`, `threat-actor-intelligence` |
| `malware-analysis.agent.md` | Malware Analysis | Triage estático de malware y artefactos | `malware-analysis`, `safe-threat-deobfuscation`, `dfir-evidence` |
| `adversary-emulation-lab.agent.md` | Adversary Emulation Lab | Laboratorios aislados Red/Purple Team | `adversary-emulation-lab`, `vagrant-lab`, `threat-actor-intelligence` |

## 2. Flujos canónicos de uso

### Flujo A — Inteligencia de vulnerabilidades / CVE
1. Resolver primero el conocimiento local (`loto intel lookup` y `loto intel search-inventory`).
2. Consultar las habilidades y la documentación empaquetadas.
3. Para CVE vigentes que requieran fuentes públicas, ejecutar `scripts\Test-LotoExternalIndicator.ps1` y seguir el orden CNA/NVD → aviso primario del fabricante → CISA KEV/CERT → FIRST EPSS.
4. Enriquecer hallazgos locales (`loto intel enrich`), priorizar con `loto ssvc` y exportar Markdown, `assessment.json`, grafo interactivo, dashboard y PDF.

### Flujo B — Triage SOC con contenido sospechoso
1. **Desofuscación estática primero:** `safe-threat-deobfuscation` sobre copias locales inertes (nunca ejecutar muestras).
2. **Triage después:** `soc-incident-triage` para severidad provisional, indicadores y opciones de contención.
3. **Revisión de comité al final:** `soc-specialist-committee` antes de emitir una recomendación go/no-go de alto impacto.
4. **Preservación de evidencia:** involucrar a **DFIR** (`dfir-evidence`) cuando exista cadena de custodia o datos clasificados como `Restringida`.

### Flujo C — Pruebas activas autorizadas (WSL o HexStrike)
1. Validar el perfil del workspace (`Lab`, `fast-triage` o `Production`) con `scripts\Resolve-LotoWorkspace.ps1`.
2. Verificar `execution-authorization.json` con `scripts\Test-ExecutionAuthorization.ps1 -Path <ruta> -Channel wsl|hexstrike`.
3. En `fast-triage`, operar solo en modo local y pasivo. En `Production`, exigir aprobación explícita por caso, alcance, destino y ventana.
4. En `Lab`, mantenerse estrictamente dentro del laboratorio aislado, declarado y reversible.

### Flujo D — Continuidad entre perfiles (handoffs)
Usar `loto handoff` (esquema 1.0, revisiones, retención predeterminada de 30 días, purga confirmada y cifrado opcional `LOTOENC1` con `--encrypt` y `LOTO_ENCRYPTION_KEY`) o la ruta heredada `scripts\Invoke-LotoHandoff.ps1`. Nunca guardar secretos ni evidencia `Restringida` en un handoff.

### Flujo E — Timelines DFIR/SOC estructurados y revisión
1. Construye una línea de tiempo normalizada a UTC con `loto timeline`; configura explícitamente deduplicación y correlación.
2. Conserva procedencia e historial de enriquecimiento; la correlación no implica causalidad.
3. Modela entidades y relaciones dirigidas con `loto case-model`.
4. Registra custodia de evidencia, comentarios, decisiones y revisión por dos personas con `loto collaborate`.
5. Valida, versiona, compara y prueba con fixtures reglas Sigma, YARA y Suricata con `loto rule`.
6. Exporta STIX, JSONL, CSV seguro, OpenVEX o plantillas de tickets solo después de revisión humana.

## 3. Flujos de la CLI nativa e inteligencia offline

### Servidor MCP local de solo lectura (`loto mcp serve`)
Tanto `.vscode/mcp.json` como `.mcp.json` registran el servidor MCP local (solo biblioteca estándar):

```bash
loto mcp serve --root .
```

Herramientas de solo lectura expuestas:
- `loto_validate` — valida un archivo `assessment 1.1` JSON frente al esquema.
- `loto_import` — previsualiza la importación de una salida de escáner/log soportada sin escribir en disco.
- `loto_intel_lookup` — realiza consultas cruzadas sobre la base SQLite + FTS5 local.
- `loto_rule_validate` — valida estructuralmente reglas de detección (Sigma, YARA, etc.).
- `loto_graph` — construye el modelo del grafo de rutas de ataque y su salida Mermaid.
- `loto_case_inspect` — inspecciona la estructura y el estado de una carpeta de caso.
- `loto_intel_enrich`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview` y `loto_trends` aportan las restantes capacidades de solo lectura.

Para indicadores externos, `loto mcp request` prepara solicitudes auditadas en JSONL y permanece deshabilitado por defecto (`enabled: False`). La ejecución HTTPS activa requiere opt-in explícito (`--execute`, `--approved`, `--secure-channel`), aplicando allowlist de destinos, bloqueo de hosts privados (salvo `--allow-private`), limitación de tasa, backoff exponencial (`Retry-After`) y caché TTL (`IndicatorCache`).

### Ingesta incremental y enriquecimiento (`loto intel`)
```bash
loto intel ingest kev .\kev.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventario\biblioteca --dry-run
loto intel enrich .\assessment.json --db .loto-local\intel\loto-intel.sqlite --output .\assessment-enriquecido.json
```
La ingesta incremental informa contadores `added`, `updated`, `unchanged` y `skipped_older` para KEV, EPSS, NVD, OSV y STIX 2.1 (anulable con `--full`).

### Motor declarativo de políticas SSVC y SLA (`loto ssvc`)
Use [`ssvc-policy.example.yaml`](ssvc-policy.example.yaml) como plantilla base:
```bash
loto ssvc .\assessment-enriquecido.json --policy .\docs\ssvc-policy.example.yaml --output .\assessment-priorizado.json
loto quick .\resultado.json --intel-db .loto-local\intel\loto-intel.sqlite --ssvc-policy .\docs\ssvc-policy.example.yaml --output .\loto-resultados
```
Admite políticas YAML/JSON usando solo la biblioteca estándar de Python, `asset_overrides`, ajuste a `due_date` de CISA KEV y las opciones `--auto-ssvc` / `--ssvc-overwrite`.

### Grafo interactivo offline de rutas de ataque (`loto graph`)
```bash
loto graph .\loto-resultados\assessment.json --output .\loto-resultados\graficos
```
Genera un grafo SVG offline (sin CDN) que conecta nodos `asset`, `finding`, `cwe`, `capec` y `attack`, con filtros por severidad/KEV/capa/choke-point, zoom/pan, inspector de nodos, centralidad de intermediación de Brandes y puntos de articulación de Tarjan.

## 4. Sincronización de editores y lista de verificación

Después de modificar cualquier archivo en `.github/agents`, `.github/skills` o `.github/hooks`:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
python -B -m unittest discover -s tests -p "test_*.py"
python -B -m unittest discover -s scripts -p "test_loto_*.py"
```

En Windows, ejecute también:

```powershell
.\scripts\Test-RepositoryConsistency.ps1
.\scripts\Test-LotoTextEncoding.ps1 -Path 'README.es.md,README.md,docs' -Recurse -Documentation
.\scripts\Test-Assessment.ps1 -Path assessment.json
.\scripts\Update-Manifest.ps1 -Mode Verify
```
