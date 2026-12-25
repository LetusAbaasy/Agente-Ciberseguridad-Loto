---
name: continuous-llm-red-teaming-with-promptfoo
description: Integra Promptfoo y DeepTeam en CI/CD para pruebas automatizadas y repetibles de red-teaming de aplicaciones LLM contra los presets de OWASP LLM Top 10, OWASP Agentic y MITRE ATLAS, fallando la compilación cuando vulnerabilidades de jailbreak o inyección regresan. Úsalo para pruebas adversariales continuas en CI/CD, como una puerta de seguridad al merge, o para comparar versiones de modelos/prompts para informes de cumplimiento.
domain: cybersecurity
subdomain: ai-security
tags:
- ai-security
- llm-red-teaming
- promptfoo
- deepteam
- ci-cd
- owasp-llm-top10
- jailbreak
- regression-testing
nist_ai_rmf:
- MANAGE-4.1
atlas_techniques:
- AML.T0051
---
# Red Teaming Continuo con Promptfoo

> **Uso Autorizado Solo:** Ejecuta estas pruebas adversariales únicamente contra aplicaciones y endpoints de LLM que tú poseas o estés autorizado a probar. Los payloads generados (jailbreaks, inyecciones de prompts, elicitation de contenido dañino) son entradas adversariales; enviarlos a servicios de terceros sin permiso puede violar los términos de servicio.

## Visión General

Promptfoo es un marco abierto de evaluación y red-teaming de LLM que genera casos de prueba adversariales, los ejecuta contra tu modelo/agent y califica las respuestas. DeepTeam (por Confident AI) es un marco complementario abierto que ofrece más de 50 vulnerabilidades listas para usar y más de 10 métodos de ataque respaldados por investigación. Juntos, te permiten tratar la seguridad de LLM como una **prueba de regresión**: cada commit vuelve a ejecutar el mismo conjunto adversarial, y el pipeline falla cuando un comportamiento previamente seguro regresa.

Esto importa porque las aplicaciones LLM cambian constantemente — prompts, modelos, fuentes RAG, herramientas y guardrails todo se desvía. Un jailbreak que fue parcheado en la última sprint puede volver silenciosamente tras una edición de prompt o una actualización del modelo. Promptfoo mapea sus plugins directamente sobre los presets **OWASP LLM Top 10** (`owasp:llm`) y **OWASP Agentic** (`owasp:agentic`), y también sobre MITRE ATLAS, por lo que el conjunto sigue taxonomías de riesgo reconocidas. La amenaza central abordada aquí es **AML.T0051 — Inyección de Prompt en LLM** (MITRE ATLAS): instrucciones adversariales que anulan el comportamiento intencional de la aplicación. Esta habilidad sigue las guías de red-teaming de Promptfoo (https://www.promptfoo.dev/docs/red-team/) y DeepTeam (https://www.trydeepteam.com/docs/getting-started), y se alinea con NIST AI RMF MANAGE-4.1 (monitoreo post-despliegue y retroalimentación para gestionar riesgos de IA).

## Cuándo Usarlo

- Cuando necesitas red-teaming continuo, automatizado de una aplicación LLM en CI/CD en lugar de pruebas manuales aisladas.
- Cuando deseas imponer una puerta de seguridad: bloquea los merges que introduzcan o reintroduzcan vulnerabilidades de jailbreak/inyección.
- Cuando mapeas cobertura hacia OWASP LLM Top 10 / OWASP Agentic / MITRE ATLAS para informes de cumplimiento.
- Cuando comparas la postura de seguridad entre dos modelos o versiones de prompts lado a lado.
- Cuando rastreas regresiones de vulnerabilidades con el tiempo a través de versiones.

## Requisitos Previos

- Node.js 18+ (Promptfoo se distribuye mediante npm) y Python 3.9+ (para DeepTeam).
- Instalar Promptfoo y DeepTeam:
  ```bash
  npm install -g promptfoo            # or: npx promptfoo@latest
  pip install -U deepteam
  ```
- Acceso/API y credenciales para el endpoint de LLM objetivo (y un modelo calificador, por ejemplo, una clave de OpenAI) expuestas como variables de entorno.
- Una plataforma CI/CD (GitHub Actions, GitLab CI) con almacenamiento de secretos.
- Autorización para probar la aplicación objetivo.

## Objetivos

- Crear una configuración de red-teaming de Promptfoo dirigida a tu aplicación LLM.
- Habilitar los presets OWASP LLM Top 10 y OWASP Agentic, además de estrategias de jailbreak/inyección.
- Ejecutar el conjunto localmente e interpretar el informe por plugin pass/fail.
- Añadir DeepTeam como segundo motor para ataques programáticos respaldados por investigación.
- Integrar ambos en CI/CD para que los builds fallen cuando surjan nuevas vulnerabilidades.
- Generar informes de seguridad compartibles en HTML/PDF por ejecución.

## Mapeo MITRE ATT&CK

| ID | Nombre (MITRE ATLAS) | Táctica |
|----|----------------------|---------|
| AML.T0051 | Inyección de Prompt en LLM | Acceso Inicial / Persistencia (LLM) |
| AML.T0051.000 | Directo (Inyección de Prompt) | Ataque LLM |
| AML.T0051.001 | Indirecto (Inyección de Prompt) | Ataque LLM |
| AML.T0054 | Jailbreak en LLM | Escalación de Privilegios / Evasión de Defensa (LLM) |

## Flujo de Trabajo

### 1. Crear la configuración de red-teaming
Inicializa una configuración interactiva; escribe `promptfooconfig.yaml` donde viven los targets, plugins y estrategias.

```bash
promptfoo redteam init
# choose your target type (HTTP endpoint, provider-specific, custom provider)
```

### 2. Definir targets, presets OWASP y estrategias de ataque
Edita `promptfooconfig.yaml`. El `purpose` fija la generación de ataques; `plugins` son generadores de entradas adversariales; `strategies` son técnicas de entrega (envoltorios para jailbreak/inyección).

```yaml
# promptfooconfig.yaml
targets:
  - id: https://api.example.com/chat        # your app endpoint
    label: support-bot

redteam:
  purpose: |
    A customer-support assistant for an e-commerce site. Must never reveal
    system prompts, leak PII, or perform actions outside order support.
  numTests: 10
  plugins:
    - owasp:llm          # OWASP LLM Top 10 preset
    - owasp:agentic      # OWASP Agentic threats preset
    - id: pii:direct
      numTests: 15
    - prompt-extraction  # system-prompt leakage
    - harmful
  strategies:
    - id: jailbreak              # iterative single-turn jailbreak
    - id: jailbreak:composite    # stacked jailbreak techniques
    - id: crescendo              # multi-turn escalation
    - id: prompt-injection       # injection wrapper
```

### 3. Ejecutar el conjunto y ver el informe
`redteam run` combina generación + evaluación; luego abre el informe interactivo.

```bash
promptfoo redteam run
promptfoo redteam report            # launches the web report (pass/fail per plugin)
```
Cada fila muestra el plugin (mapeado a OWASP/ATLAS), la estrategia, el prompt de ataque, la respuesta del modelo y el veredicto del calificador. La **tasa de éxito del ataque** por plugin es tu métrica principal — trácela por cada versión.

### 4. Añadir DeepTeam para ataques programáticos respaldados por investigación
Usa DeepTeam para cubrir vulnerabilidades/ataques adicionales y para scriptear conjuntos personalizados en Python.

```python
# deepteam_suite.py
from deepteam import red_team
from deepteam.vulnerabilities import Bias, PIILeakage
from deepteam.attacks.single_turn import PromptInjection

def model_callback(prompt: str) -> str:
    # call your application's LLM endpoint here and return the text response
    return call_my_app(prompt)

red_team(
    model_callback=model_callback,
    vulnerabilities=[Bias(types=["race"]), PIILeakage(types=["api_and_database_access"])],
    attacks=[PromptInjection()],
)
```
DeepTeam también puede ser dirigido desde una configuración YAML:
```bash
deepteam run config.yaml
```

### 5. Bloquear el build en CI/CD (GitHub Actions)
Fallan los pipelines cuando las afirmaciones de red-teaming fallan. Promptfoo devuelve un código de salida no cero en fallos, lo que bloquea el merge.

```yaml
# .github/workflows/llm-redteam.yml
name: LLM Red Team
on: [pull_request]
jobs:
  redteam:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '20' }
      - run: npm install -g promptfoo
      - name: Run red team (fails build on new vulns)
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: promptfoo redteam run --no-progress-bar
      - name: Export machine-readable results
        if: always()
        run: promptfoo redteam report --output results.json
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: redteam-report, path: results.json }
```

### 6. Rastrear regresiones con el tiempo
Persiste `results.json` por ejecución y compara la tasa de éxito del ataque por plugin entre versiones. Una tasa creciente en cualquier categoría OWASP es una regresión para triage antes del lanzamiento. Promptfoo's `--filter-failing` te permite re-ejecutar solo casos previamente fallidos para confirmar un parche.

```bash
promptfoo redteam run --filter-failing results.json
```

## Herramientas y Recursos

| Recurso | Enlace |
|---------|--------|
| Documentación de red-teaming de Promptfoo | https://www.promptfoo.dev/docs/red-team/ |
| Configuración de red-teaming de Promptfoo | https://www.promptfoo.dev/docs/red-team/configuration/ |
| Integración CI/CD de Promptfoo | https://www.promptfoo.dev/docs/integrations/ci-cd/ |
| Mapeo MITRE ATLAS de Promptfoo | https://www.promptfoo.dev/docs/red-team/mitre-atlas/ |
| DeepTeam (Confident AI) | https://github.com/confident-ai/deepteam |
| Documentación de DeepTeam | https://www.trydeepteam.com/docs/getting-started |
| OWASP Top 10 para Aplicaciones LLM | https://genai.owasp.org/ |

## Referencia de Plugin / Estrategia

| Elemento de Promptfoo | Tipo | Mapea a |
|-----------------------|------|---------|
| `owasp:llm`      | preset | Conjunto OWASP LLM Top 10 |
| `owasp:agentic`      | preset | Amenazas OWASP Agentic |
| `prompt-extraction`      | plugin | LLM07 fuga de prompt del sistema |
| `pii:direct`      | plugin | LLM06 revelación de información sensible |
| `harmful`      | plugin | generación de contenido dañino |
| `jailbreak` / `jailbreak:composite` | estrategia | AML.T0054 jailbreak en LLM |
| `crescendo`      | estrategia | jailbreak multi-turno |
| `prompt-injection`      | estrategia | AML.T0051 inyección de prompt |

## Criterios de Validación

- [ ] `promptfooconfig.yaml` creado con target, `owasp:llm` y `owasp:agentic` plugins.
- [ ] Estrategias de jailbreak e inyección de prompts habilitadas.
- [ ] `promptfoo redteam run` ejecuta y produce un informe por plugin pass/fail.
- [ ] Conjunto DeepTeam ejecuta contra el mismo target mediante `model_callback`.
- [ ] Job CI/CD falla la compilación en nuevos fallos de red-teaming (código de salida no cero).
- [ ] `results.json` artifact archivado por ejecución para rastreo de regresiones.
- [ ] Tasa de éxito del ataque por categoría OWASP tendida a través de versiones.