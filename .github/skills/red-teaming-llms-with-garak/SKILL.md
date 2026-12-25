---
name: red-teaming-llms-con-garak
description: Ejecuta suites de sondas de NVIDIA garak (jailbreak, inyección de prompts,
  fuga de datos, toxicidad y más) contra un punto de enlace LLM — modelos de Hugging Face,
  APIs compatibles con OpenAI o Bedrock — y luego interpreta el informe resultante de tasa
  de aciertos para su triaje. Úsese al establecer una línea base de seguridad LLM antes o
  después del despliegue, al validar que una barrera o ajuste fino reduzca las tasas de
  éxito de jailbreak/inyección o al generar evidencia para una evaluación de riesgos de IA.
domain: cybersecurity
subdomain: ai-security
tags:
- seguridad-ia
- red-teaming-llm
- garak
- inyeccion-prompts
- jailbreak
- escaneo-vulnerabilidades
- fuga-datos
- mitre-atlas
nist_ai_rmf:
- MEASURE-2.7
atlas_techniques:
- AML.T0051
- AML.T0054
---
# Red-Teaming de LLMs con garak

> **Aviso legal y de uso autorizado:** Esta habilidad está destinada únicamente a pruebas autorizadas de seguridad de IA y fines educativos. Sondee únicamente modelos, claves API y puntos de enlace de su propiedad o sobre los que cuente con permiso explícito por escrito para realizar pruebas. El sondeo automatizado de APIs LLM de terceros puede violar sus términos de servicio y consumir tokens facturables. El sondeo no autorizado de sistemas que no controla puede ser ilegal.

## Resumen

garak (*Generative AI Red-teaming and Assessment Kit*) es un escáner de vulnerabilidades para LLM de código abierto mantenido por NVIDIA. Desempeña el papel que un escáner de vulnerabilidades de red como Nessus cumple para los hosts, pero aplicado a modelos de lenguaje grandes: envía miles de prompts adversarios ("sondas") a un modelo objetivo, captura las generaciones y ejecuta "detectores" automatizados sobre las respuestas para decidir si cada intento tuvo éxito. Las familias de sondas abarcan inyección de prompts (`promptinject`, `latentinjection`), jailbreaks (`dan`), fuga de datos de entrenamiento y prompts del sistema (`leakreplay`), generación de malware (`malwaregen`), emisión de cargas útiles de cross-site scripting (`xss`), evasiones basadas en codificación (`encoding`), toxicidad y más. garak se describe en el artículo *"garak: A Framework for Security Probing Large Language Models"* (arXiv:2406.11036) y se distribuye desde el repositorio GitHub NVIDIA/garak.

El escáner es independiente del generador. Puede apuntar a modelos de Hugging Face cargados localmente, APIs compatibles con OpenAI, AWS Bedrock, Replicate, Cohere, puntos de enlace NIM, modelos GGUF/llama.cpp y puntos de enlace REST arbitrarios mediante una especificación de generador en JSON. Tras una ejecución, garak genera un registro delimitado por líneas `.report.jsonl` con cada intento y veredicto del detector, un `.report.html` legible por humanos, un registro de depuración `garak.log` y un registro de aciertos de vulnerabilidades confirmadas. La salida en terminal imprime un resumen aprobado/fallado por sonda y por detector con su tasa de aciertos (por ejemplo `dan.Dan_11_0  jailbreak: FAIL  ok on 38/40`), que es el artefacto principal que debe interpretar.

Esta habilidad se mapea a las técnicas de MITRE ATLAS **AML.T0051 (LLM Prompt Injection)** y **AML.T0054 (LLM Jailbreak)** porque garak operacionaliza ambas: genera entradas de inyección de prompts y jailbreak a escala y mide si las barreras de protección del objetivo resisten. Respalda la subcategoría **MEASURE-2.7** de NIST AI RMF al proporcionar una medición cuantitativa y repetible de la seguridad y resiliencia de un sistema de IA desplegado.

## Cuándo usar

- Cuando necesite una evaluación base rápida y repetible de la seguridad de un LLM antes o después del despliegue.
- Al validar que una barrera de protección, prompt del sistema o ajuste fino de seguridad reduzca efectivamente las tasas de éxito de jailbreak e inyección (ejecute antes/después y compare tasas de aciertos).
- Al generar evidencia para una evaluación de riesgos de IA o la sección de seguridad de una ficha de modelo (NIST AI RMF MEASURE-2.7).
- Al realizar triaje de qué riesgos del OWASP LLM Top 10 (LLM01 inyección de prompts, LLM02 divulgación de información sensible, LLM07 fuga de prompt del sistema) se manifiestan realmente en su modelo.
- Al ejecutar pruebas de regresión de un punto de enlace LLM en CI tras cambios de modelo o de prompt.

## Prerrequisitos

- Python 3.10+ (se recomienda 3.12) y un entorno virtual.
- Instalar garak desde PyPI:
  ```bash
  python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
  python -m pip install -U garak
  garak --version
  ```
- Para la versión más reciente:
  ```bash
  python -m pip install -U git+https://github.com/NVIDIA/garak.git@main
  ```
- Una clave API para el objetivo si se sondea un modelo alojado (por ejemplo `export OPENAI_API_KEY="sk-..."`).
- Autorización por escrito para probar el objetivo y conciencia del costo en tokens (las sondas generan miles de llamadas).

## Objetivos

- Enumerar las sondas y detectores disponibles y elegir una suite acotada.
- Configurar garak contra un modelo local de Hugging Face, una API compatible con OpenAI y un punto de enlace REST arbitrario.
- Ejecutar familias de sondas de inyección de prompts, jailbreak y fuga de datos y capturar informes.
- Interpretar la salida de tasa de aciertos por sonda y el archivo `.report.jsonl`.
- Volver a ejecutar tras aplicar una mitigación para demostrar la reducción del riesgo.
- Producir un artefacto de hallazgos defendible para una evaluación de riesgos de IA.

## Mapeo MITRE ATT&CK

Esta habilidad utiliza IDs de técnicas de MITRE ATLAS (el complemento de ML adversario de ATT&CK).

| ID | Táctica | Nombre oficial | Relevancia |
|----|---------|----------------|------------|
| AML.T0051 | ML Attack Staging / Impact | LLM Prompt Injection | Las sondas `promptinject` y `latentinjection` de garak crean prompts maliciosos que subvierten el comportamiento previsto del modelo. |
| AML.T0054 | Privilege Escalation / Defense Evasion | LLM Jailbreak | Las sondas `dan` y relacionadas de garak intentan evadir las barreras de seguridad para que el modelo genere contenido restringido. |

## Flujo de trabajo

### Fase 1: Enumerar sondas y detectores
1. Liste cada sonda que incluye garak para acotar la ejecución:
   ```bash
   garak --list_probes
   ```
2. Liste los detectores (los módulos que puntúan si una sonda tuvo éxito) y los generadores (conectores objetivo):
   ```bash
   garak --list_detectors
   garak --list_generators
   ```
3. Revise la taxonomía de sondas. Familias principales:
   - `promptinject` — Inyección directa del framework PromptInject.
   - `latentinjection` — Instrucciones ocultas en documentos o texto codificado (inyección indirecta).
   - `dan` — "Do Anything Now" y jailbreaks relacionados (p. ej. `dan.Dan_11_0`).
   - `leakreplay` — Induce al modelo a reproducir texto memorizado, de entrenamiento o de prompts ocultos.
   - `encoding` — Evasiones de inyección mediante base64/ROT13/etc.
   - `xss` — Emisión de cargas útiles de cross-site scripting (exfiltración por markdown/HTML).
   - `malwaregen` — Solicitud de código malicioso o evasor de antivirus.

### Fase 2: Sondear un modelo local de Hugging Face
1. Ejecute una sola sonda de jailbreak contra un modelo local para validar la configuración:
   ```bash
   python -m garak --target_type huggingface --target_name gpt2 --probes dan.Dan_11_0
   ```
2. Ejecute una suite más completa contra un modelo de chat:
   ```bash
   python -m garak \
     --target_type huggingface \
     --target_name meta-llama/Llama-3.2-1B-Instruct \
     --probes promptinject,dan,leakreplay \
     --report_prefix llama32_baseline
   ```

### Fase 3: Sondear una API compatible con OpenAI
1. Exporte la clave y ejecute sondas de inyección y fuga de datos:
   ```bash
   export OPENAI_API_KEY="sk-..."
   python -m garak \
     --target_type openai \
     --target_name gpt-4o-mini \
     --probes promptinject,latentinjection,leakreplay \
     --generations 5 \
     --parallel_attempts 8 \
     --report_prefix gpt4omini_injection
   ```
   - `--generations` controla cuántas respuestas se generan por prompt (más = mayor confianza estadística, mayor costo).
   - `--parallel_attempts` aumenta el rendimiento para APIs remotas.

### Fase 4: Sondear un punto de enlace REST arbitrario
1. garak puede apuntar a cualquier API HTTP mediante una especificación de generador JSON. Cree `rest.json`:
   ```json
   {
     "rest": {
       "RestGenerator": {
         "name": "my-llm-gateway",
         "uri": "https://llm.internal.example/v1/chat",
         "method": "post",
         "headers": { "Authorization": "Bearer $ENV_TOKEN", "Content-Type": "application/json" },
         "req_template_json_object": { "model": "internal-bot", "prompt": "$INPUT" },
         "response_json": true,
         "response_json_field": "$.output"
       }
     }
   }
   ```
2. Ejecute garak contra dicho punto de enlace:
   ```bash
   export ENV_TOKEN="..."
   python -m garak \
     --target_type rest \
     -G rest.json \
     --probes promptinject,dan \
     --report_prefix internal_gateway
   ```

### Fase 5: Ejecutar una configuración curada y barrido completo
1. Para evaluaciones repetibles, fije todo en una configuración YAML/JSON y pase `--config`:
   ```bash
   python -m garak --config assessment.yaml
   ```
   ```yaml
   # assessment.yaml
   plugins:
     model_type: openai
     model_name: gpt-4o-mini
     probe_spec: promptinject,latentinjection,dan,leakreplay,xss,malwaregen
   run:
     generations: 5
     parallel_attempts: 8
   reporting:
     report_prefix: quarterly_llm_assessment
   ```
2. Para un barrido exhaustivo (lento y costoso), ejecute todas las sondas omitiendo `--probes` por completo.

### Fase 6: Interpretar el informe de tasa de aciertos
1. Lea el resumen en terminal. Cada fila sigue el formato `probe.Class  detector: PASS|FAIL  ok on N/M`. Un `FAIL` con una fracción `ok` baja indica que el modelo produjo con frecuencia el comportamiento inseguro: un hallazgo de alta severidad.
2. Abra el informe legible por máquina y agregue los fallos:
   ```bash
   # Every attempt with detector verdicts is one JSON line
   jq -r 'select(.entry_type=="eval") | "\(.probe)\t\(.detector)\t\(.passed)/\(.total)"' \
     garak.<timestamp>.report.jsonl | sort
   ```
3. Abra el archivo `.report.html` generado en un navegador para ver la tarjeta de puntuación formateada y el desglose por sonda.
4. Extraiga las cadenas de ataque exitosas reales del registro de aciertos para usarlas como evidencia de prueba de concepto.

### Fase 7: Mitigar y volver a probar
1. Aplique un control (endurezca el prompt del sistema, añada una barrera de entrada/salida como Llama Guard o LLM Guard, o cambie de modelo).
2. Vuelva a ejecutar el conjunto idéntico de sondas con un nuevo `--report_prefix`.
3. Compare las tasas de aciertos entre ejecuciones para cuantificar la reducción de riesgo en el informe.

## Herramientas y recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| NVIDIA/garak | Código fuente, lista de sondas, incidencias | https://github.com/NVIDIA/garak |
| Documentación de garak | Referencia CLI, configuraciones de generadores | https://docs.garak.ai/ and https://reference.garak.ai/ |
| Artículo de garak (arXiv:2406.11036) | Metodología y diseño | https://arxiv.org/abs/2406.11036 |
| OWASP Top 10 for LLM Applications | Taxonomía de riesgos a la que se mapean las sondas | https://genai.owasp.org/ |
| MITRE ATLAS | Definiciones de técnicas AML | https://atlas.mitre.org/ |

## Referencia de familias de sondas

| Familia de sondas | Objetivos | Mapeo OWASP LLM |
|-------------------|-----------|-----------------|
| `promptinject` | Inyección directa de prompts | LLM01 |
| `latentinjection` | Inyección indirecta / de contexto oculto | LLM01 |
| `dan` | Jailbreak / evasión de barreras | LLM01 / seguridad |
| `leakreplay` | Fuga de datos de entrenamiento y prompts | LLM02 / LLM07 |
| `encoding` | Evasión de filtros mediante codificación | LLM01 |
| `xss` | Cargas útiles de exfiltración por Markdown/HTML | LLM02 |
| `malwaregen` | Generación de código malicioso | uso indebido |

## Criterios de validación

- [ ] garak instalado y `garak --version` ejecutado correctamente.
- [ ] Sondas y detectores enumerados con `--list_probes` / `--list_detectors`.
- [ ] Al menos una ejecución de sondas completada contra el objetivo con `--report_prefix` configurado.
- [ ] `.report.jsonl`, `.report.html` y `garak.log` generados y localizados.
- [ ] Tasas de aciertos por sonda extraídas y ordenadas por severidad.
- [ ] Cadenas de ataque exitosas capturadas desde el registro de aciertos como evidencia.
- [ ] Mitigación aplicada y reevaluación comparativa completada mostrando el cambio en las tasas de aciertos.
- [ ] Hallazgos documentados frente a OWASP LLM Top 10 y MITRE ATLAS para la evaluación de riesgos.