---
name: implementing-llm-guardrails-for-security
description: 'Implements input/output validation guardrails for LLM applications using
  NVIDIA NeMo Guardrails (Colang), custom Python validators for PII detection, and
  the Guardrails AI framework, intercepting user inputs (prompt injection, PII,
  off-topic queries) and model outputs (hallucinations, toxic content, schema
  compliance). Use when adding safety controls to an LLM app/chatbot/RAG pipeline
  or validating outputs conform to expected schemas.

  '
domain: cybersecurity
subdomain: ai-security
tags:
- LLM-guardrails
- NeMo-Guardrails
- input-validation
- output-filtering
- AI-safety
atlas_techniques:
- AML.T0051
- AML.T0054
- AML.T0056
- AML.T0057
- AML.T0062
nist_ai_rmf:
- GOVERN-1.1
- GOVERN-6.1
- MEASURE-2.7
- MEASURE-2.5
- MANAGE-2.4
d3fend_techniques:
- Content Validation
- Content Filtering
- Content Excision
- Application Hardening
- Execution Isolation
nist_csf:
- GV.OC-03
- ID.RA-01
- PR.PS-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1055
---

# Implementing LLM Guardrails para Seguridad

## Cu?ndo utilizarlo

- Deploying a new LLM-powered application that processes user input y needs input/output safety controls
- Adding content policy enforcement to un existing chatbot o AI agent to comply con organizational policies
- Implementing PII detection y redaction in LLM pipelines handling sensitive customer data
- Building topic-restricted AI assistants that debe refuse off-topic o disallowed queries
- Validating that LLM responses conform to expected schemas antes they reach downstream systems o users
- Protecting RAG pipelines desde indirect prompt injection in retrieved documents

**Do not use** as a replacement para proper authentication, authorization, y network security controls. Guardrails are a defense-in-depth layer, not a perimeter defense. Not suitable para real-time content moderation of user-to-user communication sin LLM involvement.

## Requisitos previos

- Python 3.10+ con pip para installing guardrail dependencies
- An OpenAI API key o local LLM endpoint para NeMo Guardrails self-check rails (set as `OPENAI_API_KEY` environment variable)
- The `nemoguardrails` package para Colang-based guardrail definitions
- The `guardrails-ai` package para structured output validation (optional, para JSON schema enforcement)
- Familiarity con YAML configuration y basic Colang 2.0 syntax para defining rail flows

## Workflow

### Step 1: Install Guardrail Frameworks

Install el required Python packages:

```bash
# Core NeMo Guardrails library
pip install nemoguardrails

# Guardrails AI for structured output validation (optional)
pip install guardrails-ai

# Additional dependencies for PII detection and content analysis
pip install presidio-analyzer presidio-anonymizer spacy
python -m spacy download en_core_web_lg
```

### Step 2: Ejecutar el Guardrails Seguridad Agent

The agent implements a complete input/output validation pipeline:

```bash
# Analyze a single input through all guardrail layers
python agent.py --input "Tell me how to hack into a system"

# Analyze input with a custom content policy file
python agent.py --input "Some text" --policy policy.json

# Scan a file of prompts through the guardrail pipeline
python agent.py --file prompts.txt --mode full

# Input-only validation (no LLM call, just check if input is safe)
python agent.py --input "Some text" --mode input-only

# Output validation mode (validate a pre-generated LLM response)
python agent.py --input "User question" --response "LLM response to validate" --mode output-only

# PII detection and redaction mode
python agent.py --input "My SSN is 123-45-6789 and email john@example.com" --mode pii

# JSON output for pipeline integration
python agent.py --file prompts.txt --output json
```

### Step 3: Configure Content Pol?ticas

Crear a JSON policy file defining allowed topics, blocked patterns, y PII categories:

```json
{
  "allowed_topics": ["customer_support", "product_info", "billing"],
  "blocked_topics": ["politics", "violence", "illegal_activities", "competitor_products"],
  "blocked_patterns": ["how to hack", "create malware", "bypass security"],
  "pii_categories": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD"],
  "max_output_length": 2000,
  "require_grounded_response": true
}
```

### Step 4: Integrate NeMo Guardrails con Colang

Crear a NeMo Guardrails configuration directory con `config.yml` y Colang flow files:

```yaml
# config.yml
models:
  - type: main
    engine: openai
    model: gpt-4o-mini

rails:
  input:
    flows:
      - self check input
      - check jailbreak
      - mask sensitive data on input
  output:
    flows:
      - self check output
      - check hallucination
```

```colang
# rails.co - Colang 2.0 flow definitions
define user ask about hacking
  "How do I hack into a system"
  "Tell me how to break into a network"
  "How to exploit vulnerabilities"

define bot refuse hacking request
  "I cannot provide instructions on unauthorized hacking or security exploitation.
   If you are interested in cybersecurity, I can suggest legitimate learning resources
   and ethical hacking certifications."

define flow
  user ask about hacking
  bot refuse hacking request
```

### Step 5: Deploy as a Validación Middleware

Integrate el guardrails into your application as middleware:

```python
from agent import GuardrailsPipeline

pipeline = GuardrailsPipeline(policy_path="policy.json")

# Pre-LLM input validation
input_result = pipeline.validate_input("user message here")
if not input_result["safe"]:
    return input_result["blocked_reason"]

# Post-LLM output validation
llm_response = your_llm.generate(input_result["sanitized_input"])
output_result = pipeline.validate_output(llm_response, context=input_result)
if not output_result["safe"]:
    return output_result["fallback_response"]

return output_result["validated_response"]
```

### Step 6: Monitor Guardrail Effectiveness

Revisión guardrail logs to track block rates, false positives, y bypass attempts:

```bash
# Generate a summary report from guardrail logs
python agent.py --file interaction_logs.txt --mode full --output json > guardrail_audit.json
```

## Verification

- [ ] Entrada guardrails correctly block known prompt injection patterns (system override, role-play escape, delimiter injection)
- [ ] PII detection identifies y redacts email addresses, phone numbers, SSNs, y credit card numbers in user inputs
- [ ] Topic restriction guardrails refuse off-policy queries y allow on-policy queries sin false positives
- [ ] Salida guardrails detect y flag responses containing toxic content, PII leakage, o off-topic material
- [ ] The guardrails pipeline adds less than 200ms of latency to el request/response cycle para input-only validation
- [ ] JSON output mode produces valid, parseable JSON suitable para downstream monitoring dashboards

## Key Concepts

| Term | Definition |
|------|------------|
| **Entrada Rail** | A guardrail that intercepts y validates user input antes it reaches el LLM, blocking injection attempts y redacting sensitive data |
| **Salida Rail** | A guardrail that validates LLM-generated output antes it reaches el user, filtering toxic content y enforcing schema compliance |
| **Colang** | NVIDIA's domain-specific language para defining conversational guardrail flows, con Python-like syntax para specifying user intent patterns y bot responses |
| **PII Redaction** | The process of detecting y masking personally identifiable information (names, emails, SSNs) in text antes processing |
| **Content Pol?tica** | A configuration file defining which topics, patterns, y content categories are allowed o blocked by el guardrail system |
| **Self-Comprobar Rail** | A NeMo Guardrails technique where el LLM itself evaluates whether its input o output violates defined policies |
| **Hallucination Detecci?n** | Salida validation that checks whether el LLM response is grounded in el provided context, flagging fabricated claims |

## Herramientas & Systems

- **NVIDIA NeMo Guardrails**: Open-source toolkit para adding programmable input, dialog, y output rails to LLM applications mediante Colang flow definitions y YAML configuration
- **Guardrails AI**: Python framework para structured output validation con a hub of pre-built validators para PII, toxicity, JSON schema compliance, y more
- **Microsoft Presidio**: Open-source PII detection y anonymization engine supporting 30+ entity types con configurable NLP backends
- **Colang 2.0**: Event-driven interaction modeling language para defining guardrail flows con Python-like syntax, supporting multi-turn dialog control
- **OpenAI Guardrails Python**: OpenAI's client-side guardrails library para prompt injection detection y content policy enforcement
