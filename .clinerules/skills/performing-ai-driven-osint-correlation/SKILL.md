---
name: realizar-correlacion-osint-impulsada-por-ia
description: Utiliza razonamiento basado en IA/LLM junto con Sherlock, theHarvester y
  SpiderFoot para correlacionar hallazgos OSINT—nombres de usuario, correos electrónicos,
  perfiles sociales, registros de dominios, bases de datos de brechas y menciones en
  la dark web—en perfiles de inteligencia unificados con puntuación de confianza y análisis
  de vínculos. Úsalo cuando sea necesario fusionar datos OSINT sin procesar de múltiples
  fuentes en un solo perfil objetivo o resolver vínculos de identidad entre plataformas.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- osint
- correlacion-ia
- inteligencia-de-amenazas
- reconocimiento
- analisis-de-vinculos
- perfilado-de-objetivos
- sherlock
- theharvester
- spiderfoot
- maltego
atlas_techniques:
- AML.T0051
- AML.T0054
- AML.T0056
nist_ai_rmf:
- MEASURE-2.7
- MEASURE-2.5
- GOVERN-6.1
- MAP-5.1
d3fend_techniques:
- Identifier Analysis
- URL Analysis
- Identifier Reputation Analysis
- User Behavior Analysis
- Content Validation
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
- T1595
---

# Correlación OSINT impulsada por IA

## Cuándo utilizarlo

- Has recopilado datos OSINT sin procesar de múltiples herramientas y fuentes, pero necesitas identificar conexiones, contradicciones y patrones entre ellos.
- Necesitas construir un perfil de inteligencia unificado para una entidad objetivo (persona, organización o infraestructura) a partir de datos fragmentados.
- La correlación manual tradicional resulta demasiado lenta o propensa a errores para el volumen de datos recopilados.
- Deseas evaluaciones con puntuación de confianza sobre la vinculación de identidades entre plataformas en lugar de simples coincidencias de palabras clave.

## Requisitos previos

- Python 3.10+ con las librerías `requests`, `json` y `csv`
- [Sherlock](https://github.com/sherlock-project/sherlock) instalado (`pip install sherlock-project`)
- [theHarvester](https://github.com/laramies/theHarvester) instalado (`pip install theHarvester`)
- [SpiderFoot](https://github.com/smicallef/spiderfoot) 4.0+ en ejecución en `localhost:5001`
- Acceso a una API de LLM o a un modelo local mediante Ollama
- Opcional: Maltego CE para visualización en grafos de los resultados de correlación
- Opcional: claves de API para Shodan, VirusTotal, HaveIBeenPwned y Hunter.io

## Flujo de trabajo

### Requisitos legales y éticos

- Obtén autorización escrita documentada antes de iniciar cualquier investigación
- Establece una base legal para el tratamiento de datos (aplicación de la ley, política corporativa, etc.)
- Define límites de retención de datos personales (PII) y procedimientos de manejo de la información
- Cumple con las normativas locales de privacidad (GDPR, CCPA, etc.)

### Fase 1 — Recopilación OSINT de múltiples fuentes

0. **Crea el directorio de trabajo para todas las salidas de OSINT:**

   ```bash
   mkdir -p /tmp/osint
   ```

1. **Enumera nombres de usuario en plataformas con Sherlock:**

   ```bash
   sherlock "targetusername" --output /tmp/osint/sherlock-results.txt --csv
   ```

2. **Recolecta correos electrónicos, subdominios y hosts con theHarvester:**

   ```bash
   theHarvester -d targetdomain.com -b all -f /tmp/osint/harvester-results.json
   ```

3. **Ejecuta un escaneo pasivo de SpiderFoot mediante la API REST:**

   ```bash
   curl -s http://localhost:5001/api/scan/start \
     -d "scanname=target-recon&scantarget=targetdomain.com&usecase=passive" \
     | jq '.scanid'
   ```

4. **Exporta los resultados de SpiderFoot cuando finalice el escaneo:**

   ```bash
   SCAN_ID="<scanid_from_step_3>"
   curl -s "http://localhost:5001/api/scan/${SCAN_ID}/results?type=all" \
     -o /tmp/osint/spiderfoot-results.json
   ```

5. **Consulta bases de datos de brechas para detectar exposición de correos (ejemplo con la API de HIBP):**

   ```bash
   curl -s -H "hibp-api-key: ${HIBP_KEY}" \
     -H "User-Agent: OSINT-Correlation-Skill" \
     "https://haveibeenpwned.com/api/v3/breachedaccount/target@example.com" \
     -o /tmp/osint/breach-results.json
   ```

### Fase 2 — Normalización de datos

6. **Normaliza todos los datos recopilados en un esquema común.** Crea una estructura JSON unificada que etiquete cada hallazgo con su fuente, marca de tiempo y tipo de dato:

   ```bash
   cat > /tmp/osint/normalize.py << 'EOF'
   import json, csv, sys, os
   from datetime import datetime

   findings = []

   # Normalize Sherlock CSV results
   sherlock_path = "/tmp/osint/sherlock-results.txt"
   if os.path.exists(sherlock_path):
       with open(sherlock_path) as f:
           for row in csv.DictReader(f):
               findings.append({
                   "source": "sherlock",
                   "type": "social_profile",
                   "platform": row.get("name", ""),
                   "url": row.get("url_user", ""),
                   "username": row.get("username", ""),
                   "status": row.get("status", ""),
                   "collected_at": datetime.utcnow().isoformat()
               })

   # Normalize theHarvester JSON results
   harvester_path = "/tmp/osint/harvester-results.json"
   if os.path.exists(harvester_path):
       with open(harvester_path) as f:
           data = json.load(f)
           for email in data.get("emails", []):
               findings.append({
                   "source": "theHarvester",
                   "type": "email",
                   "value": email,
                   "collected_at": datetime.utcnow().isoformat()
               })
           for host in data.get("hosts", []):
               findings.append({
                   "source": "theHarvester",
                   "type": "hostname",
                   "value": host,
                   "collected_at": datetime.utcnow().isoformat()
               })

   # Normalize SpiderFoot results
   sf_path = "/tmp/osint/spiderfoot-results.json"
   if os.path.exists(sf_path):
       with open(sf_path) as f:
           for item in json.load(f):
               findings.append({
                   "source": "spiderfoot",
                   "type": item.get("type", "unknown"),
                   "value": item.get("data", ""),
                   "module": item.get("module", ""),
                   "collected_at": datetime.utcnow().isoformat()
               })

   with open("/tmp/osint/normalized-findings.json", "w") as f:
       json.dump(findings, f, indent=2)

   print(f"Normalized {len(findings)} findings from {len(set(f['source'] for f in findings))} sources")
   EOF
   python3 /tmp/osint/normalize.py
   ```

### Fase 3 — Correlación impulsada por IA

7. **Envía los hallazgos normalizados a un LLM para el análisis de correlación entre fuentes:**

   ```bash
   cat > /tmp/osint/correlate.py << 'PYEOF'
   import json, os
   from openai import OpenAI  # or another supported provider

   client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])

   with open("/tmp/osint/normalized-findings.json") as f:
       findings = json.load(f)

   correlation_prompt = f"""You are an OSINT analyst. Analyze these findings collected
   from multiple sources and produce a correlation report.

   For each identity or entity you detect:
   1. List all linked accounts/profiles with the evidence connecting them.
   2. Assign a confidence score (0.0-1.0) for each linkage based on:
      - Exact username match across platforms (high)
      - Similar usernames with shared metadata (medium)
      - Same email in breach data and registration (high)
      - Co-occurring infrastructure (IP, domain) (medium)
      - Temporal correlation of account creation dates (low-medium)
   3. Identify contradictions or potential false positives.
   4. Flag high-risk exposures (breached credentials, PII leaks, infrastructure overlaps).
   5. Produce a structured JSON report.

   Raw findings:
   {json.dumps(findings[:500], indent=2)}
   """

   response = client.chat.completions.create(
       model="gpt-4o",
       messages=[
           {"role": "system", "content": "You are an expert OSINT analyst specializing in identity correlation and link analysis."},
           {"role": "user", "content": correlation_prompt}
       ],
       temperature=0.1,
       response_format={"type": "json_object"}
   )

   report = json.loads(response.choices[0].message.content)

   with open("/tmp/osint/correlation-report.json", "w") as f:
       json.dump(report, f, indent=2)

   print(json.dumps(report, indent=2))
   PYEOF
   python3 /tmp/osint/correlate.py
   ```

8. **Realiza la resolución de entidades: deduplica y fusiona identidades relacionadas:**

   ```bash
   cat > /tmp/osint/resolve.py << 'PYEOF'
   import json

   with open("/tmp/osint/correlation-report.json") as f:
       report = json.load(f)

   # Extract entities and build a link graph
   entities = report.get("entities", [])
   print(f"Identified {len(entities)} distinct entities")
   for entity in entities:
       name = entity.get("identifier", "unknown")
       confidence = entity.get("confidence", 0)
       links = entity.get("linked_accounts", [])
       risk = entity.get("risk_level", "unknown")
       print(f"  [{confidence:.0%}] {name} — {len(links)} linked accounts — risk: {risk}")
   PYEOF
   python3 /tmp/osint/resolve.py
   ```

### Fase 4 — Elaboración de informes y visualización

9. **Genera un perfil de inteligencia final en Markdown:**

   ```bash
   cat > /tmp/osint/report.py << 'PYEOF'
   import json
   from datetime import datetime

   with open("/tmp/osint/correlation-report.json") as f:
       report = json.load(f)

   md = f"# OSINT Correlation Report\n\n"
   md += f"**Generated:** {datetime.utcnow().isoformat()}Z\n\n"
   md += "## Entity Profiles\n\n"

   for entity in report.get("entities", []):
       eid = entity.get("identifier", "Unknown")
       conf = entity.get("confidence", 0)
       md += f"### {eid} (Confidence: {conf:.0%})\n\n"
       md += "| Source | Platform | Evidence |\n|--------|----------|----------|\n"
       for link in entity.get("linked_accounts", []):
           md += f"| {link.get('source','')} | {link.get('platform','')} | {link.get('evidence','')} |\n"
       md += f"\n**Risk Level:** {entity.get('risk_level', 'N/A')}\n\n"
       for flag in entity.get("flags", []):
           md += f"- ⚠️ {flag}\n"
       md += "\n"

   with open("/tmp/osint/intelligence-profile.md", "w") as f:
       f.write(md)

   print("Report written to /tmp/osint/intelligence-profile.md")
   PYEOF
   python3 /tmp/osint/report.py
   ```

10. **Opcional — Importa el grafo de correlación en Maltego para su visualización:**

    ```bash
    # Export entities as Maltego-compatible CSV for manual import
    cat > /tmp/osint/maltego_export.py << 'PYEOF'
    import json, csv

    with open("/tmp/osint/correlation-report.json") as f:
        report = json.load(f)

    with open("/tmp/osint/maltego-import.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Entity Type", "Value", "Linked To", "Link Label", "Confidence"])
        for entity in report.get("entities", []):
            for link in entity.get("linked_accounts", []):
                writer.writerow([
                    link.get("type", "Alias"),
                    link.get("value", ""),
                    entity.get("identifier", ""),
                    link.get("evidence", ""),
                    link.get("confidence", "")
                ])

    print("Maltego CSV exported to /tmp/osint/maltego-import.csv")
    PYEOF
    python3 /tmp/osint/maltego_export.py
    ```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Correlación entre fuentes | Coincidencia de identificadores (nombres de usuario, correos electrónicos, IP) entre fuentes OSINT independientes para establecer vínculos de entidad |
| Puntuación de confianza | Asignación de una probabilidad de confianza (0.0–1.0) a cada vínculo según la solidez de la evidencia y la corroboración |
| Resolución de entidades | Deduplicación y fusión de registros que se refieren a la misma entidad del mundo real en conjuntos de datos fragmentados |
| Detección de falsos positivos | Uso de razonamiento basado en IA para distinguir coincidencias fortuitas de vínculos de identidad genuinos |
| Inteligencia multivectorial | Combinación de hallazgos de redes sociales, DNS, datos de brechas e infraestructura en un único panorama de amenazas |
| Análisis de vínculos | Examen basado en grafos de las relaciones entre entidades, cuentas e infraestructura |

## Herramientas y sistemas

| Herramienta | Rol en el flujo de trabajo |
|------|-----------------|
| Sherlock | Enumeración de nombres de usuario en más de 400 plataformas sociales |
| theHarvester | Descubrimiento de correos electrónicos, subdominios y hosts a partir de fuentes públicas |
| SpiderFoot | Recopilación OSINT automatizada mediante más de 200 módulos |
| Maltego | Visualización basada en grafos de las relaciones entre entidades |
| API de LLM (GPT-4, Claude, Ollama) | Razonamiento entre fuentes, detección de patrones y puntuación de confianza |
| HaveIBeenPwned | Detección de exposición en brechas y filtraciones de credenciales |

## Escenarios comunes

- **Atribución de actores de amenazas:** Correlaciona un nombre de usuario sospechoso detectado en una campaña de phishing con perfiles de redes sociales, registros de dominios y datos de brechas para construir un perfil de atribución.
- **Mapeo de la superficie de ataque:** Vincula subdominios descubiertos, correos electrónicos y cuentas sociales de empleados para comprender la exposición externa total de una organización.
- **Investigación de amenazas internas:** Cruza las cuentas conocidas de un empleado con la actividad en mercados de la dark web y bases de datos de brechas.
- **Detección de suplantación de marca:** Identifica cuentas en plataformas que imitan a una marca objetivo correlacionando patrones de registro, convenciones de nombres y señales temporales.

## Formato de salida

La salida final consiste en un informe de correlación JSON estructurado y un perfil de inteligencia en Markdown que contiene:

```json
{
  "meta": {
    "target": "targetdomain.com",
    "sources_used": ["sherlock", "theHarvester", "spiderfoot", "hibp"],
    "total_findings": 247,
    "generated_at": "2025-01-15T14:30:00Z"
  },
  "entities": [
    {
      "identifier": "john.target",
      "confidence": 0.92,
      "linked_accounts": [
        {
          "source": "sherlock",
          "platform": "GitHub",
          "value": "john.target",
          "evidence": "Exact username match, bio references targetdomain.com",
          "confidence": 0.95
        }
      ],
      "risk_level": "high",
      "flags": [
        "Credentials exposed in 2 breaches (2022, 2023)",
        "Admin email for targetdomain.com found in public WHOIS"
      ]
    }
  ],
  "contradictions": [],
  "recommendations": []
}
```

## Verificación

- Confirma que cada cuenta vinculada haya sido verificada de forma independiente con al menos dos fuentes antes de asignar una confianza > 0.8.
- Verifica manualmente las correlaciones generadas por IA en una muestra aleatoria (10–20%) para validar la precisión.
- Comprueba que ningún falso positivo derivado de nombres de usuario comunes (por ejemplo, "admin", "test") haya inflado los perfiles de entidad.
- Asegúrate de que las marcas de tiempo de los datos de brechas estén actualizadas y provengan de agregadores confiables.
- Valida que el informe final no incluya datos OSINT obsoletos o retractados.
