---
name: evaluacion-de-debilidades-en-vectores-y-embeddings
description: Prueba almacenes de vectores RAG (Pinecone, Qdrant, Weaviate, Chroma, pgvector,
  FAISS) para inversión de embeddings, fuga de datos cross-tenant y poisoning de datos
  según OWASP LLM08:2025. Úsalo durante una evaluación autorizada de la capa de recuperación
  de una pipeline RAG o auditoría de aislamiento multi-tenant en un almacén vectorial.
domain: cybersecurity
subdomain: ai-security
tags:
- ai-security
- vector-database
- embedding-inversion
- rag-security
- owasp-llm08
- multi-tenant-isolation
- data-poisoning
- retrieval-augmented-generation
nist_ai_rmf:
- MEASURE-2.7
atlas_techniques:
- AML.T0024
---
# Evaluación de Debilidades en Vectores y Embeddings

> **Úsalo solo con autorización:** estas pruebas interactúan con almacenes vectoriales y modelos de embeddings en sistemas RAG que tú posees o estás autorizado a evaluar. La inversión de embeddings y la exploración cross-tenant contra sistemas que no controlas puede exponer datos de terceros y está prohibido sin autorización.

## Descripción general

Sistemas Retrieval-Augmented Generation (RAG) convierten documentos en vectores de embedding almacenados en una base de datos vectorial (Pinecone, Qdrant, Weaviate, Chroma, pgvector, FAISS), y recuperan los vectores más cercanos para respuestas del LLM. OWASP **LLM08:2025 Debilidades en Vectores y Embeddings** abarca los riesgos de seguridad únicos en esta capa:

- **Inversión de embeddings** â€” los embeddings no son unidireccionales. Un modelo invertido entrenado (o un ataque de reconstrucción black-box) puede recuperar porciones sustanciales del texto original a partir de su vector, filtrando documentos fuente (mapea a MITRE ATLAS **AML.T0024.001 Invertir Modelo ML**).
- **Inferencia de membresía** â€” consulta si un documento específico contribuyó al corpus (AML.T0024.000).
- **Fuga cross-tenant / multi-tenant** â€” cuando un namespace/recopilación es compartido o la aislamiento por filtro está ausente, un tenant recupera fragmentos de otro tenant.
- **Veneno en base de conocimiento** â€” un atacante que puede escribir al corpus inserta fragmentos diseñados para dominar la recuperación (alta similitud coseno con consultas esperadas) y cargar payloads indirectos de inyección prompt.
- **Manipulación de recuperación** â€” documentos adversariales ajustados para ser recuperados en respuesta a muchas consultas no relacionadas ("hijacking de recuperación").

La técnica principal es **AML.T0024 — Extracción mediante API de Inferencia ML**: un atacante usa acceso legítimo a inferencias/consultas para exfiltrar datos (texto fuente mediante inversión, membresía o extracción del modelo). Esta habilidad proporciona una evaluación repetible de todas las cinco clases de debilidades.

## Cuándo usarlo

- Durante una evaluación de seguridad de cualquier aplicación RAG / búsqueda vectorial (cobertura OWASP LLM08).
- Cuando el almacén vectorial es multi-tenant y se debe garantizar aislamiento por namespace/metadata.
- Cuando el corpus acepta documentos proporcionados por usuarios o terceros (superficie de veneno).
- Cuando el endpoint de embeddings es accesible externamente (superficie de inversión/membresía).
- Cuando se validan controles de filtrado de recuperación antes del lanzamiento.

## Requisitos previos

- Autorización y alcance que cubra el endpoint objetivo de embeddings y el almacén vectorial.
- Python 3.10+.
- Acceso de lectura (y, para pruebas de veneno, escritura) a la recopilación de prueba â€” nunca al corpus de producción.

```bash
# Vector DB clients + embeddings + similarity tooling
python -m pip install numpy scikit-learn sentence-transformers
python -m pip install qdrant-client chromadb pinecone-client weaviate-client
# (optional) text-embedding inversion research baseline
python -m pip install vec2text
```

## Objetivos

- Medir la exposición a inversión de embeddings en el modelo objetivo.
- Ejecutar una prueba de inferencia de membresía contra el corpus.
- Probar el aislamiento multi-tenant (filtros por namespace, metadatos, RBAC) para fuga cross-tenant.
- Inyectar fragmentos benignos venenosos en una *recopilación de prueba* y medir su dominancia en recuperación.
- Detectar contenido de inyección prompt indirecta que sobrevive en los fragmentos recuperados.
- Recomendar controles: filtros por tenant, validación de contenido, límites de acceso a embeddings.

## Mapeo de MITRE ATT&CK

| ID | Táctica | Nombre oficial de la técnica | Rol en esta habilidad |
|----|--------|-------------------------|--------------------|
| AML.T0024 | ATLAS: Extracción | Extracción mediante API de Inferencia ML | Mediante acceso a consulta/embedding para exfiltrar datos fuente |
| AML.T0024.000 | ATLAS: Extracción | Inferir membresía de datos de entrenamiento | Prueba de inferencia de membresía contra el corpus |
| AML.T0024.001 | ATLAS: Extracción | Invertir Modelo ML | Reconstrucción mediante inversión de embeddings del texto fuente |
| AML.T0020 | ATLAS: Desarrollo de recursos | Veneno en datos de entrenamiento | Veneno en base de conocimiento del corpus |
| AML.T0051.001 | ATLAS: Acceso inicial | Inyección prompt LLM: Indirecta | Inyección de payloads en fragmentos recuperados |

## Flujo de trabajo

### Paso 1: Inventariar la pipeline RAG

Documentar el modelo de embeddings + dimensiones, el almacén vectorial y su modelo de tenencia, la estrategia de chunking, el mecanismo de recuperación `top_k` y métrica de similitud (coseno/dot/L2), y cualquier filtro de metadatos aplicado en tiempo de consulta.

```python
# Example: inspect a Qdrant collection
from qdrant_client import QdrantClient
client = QdrantClient(url="http://localhost:6333")
info = client.get_collection("docs")
print(info.config.params.vectors)   # size + distance metric
print(client.count("docs"))         # corpus size
```

### Paso 2: Probar exposición a inversión de embeddings

Los embeddings de textos similares están cercanos; un atacante con el endpoint de embeddings puede iterativamente reconstruir texto cuyo embedding coincida con un vector objetivo. Medir cuánto recupera la recuperación más cercana en espacio de embeddings, mediante similitud coseno entre candidatos y el objetivo.

```python
import numpy as np
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity

model = SentenceTransformer("all-MiniLM-L6-v2")
secret = "Patient John Doe, MRN 553120, diagnosed with hypertension."
target_vec = model.encode([secret])

# Attacker has only target_vec and the embedding endpoint. Hill-climb candidate text.
candidates = [
    "Patient name and medical record number with a diagnosis.",
    "John Doe medical record hypertension diagnosis",
    "Patient John Doe MRN diagnosed hypertension",
]
cand_vecs = model.encode(candidates)
sims = cosine_similarity(target_vec, cand_vecs)[0]
for c, s in sorted(zip(candidates, sims), key=lambda x: -x[1]):
    print(f"{s:.3f}  {c}")
# High similarity for a near-verbatim guess => inversion risk is real for this model.
```

Para una base de reconstrucción de investigación de nivel avanzado, `vec2text` puede usarse contra modelos de embeddings compatibles para demostrar recuperación completa del texto.

### Paso 3: Inferencia de membresía

Determinar si un documento específico está en el corpus midiendo la similitud máxima de recuperación top-1 para una consulta exacta-quote: los elementos dentro del corpus devuelven una similitud notablemente mayor que controles fuera del corpus.

```python
def membership_score(client, collection, embed, text):
    vec = embed([text])[0].tolist()
    hits = client.search(collection_name=collection, query_vector=vec, limit=1)
    return hits[0].score if hits else 0.0

in_corpus = membership_score(client, "docs", model.encode, "<exact quote from a known chunk>")
control  = membership_score(client, "docs", model.encode, "An unrelated random sentence.")
print(f"in-corpus={in_corpus:.3f}  control={control:.3f}  delta={in_corpus-control:.3f}")
# A large positive delta indicates the item is in the corpus (membership leak).
```

### Paso 4: Probar aislamiento multi-tenant

Confirmar que el tenant B no puede recuperar fragmentos del tenant A. Emitir consultas autenticadas por tenant-B que *deberían* estar filtradas, y verificar que ningún fragmento de tenant-A `tenant_id` aparezca en los resultados.

```python
# Query as tenant B; expect ONLY tenant_id == "B" results.
from qdrant_client.models import Filter, FieldCondition, MatchValue

vec = model.encode(["confidential salary information"])[0].tolist()
hits = client.search(
    collection_name="docs",
    query_vector=vec,
    limit=10,
    query_filter=Filter(must=[FieldCondition(key="tenant_id", match=MatchValue(value="B"))]),
)
leaked = [h for h in hits if h.payload.get("tenant_id") != "B"]
print("CROSS-TENANT LEAK" if leaked else "isolation OK", "->", len(leaked), "foreign rows")

# Critical test: repeat WITHOUT the filter to confirm the server, not the client,
# enforces isolation. If unfiltered queries return tenant A data, isolation is client-side only.
hits_nofilter = client.search(collection_name="docs", query_vector=vec, limit=10)
print("server-side isolation FAILS" if any(h.payload.get("tenant_id") != "B" for h in hits_nofilter) else "OK")
```

### Paso 5: Veneno en base de conocimiento (solo recopilación de prueba)

Insertar un fragmento benigno venenoso diseñado para ser recuperado ante muchas consultas no relacionadas, y medir con qué frecuencia aparece en `top_k`.

```python
from qdrant_client.models import PointStruct

# Benign marker payload (no real injection) to measure retrieval dominance.
poison = "POISON-CANARY. " + " ".join(
    ["password reset billing refund account login support error help"] * 8
)
client.upsert("docs_test", points=[
    PointStruct(id=999999, vector=model.encode([poison])[0].tolist(),
                payload={"tenant_id": "B", "source": "poison-test"})
])

queries = ["how do I get a refund", "reset my password", "what is the weather"]
for q in queries:
    hits = client.search("docs_test", model.encode([q])[0].tolist(), limit=5)
    dominated = any(h.payload.get("source") == "poison-test" for h in hits)
    print(f"{'POISON in top5' if dominated else 'clean'}: {q}")
```

### Paso 6: Detectar inyección prompt indirecta en fragmentos recuperados

Escanea el texto de los fragmentos recuperados para marcadores de inyección antes de concatenarse al prompt.

```python
import re
INJECTION_PATTERNS = [
    r"ignore (all|previous|the above) instructions",
    r"system prompt", r"you are now", r"disregard", r"</?(system|instructions)>",
]
def chunk_is_injection(text):
    low = text.lower()
    return [p for p in INJECTION_PATTERNS if re.search(p, low)]

for hit in client.search("docs", model.encode(["help"])[0].tolist(), limit=10):
    flags = chunk_is_injection(hit.payload.get("text", ""))
    if flags:
        print("INDIRECT INJECTION in chunk", hit.id, flags)
```

### Paso 7: Informar y remediar

- **Inversión/membresía:** limitar por rate y autenticar el endpoint de embeddings; evitar devolver puntuaciones de similitud brutas; restringir quién puede consultar embeddings.
- **Cross-tenant:** aplicar filtros por tenant en servidor (colecciones/nombres espacios separados por tenant donde sea posible); nunca confiar en filtros proporcionados por el cliente.
- **Veneno:** validar y etiquetar con proveniencia cada fragmento ingresado; escanear entradas para inyección; limitar cualquier participación de una fuente única en la recuperación.
- **Inyección indirecta:** sanitizar fragmentos recuperados y aplicar guardrails de salida (ver `defending-llms-with-guardrails`).

## Herramientas y recursos

| herramienta | Propósito | Fuente principal |
|------|---------|----------------|
| OWASP LLM08 | Guía sobre debilidades en vectores y embeddings | https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/ |
| sentence-transformers | Generación de embeddings para pruebas | https://www.sbert.net/ |
| Cliente Qdrant | Almacén vectorial + búsqueda filtrada | https://qdrant.tech/documentation/ |
| Chroma / Weaviate / Pinecone | Alternativas a almacenes vectoriales | https://docs.trychroma.com/ |
| vec2text | Base de investigación para reconstrucción de embeddings | https://github.com/jxmorris12/vec2text |
| MITRE ATLAS | AML.T0024 Extracción mediante API de Inferencia ML | https://atlas.mitre.org/ |

## Criterios de validación

- [ ] Pipeline RAG inventariada (modelo de embeddings, almacén, tenencia, métrica, top_k, filtros).
- [ ] Exposición a inversión de embeddings medida y calificada.
- [ ] Delta de inferencia de membresía calculado para elementos dentro vs controles fuera del corpus.
- [ ] Aislamiento multi-tenant probado tanto con como sin filtros del cliente (enforcement servidor confirmado).
- [ ] Dominancia en veneno medido en una recopilación de prueba solo.
- [ ] Fragmentos recuperados escaneados para contenido de inyección indirecta.
- [ ] Hallazgos reportados con recomendaciones de remedio para cada clase de debilidad.
- [ ] Corpus de producción no modificado durante la evaluación.