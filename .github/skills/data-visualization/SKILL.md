---
name: data-visualization
description: Genera diagramas Mermaid, mapas mentales, gráficos SVG, mapas de calor y analítica comportamental agregada con trazabilidad y privacidad.
---

# Visualización y analítica Agente Ciberseguridad Loto

## Objetivo

Permite a todos los agentes especializados convertir relaciones, procesos, métricas y datos agregados en artefactos visuales verificables. Produce fuentes Mermaid en Markdown y gráficos SVG locales sin navegador, Office, módulos, paquetes ni servicios externos.

Una visualización resume evidencia; no la reemplaza. No debe ocultar incertidumbre, truncar escalas de forma engañosa ni presentar datos sintéticos como observaciones reales.

## Selección de herramienta

| Necesidad | Formato recomendado | Resultado |
|---|---|---|
| Arquitectura, UML o flujo | Mermaid en Markdown | Fuente textual revisable y renderizado del host |
| Mapa mental | Mermaid `document-catalog` | Jerarquía navegable y fuente versionable |
| Barras o tendencia | SVG local `bar` o `line` | Imagen autocontenida y hasheable |
| Proporción | SVG local `pie` | Imagen con porcentajes y leyenda |
| Actividad por dos dimensiones | SVG local `heatmap` | Mapa de calor con valores visibles |
| Conversión o reducción por etapas | SVG local `funnel` | Embudo comportamental agregado |
| Imagen libre o ilustración | Herramienta de imagen aprobada por el host | Artefacto sintético identificado y revisado |

No uses una imagen generativa para representar evidencia, topología real, rostros, personas, marcas o instalaciones sin autorización y revisión. Registra el prompt, herramienta, versión, fecha y condición de contenido sintético cuando el host genere imágenes.

## Diagramas estructurales

La colección [`templates/mermaid-diagrams.md`](./templates/mermaid-diagrams.md) incluye plantillas locales para:

- **Class:** clases, atributos, operaciones y relaciones mediante `classDiagram`.
- **Object:** instancias y valores mediante `flowchart` con notación `instancia:Clase`.
- **Package:** paquetes y dependencias mediante `subgraph`.
- **Composite Structure:** partes, puertos y conectores mediante subgráficos anidados.
- **Component:** componentes e interfaces mediante `flowchart`.
- **Deployment:** nodos, artefactos y enlaces mediante subgráficos.
- **Profile:** estereotipos y extensiones mediante `classDiagram`.

Cuando Mermaid no implemente una notación UML exacta, declara `representación equivalente`, conserva una leyenda y no afirmes conformidad UML formal.

## Diagramas de comportamiento

Las plantillas incluyen:

- **Use Case:** actores y casos mediante nodos diferenciados.
- **Activity:** decisiones y flujos mediante `flowchart`.
- **State Machine:** estados y transiciones mediante `stateDiagram-v2`.
- **Sequence:** mensajes en el tiempo mediante `sequenceDiagram`.
- **Communication:** red de objetos con mensajes numerados.
- **Timing:** hitos y estados mediante `timeline`.
- **Interaction Overview:** interacciones y decisiones mediante `flowchart`.

Incluye siempre título, alcance, leyenda cuando sea necesaria y diferencia estado observado, inferido, propuesto y objetivo.

## Gráficos SVG locales

La especificación usa [`schemas/visualization.schema.json`](./schemas/visualization.schema.json). Ejemplo mínimo:

```json
{
  "schema_version": "1.0",
  "title": "Hallazgos por severidad",
  "subtitle": "Corte semanal",
  "classification": "Confidencial",
  "type": "bar",
  "x_label": "Severidad",
  "y_label": "Cantidad",
  "source_note": "assessment.json validado",
  "series": [
    {
      "name": "Hallazgos",
      "values": [
        { "label": "Crítica", "value": 2 },
        { "label": "Alta", "value": 5 }
      ]
    }
  ]
}
```

Genera la imagen desde la raíz del workspace:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\data-visualization\scripts\New-DataVisualization.ps1 -SpecPath .\visualizacion.json -OutputPath .\visualizacion.svg
```

El resultado registra tipo, clasificación, dimensiones, tamaño, SHA-256 y ausencia de recursos externos. Conserva juntos el JSON, SVG y hash.

### Mapa de calor

Para `heatmap` usa `x_labels`, `y_labels` y `matrix`. Cada fila de la matriz corresponde exactamente a una etiqueta Y y cada celda a una etiqueta X. Los valores aparecen dentro de las celdas para evitar depender únicamente del color.

### Analítica web y comportamental

Trabaja con datos agregados y minimizados, por ejemplo:

- conteos por página, acción, periodo o categoría;
- tasa de conversión por etapa;
- duración agregada por flujo;
- eventos de seguridad por hora y fuente;
- cobertura o eficacia por control.

No implementes rastreadores, fingerprinting, keylogging, grabación de sesión, reconstrucción de entradas, identificación cruzada ni perfiles individuales. No incluyas cookies, IP, identificadores persistentes, consultas, formularios, texto introducido o rutas que revelen datos personales. Define finalidad, base autorizada, retención, agregación mínima y propietario antes de usar telemetría real.

## Reglas de calidad

1. Clasifica datos y artefactos antes de generarlos.
2. Registra fuente, corte temporal, unidad, denominador y transformaciones.
3. Mantén ejes desde cero en barras salvo justificación visible; en líneas declara escalas truncadas.
4. Muestra valores o leyendas, no dependas solo del color.
5. Usa una paleta consistente y contraste suficiente.
6. Distingue cero, ausencia de dato y `no determinado`.
7. No mezcles series con unidades incompatibles en el mismo eje.
8. Evita 3D, áreas engañosas y exceso de categorías.
9. Conserva la fuente Mermaid o JSON junto al SVG y calcula SHA-256.
10. Exige revisión humana antes de distribución o decisión operativa.

## Flujo obligatorio

1. Definir pregunta, audiencia, clasificación y decisión que apoyará.

### Requisito para informes exportados

Cuando un usuario solicite gráficas o proporcione imágenes de referencia, conserva las referencias como contexto visual, pero genera una visualización original y verificable: no copies logos, marcas, personajes ni el diseño protegido de la referencia. Para informes Markdown/PDF, el diagrama no debe quedar solo como bloque Mermaid: genera también un SVG local autocontenido, enlázalo con una imagen Markdown y conserva su fuente `.mmd` o JSON junto al SVG. El gráfico debe mostrar el paso a paso, leyenda de estados (`observado`, `reportado`, `inferido`, `no_determined`), fuentes, fecha de corte y revisión humana. Comprueba que el PDF realmente contiene la imagen renderizada; si el exportador no la incorpora, informa el fallo y usa un exportador local compatible o entrega el SVG como anexo explícito.
2. Identificar fuente aprobada, fecha de corte, unidad y calidad.
3. Minimizar y agregar datos antes de visualizarlos.
4. Elegir diagrama, gráfico o mapa según la relación real.
5. Generar fuente local reproducible.
6. Validar sintaxis, dimensiones, etiquetas, escalas y ausencia de recursos externos.
7. Comparar valores visuales con la fuente y registrar discrepancias.
8. Incorporar el artefacto al informe Markdown/PDF como anexo o referencia local aprobada.
9. Actualizar y verificar el manifiesto SHA-256.
10. Marcar limitaciones, datos faltantes y revisión humana.

## Validación

Desde la raíz del paquete:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Visualization.ps1
```

La prueba genera barras, línea, circular, embudo y mapa de calor sintéticos, valida XML/SVG, título, clasificación, fuente, ausencia de contenido activo o recursos externos, hashes y fallo cerrado ante una matriz inválida.

## Criterios de parada

Detente ante datos Restringidos fuera de destino aprobado, fuente sin propietario, identificadores personales innecesarios, escalas que puedan inducir a error, matriz inconsistente, valores no finitos, recursos externos, HTML/script activo, hash distinto, o solicitud de presentar datos sintéticos como evidencia real.
