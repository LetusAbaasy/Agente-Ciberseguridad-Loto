---
name: dfir-evidence
description: Preserva, procesa, analiza y reporta evidencia digital con flujos reproducibles para AXIOM, FTK, FTK Imager y herramientas DFIR complementarias.
---

# DFIR y tratamiento de evidencia Agente Ciberseguridad Loto

## Resolución obligatoria del workspace

Antes de conservar informes, inventarios o evidencia saneada, ejecuta `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` y utiliza la raíz `workspace` devuelta. No guardes expedientes en una carpeta `resultados` de la raíz del repositorio cuando el workspace configurado sea `.loto-local`.

Consulta [`references/windows-event-logs.md`](./references/windows-event-logs.md) para extracción acotada de EVTX y correlación de eventos.

## Aplicación

Usa esta habilidad para adquisición, preservación, triage, análisis, correlación, timeline, búsqueda, revisión de artefactos y elaboración de informes forenses. La experiencia técnica y esta guía no sustituyen autorización, competencia legal, cadena de custodia institucional ni revisión pericial.

La evidencia se trata como **Restringida** cuando contenga datos personales, credenciales, comunicaciones, información legal o material de investigación; en ausencia de clasificación, trátala como **Confidencial** y detente antes de exponerla a terceros.

## Parada previa obligatoria

Antes de tocar evidencia confirma:

- identificador de caso, autoridad solicitante, custodio, propietario y propósito;
- activo, fuente, zona horaria, ventana y alcance legal/técnico;
- tipo de adquisición permitido: lógica, física, imagen, memoria, nube o exportación;
- herramienta, versión, licencia, estación y almacenamiento aprobados;
- política de cifrado, acceso, retención, divulgación y eliminación;
- si el sistema puede apagarse, aislarse o mantenerse vivo;
- riesgo de cifrado, volatilidad, sincronización remota o alteración automática.

Ante contradicción, pérdida de trazabilidad, evidencia inesperada o riesgo de modificación, detente, preserva estado y escala.

## Wizard de análisis e inventario

Explica qué leerás o ejecutarás y qué resultado puede obtenerse. Reutiliza datos ya aportados y solicita solo lo que falta:

1. Pregunta por la cuestión concreta, el caso, la autorización aplicable y el alcance; no conviertas una plantilla en aprobación.
2. Identifica el archivo de **copia verificada**, formato y procedencia. Comprueba SHA-256 frente al valor de adquisición cuando esté disponible; si no existe, registra la limitación. No proceses el original, discos en vivo ni rutas no autorizadas.
3. Acuerda un destino nuevo, separado de las fuentes, en el espacio de trabajo o en otra ubicación aprobada. Identifica clasificación, permisos, cifrado y retención; el espacio no los proporciona automáticamente.
4. Elige la operación mínima y explica sus límites. Para la herramienta externa pide la ruta real y comprueba su identidad, versión, licencia y compatibilidad cuando corresponda. El usuario descarga o instala las herramientas faltantes y facilita sus rutas. Antes de ejecutar una herramienta, presenta la operación concreta y pide confirmación; no ejecutes instaladores, macros ni archivos de un comprimido por encontrarlos. Evita red y consultas externas; Volatility puede descargar símbolos si se configura para hacerlo.
5. Registra fuente, hashes, herramienta/versión, fecha, parámetros, alcance, errores y datos omitidos. Separa resultados observados de interpretación y pide revisión humana. No envíes evidencia ni resultados a terceros.

El inventario `scripts/New-DfirToolInventory.ps1` recorre las carpetas autorizadas y registra candidatos por extensión y archivos comprimidos, sin ejecutarlos ni abrirlos. Indica límites, errores, enlaces omitidos y cobertura parcial. Un nombre, hash o versión no demuestra integridad, licencia, confianza ni funcionamiento. Seleccionar una unidad completa puede registrar rutas de datos no relacionados; protege el inventario.

Para nuevos informes JSON del inventario DFIR que el usuario quiera recuperar al recrear su espacio, guarda primero el archivo nuevo en `.loto-local\dfir-reports` del paquete, en una ruta que no exista, y ejecuta `scripts\Initialize-LotoWorkspace.ps1` con el espacio configurado para restaurar una copia a `inventario\dfir` o `inventory\dfir`. Informa cualquier conflicto sin sobrescribirlo. No copies ejecutables ni otro software de terceros. La copia no cifra ni sincroniza automáticamente cambios externos; no respalda evidencias o resultados de casos situados en otras carpetas. Respeta las políticas de clasificación y acceso antes de guardar cada informe.

`scripts/Invoke-DfirFileInspection.ps1` procesa una copia local: metadatos básicos y hash de cualquier archivo; texto UTF-8 de hasta 10 MiB para TXT/LOG/CSV/JSON/XML; encabezados sin decodificar de EML UTF-8 de hasta 10 MiB; o hasta 1.000 eventos EVTX como XML mediante `Get-WinEvent` de Windows. Calcula SHA-256 antes y después y rechaza la salida si cambia la copia. No convierte imágenes E01/RAW, PCAP o RAM ni interpreta exportaciones privadas; el texto genérico tampoco valida el significado de un CSV/JSON comercial. La extracción EVTX tiene pruebas con lector simulado, no acredita compatibilidad con todos los registros.

Para PCAP, imágenes E01/RAW, RAM o exportaciones AXIOM/FTK identifica versión y formato y guía el uso local de Wireshark, FTK, Autopsy, Volatility u otra herramienta compatible ya aprobada. Comprueba disponibilidad y ayuda de esa versión; no inventes sintaxis ni afirmes soporte o extracción hasta obtener un resultado verificable. Conserva logs y errores y no descargues símbolos sin aprobación. Para EML, el importador `New-SecurityAssessment.ps1` tiene análisis limitado de encabezados e indicadores, no un parser MIME completo.

## Principios de preservación

1. Trabaja sobre copia verificada; conserva el original sin cambios.
2. Usa bloqueador de escritura cuando aplique y documenta sus pruebas.
3. Calcula al menos SHA-256 en adquisición, transferencia, ingreso y cierre.
4. Registra reloj del examinador, reloj de la fuente, zona horaria y desfase.
5. Mantén bitácora append-only con operador, fecha, acción, herramienta, versión y resultado.
6. Separa adquisición, procesamiento, interpretación y conclusión.
7. Redacta secretos y datos no pertinentes; aplica minimización por diseño.
8. No abras enlaces, adjuntos, macros, ejecutables ni URLs extraídos en un entorno conectado.

## Procesamiento DFIR estructurado

Usa `loto timeline` para normalizar tiempos a UTC, deduplicar eventos, correlacionar ventanas configurables y exportar JSON, JSONL, CSV seguro o STIX. Conserva procedencia e historial de enriquecimientos; una correlación temporal no prueba causalidad.

Usa `loto case-model` para representar actividades, activos, hipótesis y evidencia con relaciones dirigidas, nivel de confianza y contradicciones. Usa `loto collaborate` para comentarios, decisiones y revisión por dos personas. Firma el registro local con Ed25519 solo con claves aprobadas y conserva la verificación junto con la evidencia.

## Flujo de adquisición

### Sistemas vivos

Prioriza volatilidad según el caso: hora, usuarios/sesiones, red, procesos, memoria, claves disponibles, volúmenes, servicios, tareas, logs y almacenamiento. No ejecutes una lista genérica sin justificar el orden y el impacto.

### Medios apagados

Documenta fotografías, conectores, estado, serial, capacidad, bloqueador, errores, sectores, formato, destino y hashes. Conserva logs completos de la herramienta.

### Nube, correo y SaaS

Registra tenant, cuenta de servicio, permisos, filtros, rango temporal, zona horaria, API/versión, paginación, throttling y manifiesto de exportación. No mezcles datos de tenants o custodios.

## Flujo AXIOM

La interfaz y los artefactos dependen de la versión. Verifica la ayuda/licencia instalada y documenta cualquier diferencia.

1. Crear caso con ID, examinador, zona horaria y directorios separados.
2. Añadir únicamente fuentes verificadas; registrar tipo y hash.
3. Seleccionar artefactos proporcionales al objetivo, no “todos” por defecto.
4. Configurar procesamiento, OCR, carving, hashes, contraseñas autorizadas y límites de recursos.
5. Conservar Process Log y errores; no ocultar artefactos fallidos.
6. Revisar Artifact Explorer, Timeline, Connections y búsquedas con criterios guardados.
7. Marcar/taggear hallazgos con fuente, ubicación, tiempo, interpretación y confianza.
8. Exportar únicamente elementos pertinentes, redactados y con manifiesto/hash.
9. Validar hallazgos críticos con una segunda herramienta o lectura del artefacto original.

No afirmes que AXIOM “recuperó” o atribuyó una acción sin distinguir dato parseado, inferencia y corroboración.

## Flujo FTK y FTK Imager

Distingue claramente:

- **FTK Imager:** previsualización y adquisición controlada.
- **FTK:** procesamiento, indexación, filtros, búsqueda, bookmarks, revisión y reporting.

Procedimiento:

1. Crear/adquirir evidencia con formato y fragmentación aprobados.
2. Registrar serial, tamaño, sectores, compresión, errores y hashes.
3. Verificar imagen antes de importar y después de moverla.
4. Configurar caso, zona horaria, indexación y módulos según objetivo.
5. Usar filtros y búsquedas documentadas; guardar consultas relevantes.
6. Crear bookmarks con descripción factual y referencia a la fuente.
7. Exportar con logs, hashes y relación con el ítem original.
8. Corroborar timestamps, deleted files, registry, email y artefactos críticos.

No uses reparación, montaje escritura o recuperación sobre el original.

## Herramientas complementarias

- **Volatility:** memoria; registrar perfil/símbolos, plugins y errores.
- **Autopsy/Sleuth Kit:** sistema de archivos, timeline y módulos ingest.
- **KAPE/Velociraptor:** recolección/triage; validar targets, módulos y destino.
- **Plaso/log2timeline:** timeline normalizado; registrar parsers y zona horaria.
- **Eric Zimmerman tools:** artefactos Windows; conservar versiones y opciones.
- **Wireshark/NetworkMiner:** PCAP; minimizar contenido y proteger credenciales.
- **ExifTool:** metadatos; distinguir ausencia, extracción y manipulación posible.
- **YARA:** clasificación; documentar regla, versión, falsos positivos y alcance.

La disponibilidad de una herramienta no habilita romper cifrado, adivinar contraseñas, acceder a nube, capturar tráfico o tratar datos de terceros.

## Modelo de hallazgo forense

Cada hallazgo incluye:

- ID y título factual;
- fuente, ruta/offset, artefacto y herramienta/versión;
- hash o referencia verificable;
- timestamp original, normalizado, zona y desfase;
- dato observado;
- interpretación separada;
- corroboración y contradicciones;
- confianza: alta, media o baja;
- limitaciones y explicaciones alternativas;
- relación con alcance, pregunta investigativa e impacto;
- revisión humana/pericial requerida.

## Timeline y correlación

No ordenes eventos sin normalizar zona horaria, reloj y semántica del timestamp. Distingue creación, modificación, acceso, registro, recepción, envío, ejecución y parseo. Correlaciona al menos dos fuentes para conclusiones críticas cuando sea posible.

## Reporte

Estructura mínima:

1. Resumen ejecutivo.
2. Autoridad, alcance y preguntas.
3. Evidencia recibida y cadena de custodia.
4. Herramientas, versiones, configuración y hashes.
5. Metodología reproducible.
6. Hallazgos y timeline.
7. IoCs/TTPs y reglas de detección cuando apliquen.
8. Limitaciones, errores y datos no examinados.
9. Conclusiones con nivel de confianza.
10. Anexos: logs, manifiestos, consultas, exports y hashes.

Toda divulgación, decisión legal, atribución, aceptación de riesgo o alteración del ciclo de vida de evidencia requiere aprobación humana.
## Cobertura complementaria de artefactos

Incluye, cuando el alcance lo justifique, navegadores, correo, LNK/Jump Lists, autoruns, contenedores, Linux, Android/iOS, memoria, PCAP, documentos Office/PDF y artefactos cloud. Prioriza extracción estática, hash, timeline y correlación; no ejecutes muestras ni macros. Cada parser debe registrar versión, límites, zona horaria, errores y campos omitidos. El OCR se aplica solo a páginas seleccionadas y sobre copias autorizadas.
