[English](INSTALL.md) | [Español](INSTALL.es.md)

# Instalación local

**Clasificación de distribución:** Paquete público; los datos privados de casos permanecen excluidos

## Prerrequisito funcional

- Visual Studio Code y GitHub Copilot Chat o Cline configurado para usar el workspace.
- Python 3.10+ (biblioteca estándar) para la instalación y sincronización multiplataforma con `loto`.
- Windows PowerShell 5.1 solo como compatibilidad heredada para los scripts `.ps1` en Windows.

## Uso directo con Copilot

Abra la raíz de este proyecto como workspace en VS Code. Los agentes, habilidades, governance, documentación y scripts ya están incluidos y conservan sus rutas relativas; no es necesario copiarlos a otro directorio. Confirme que los perfiles aparecen en Copilot Chat.

## Uso directo con Cline

Abra la raíz del proyecto como workspace y use las definiciones de `.clinerules/agents`, `.clinerules/skills` y `.clinerules/hooks`. El contenido compartido se mantiene en `.github`; después de modificarlo, actualice y valide el espejo con la CLI multiplataforma:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
```

En Windows siguen disponibles los scripts heredados `scripts/Sync-LotoClineRules.ps1` y `scripts/Test-LotoClineSync.ps1`.

El propietario del proyecto reporta una prueba manual satisfactoria con Cline, LM Studio, un modelo de Hugging Face y Nemotron 3 Nano 4B. Configure proveedor, endpoint/modelo y credenciales en las preferencias locales del host; no añada tokens, endpoints privados ni archivos de configuración personales al repositorio. No se registraron versiones ni parámetros del ensayo, y esta prueba de inferencia no valida el hook de privacidad.

## Instalación multiplataforma en otro workspace (`loto install`)

Desde la raíz del paquete, en Linux, macOS o Windows (sin requerir PowerShell 5.1):

```bash
python -m loto install --source . --workspace "./workspace-destino" --profile Production --dry-run --all-editors
python -m loto install --source . --workspace "./workspace-destino" --profile Production --all-editors
```

Comportamiento predeterminado:

- exige que el workspace destino exista y comprueba todos los conflictos antes de copiar;
- si cualquier archivo destino ya existe, cancela sin modificar el workspace (salvo con `--force`);
- crea únicamente carpetas internas necesarias;
- instala agentes, habilidades, hooks y workflows en `.github`, y una copia completa del paquete en `.github/loto`;
- no escribe fuera de `.github` salvo los archivos de editores si se indica `--sync-editor` o `--all-editors`.

En Windows PowerShell 5.1 sigue disponible el script heredado `scripts/Install-AgenteCiberseguridadLoto.ps1` (y su vista previa `-WhatIf`).

`--force` / `-Force` permite sobrescribir conflictos, pero requiere revisión humana, respaldo o control de versiones y plan de reversa. No es el valor predeterminado.

## Instalación manual para Copilot

Use `loto install` (o `Install-AgenteCiberseguridadLoto.ps1` en Windows) para mantener juntas las referencias y la copia del paquete. Copiar solo `.github/agents` o `.github/skills` no es una instalación completa. Después, abra o recargue el workspace y confirme que aparecen los perfiles. La ejecución operativa de `loto install` en hosts Linux/macOS sigue pendiente de validación real.

## Consulta local del compendio document knowledge

La habilidad incluye la colección autorizada para este proyecto privado, su índice y las fichas e instantáneas Kali. El instalador copia estos datos en las habilidades y en el paquete `.github/loto`; revise espacio, permisos y derechos del workspace destino. No publique ni redistribuya el contenido sin autorización adicional. Las rutas de `governance`, `docs` y `scripts` de los agentes instalados se resuelven desde `.github/loto`, no desde el directorio de trabajo de la terminal.

Consulte los índices portables incluidos:

```powershell
$skill = ".github/skills/document-knowledge"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill/scripts/Search-DocumentIndex.ps1" -Query "como usar httpx" -IndexPath "$skill/knowledge/tool-references/guides-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill/scripts/Search-DocumentIndex.ps1" -Query "como usar nmap" -IndexPath "$skill/knowledge/tool-references/wsl-v2-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill/scripts/Search-DocumentIndex.ps1" -Query "nmap" -IndexPath "$skill/knowledge/tool-references/wsl-v2-index.json"
```

Los índices JSON/OCR históricos pueden carecer de hashes de origen. La línea base comprueba cambios posteriores, pero no demuestra correspondencia histórica; abra el documento de origen y confirme su contenido. `wsl-v1-index.json` se conserva para comparación histórica; las rutas, versiones y hashes WSL no garantizan el estado actual.

Para regenerar los índices de fichas e instantáneas incluidas después de modificarlas:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Update-ToolReferenceIndexes.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/Update-Manifest.ps1 -Mode Create -Classification Confidencial
```

Para crear un índice JSON/OCR desde documentos autorizados proporcionados por el usuario, use `Build-DocumentIndex.ps1` con Tesseract y Poppler disponibles o indique `-TesseractPath`, `-PdfInfoPath`, `-PdfToTextPath` y `-PdfToPpmPath`. Revise los archivos omitidos y regenere el manifiesto después.

Los siguientes comandos son para crear índices adicionales de otras colecciones autorizadas, fuera del proyecto; no sustituyen automáticamente el índice incluido.

Requisitos locales para extraer texto de PDF e imágenes:

- Tesseract OCR, con los datos de idioma requeridos (por ejemplo, `eng` o `eng+spa`).
- Poppler (`pdfinfo`, `pdftotext` y `pdftoppm`) para PDF y páginas escaneadas.
- Windows PowerShell 5.1; no se requieren módulos de PowerShell adicionales.

Los ejecutables deben estar en `PATH` o se pueden indicar mediante los parámetros `-TesseractPath`, `-PdfInfoPath`, `-PdfToTextPath` y `-PdfToPpmPath`. El usuario los instala desde una fuente aprobada y facilita sus rutas; los scripts no acceden a Internet ni descargan dependencias.

Al instalar el paquete o inicializar el espacio, la salida incluye `OcrDependencies` u `ocr_dependencies`: comprueba los cuatro ejecutables y el modelo `eng` en el entorno Windows actual, sin instalar ni bloquear el uso del proyecto si faltan. Para comprobar también español:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Test-DocumentKnowledgeEnvironment.ps1 -DependenciesOnly -OcrLanguages eng+spa
```

El diagnóstico consulta los ejecutables disponibles en `PATH` y los idiomas de Tesseract; no prueba la calidad de OCR ni garantiza que se necesiten todos los programas para cada archivo. Imágenes requieren Tesseract; PDF con texto requieren `pdfinfo` y `pdftotext`, y PDF escaneados también `pdftoppm` y Tesseract. WSL y Windows tienen instalaciones independientes. Tras instalar o cambiar variables de entorno, reinicie VS Code o abra una terminal nueva. La [documentación oficial de Tesseract](https://tesseract-ocr.github.io/tessdoc/Installation.html) explica sus modelos y enlaza el instalador Windows de UB Mannheim.

Genere el índice fuera del repositorio y de la carpeta fuente:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Build-DocumentIndex.ps1 -SourceRoot "$env:USERPROFILE/Downloads/document knowledge" -OutputPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/document-catalog/document-catalog-content-index.json" -OcrLanguages eng
```

Busque los términos de interés; los resultados incluyen ruta y página cuando existe:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Search-DocumentIndex.ps1 -Query "nmap detección de servicios" -IndexPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/document-catalog/document-catalog-content-index.json"
```

Las fichas locales de herramientas verificadas pueden mantenerse en una carpeta privada independiente del compendio y consultarse con su propio índice:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Build-DocumentIndex.ps1 -SourceRoot "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-guides" -OutputPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-guides-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Search-DocumentIndex.ps1 -Query "como usar httpx" -IndexPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-guides-index.json"
```

Estas rutas externas son opcionales y distintas de las fichas incluidas. La búsqueda presenta el hash indexado y `source_integrity`: una fuente modificada o ausente no debe citarse como vigente. Un hash coincidente solo verifica el archivo local, no la versión instalada de una herramienta remota. Las fichas con fecha deben contrastarse con el entorno real y mantenerse privadas. No interprete como instalado todo nombre incluido en una lista de herramientas de Kali o Parrot.

Para inventariar el listado de herramientas solicitado en una distribución Debian/Kali activa de WSL, con Python 3, `man` y `dpkg-query` instalados en esa distribución, genere un nuevo directorio privado vacío:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/Export-WslToolReferences.ps1 -Distribution kali-linux -OutputDirectory "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-wsl-references-v2"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Build-DocumentIndex.ps1 -SourceRoot "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-wsl-references-v2" -OutputPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/knowledge/kali-wsl-references-v2-index.json"
```

El primer comando rechaza un directorio ya existente: para una nueva instantánea use otro nombre y conserve o archive la anterior; indique la nueva ruta al consultar. La recopilación usa metadatos de paquetes, `man -w` y hashes de manuales y documentos de paquete disponibles; no ejecuta las herramientas ni copia sus manuales. Las fichas son referencias fechadas, no tutoriales completos. Consulte las fuentes disponibles en WSL al responder y contraste sus hashes; si no hay fuente adecuada o la herramienta no se encuentra bajo ese nombre, declárelo. El índice es específico de la distribución consultada y no demuestra cobertura de Parrot.

Después de añadir o modificar fuentes, actualice solo las entradas afectadas (comparación SHA-256). La copia anterior del índice se conserva como respaldo con sufijo `.bak.YYYYMMDDTHHMMSSfffZ`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Update-DocumentIndex.ps1 -SourceRoot "$env:USERPROFILE/Downloads/document knowledge"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Test-DocumentKnowledgeEnvironment.ps1 -SourceRoot "$env:USERPROFILE/Downloads/document knowledge"
```

La primera actualización de un índice antiguo v1 crea una línea base de hashes sin reindexar sus documentos ni detectar cambios históricos. Las fuentes desaparecidas se conservan dentro del índice y se reportan; no se borran los originales. Si un archivo modificado supera los límites o no puede procesarse, la actualización falla sin reemplazar el índice anterior. El diagnóstico local muestra dependencias, idiomas OCR, antigüedad y discrepancias; no instala ni descarga herramientas.

Los índices contienen texto derivado y se clasifican como Confidenciales: la copia incluida está autorizada solo para el proyecto privado; no la publique ni distribuya sin revisión de derechos. La OCR puede perder etiquetas, flechas y relaciones visuales; abra el archivo original para confirmar el contexto. La cobertura está limitada a los materiales existentes en la colección. La búsqueda no ejecuta comandos ni otorga autorización; para una sintaxis exacta, contraste con la ayuda de la versión instalada.

## Consulta externa controlada

- Los controles operativos originales están incluidos y se consultan con `Search-Catalog.ps1`. El índice derivado document knowledge incluido es solo para el proyecto privado.
- Para lectura de primera mano sin extraer texto, use el inventario de metadatos opcional desde una carpeta document knowledge **legalmente autorizada**, fuera tanto del paquete como de la carpeta fuente:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Update-DocumentInventory.ps1 -SourceRoot "$env:USERPROFILE/Downloads/document knowledge" -OutputPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/document-catalog/inventory.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/skills/document-knowledge/scripts/Search-Catalog.ps1 -Query "wireshark" -InventoryPath "$env:LOCALAPPDATA/AgenteCiberseguridadLoto/document-catalog/inventory.json"
```

- El script registra rutas, tamaños y hashes; no copia ni analiza imágenes o PDF. La colección consultada no declara licencia de redistribución. No agregue estos metadatos al repositorio público.
- La inteligencia de vulnerabilidades busca primero fuentes locales, después habilidades/documentación empaquetadas y finalmente fuentes Públicas de Internet cuando el host dispone de una herramienta web segura.
- La habilidad `data-visualization` queda instalada dentro de `.github` y puede generar Mermaid o SVG local. Para SVG use su JSON de entrada y `New-DataVisualization.ps1`; no requiere navegador ni transmite datos.
- El paquete no incluye navegador, cliente API ni feeds. En una solicitud explícita de validación actual, el agente puede consultar automáticamente por HTTPS los catálogos generales, el fabricante identificado, CERT/CSIRT, KEV y EPSS usando solo identificadores Públicos, tras ejecutar el filtro local; no envía evidencia interna ni consulta fabricantes no relacionados.
- Las herramientas mencionadas por los agentes no forman parte del paquete. Su ausencia limita ejecución, no la carga de los perfiles.
- No agregue secretos, evidencia o datos personales al paquete ni los incluya en consultas externas. Esta copia del paquete es Confidencial; cada expediente de trabajo debe clasificarse por el contenido que incorpore.

## Alternativa WSL a HexStrike

El usuario elige WSL o HexStrike y los agentes aplican `execution-coordination`. El objetivo y la acción deben estar autorizados; no se eluden denegaciones cambiando de canal. Instalar el proyecto no instala Kali ni herramientas en WSL.

Configura y aprueba previamente el registro común descrito en [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md). La plantilla se entrega deshabilitada y no autoriza destinos; el validador comprueba solo la estructura y vigencia declarada.

Al iniciar con un saludo como «Hola», el agente principal se presenta brevemente e inicia la guía: reutiliza el espacio configurado o pregunta dónde crearlo si todavía no existe. La ubicación elegida contiene plantillas y ejemplos ficticios, autorizaciones, resultados e inventario; el proyecto conserva su ruta y el idioma de carpetas en `.loto-local/workspace.json`. Dentro del proyecto el espacio debe estar bajo `.loto-local`; también puede estar fuera. `.loto-local` se excluye del instalador y del manifiesto del paquete y se ignora en Git, pero no se cifra ni limita sus permisos automáticamente.

Una carpeta absoluta externa es válida aunque se encuentre en la misma unidad que el proyecto; no tiene que estar dentro de `.loto-local`. Se necesitan permisos de escritura; se rechazan enlaces y se admiten puntos CLOUD disponibles localmente. Si el agente sigue solicitando una subcarpeta interna, compruebe que esté usando la versión actual del paquete y recargue VS Code; una instalación previa contiene copias independientes que deben actualizarse.

Después de elegir el espacio, el agente pregunta qué se desea hacer si la tarea aún no está indicada y explica las plantillas relevantes. Guía cada paso en lenguaje sencillo y pide solo el siguiente dato necesario. Puede acompañar el llenado usando respuestas proporcionadas por el usuario, sin firmar ni inventar autorizaciones. No se requiere plantilla para una consulta informativa. Los permisos del host, la disponibilidad de herramientas y la autorización del objetivo siguen siendo necesarios cuando corresponda.

Todos los perfiles comparten una guía proactiva para consultas, habilidades, inventario y ejecución: reutilizan el contexto, anticipan necesidades, presentan opciones pertinentes y comunican el estado comprobado ante demoras o errores. Estas son instrucciones para el agente, no una garantía de comportamiento del host. Para un espacio nuevo, el wizard consulta el perfil `Lab` o `Production` si no se ha elegido. En uso manual `-Profile` lo selecciona; si se omite para un espacio nuevo, se usa `Production`. Cuando se inicializa un espacio nuevo sin `-Profile`, el asistente pregunta al usuario si desea `Lab` o `Production` y muestra la política elegida. La instalación y la inicialización muestran en su resultado JSON el perfil, su descripción y la política efectiva para que el usuario pueda comprobarla antes de continuar. Para cambiarlo en el mismo espacio, ejecute el inicializador con la ruta existente y `-Profile Lab` o `-Profile Production`; los demás campos se conservan. `Lab` habilita automatización amplia solo dentro de un laboratorio aislado, autorizado y reversible; no autoriza producción ni terceros. `Production` mantiene validaciones y autorizaciones por operación. `authorization_mode` informa el régimen aplicable y el agente debe detenerse si faltan las condiciones del laboratorio o las autorizaciones requeridas.

El agente usa el idioma explícitamente elegido o lo infiere del saludo si es claro; si no lo es, pregunta. Explica la elección antes de crear las carpetas. En español se llaman `plantillas`, `autorizaciones`, `resultados`, `inventario` e `historial-chats`; en inglés, `templates`, `authorizations`, `results`, `inventory` y `chat-history`. Dentro de `inventario` o `inventory` también crea `dfir`. Todos los nombres de estas carpetas están en minúsculas. El idioma guardado determina las rutas posteriores, aunque la conversación cambie de idioma. Los nombres y contenidos de las plantillas no se traducen. En uso manual, `-Language es` o `-Language en` selecciona las carpetas; si se omite para un espacio nuevo, se usa español.

En la carpeta de plantillas se copian los siete formularios DOCX, las tres plantillas JSON/YAML y los ejemplos Mermaid. En autorizaciones se copia un DOCX diligenciado con un caso ficticio de OWASP ZAP; allí permanecen las aprobaciones y expedientes reales. En resultados los agentes guardan por caso los informes, registros de ejecución, salidas, evidencias saneadas y hashes, salvo que el usuario indique otra ubicación. Los ejemplos no son aprobaciones. El registro JSON se entrega deshabilitado y el agente guía su llenado con datos reales.

En `inventario` o `inventory` el usuario puede guardar documentos, correos, imágenes o exportaciones CMDB para consultas locales. Solo se leen archivos pertinentes y compatibles con las herramientas disponibles; el agente informa errores y no ejecuta su contenido. No hay indexación, verificación, cifrado ni gestión de permisos automáticos; controle los datos sensibles y sus accesos.

Al volver a inicializar un espacio existente se agregan los archivos faltantes sin sobrescribir ni borrar los anteriores; las copias antiguas permanecen donde estaban. Una carpeta de inventario existente con mayúsculas se renombra a minúsculas, conservando su contenido. Si un caso necesita evidencias, se puede crear una subcarpeta dentro de su carpeta de resultados, sin imponer carpetas adicionales a todos los usuarios.

Para cambiar posteriormente el espacio, pídaselo al agente y confirme la nueva ruta: el inicializador admite `-ChangeWorkspace`. No mueve ni elimina los archivos del espacio anterior.

## Laboratorios locales

Para inventariar máquinas de VirtualBox y boxes Vagrant y preparar laboratorios Ubuntu o Windows, consulte [VAGRANT-LABS.md](VAGRANT-LABS.es.md). Con confirmación, el agente puede instalar Vagrant y VirtualBox si faltan y desplegar las máquinas. Las herramientas DFIR externas las instala el usuario y proporciona sus rutas.

## Análisis forense local

El perfil DFIR pregunta únicamente por los datos faltantes: objetivo, autorización, copia verificada, formato, destino y herramienta. Antes de ejecutar software externo solicita confirmación para la operación concreta; consulte los controles de [`dfir-evidence`](../.github/skills/dfir-evidence/SKILL.md).

`scripts/New-DfirToolInventory.ps1` inventaría candidatos por extensión sin ejecutar programas ni abrir comprimidos. Con `-Paths` se indican rutas absolutas autorizadas y con `-OutputPath` un archivo nuevo fuera de las fuentes; `-MaxDepth` y `-MaxFiles` limitan el recorrido, y `-ReadVersion` y `-ComputeHash` son opcionales. `partial`, incidencias y directorios omitidos deben revisarse. El inventario puede revelar nombres y rutas privadas: la carpeta no cifra ni configura permisos.

El inicializador restaura informes JSON guardados previamente en `.loto-local/dfir-reports` del proyecto a `inventario/dfir` o `inventory/dfir`, sin copiar ejecutables ni sobrescribir archivos. Si un archivo existente difiere, devuelve `initialized_with_conflicts` y su ruta. El agente guarda allí primero los nuevos informes recuperables y después ejecuta el inicializador para copiarlos al espacio. No se sincronizan automáticamente las modificaciones externas ni se respaldan resultados de otras carpetas. `.loto-local` no se cifra y está excluida de Git, del manifiesto y del instalador; una instalación independiente no recibe automáticamente esos informes.

`scripts/Invoke-DfirFileInspection.ps1` acepta `-InputPath`, `-OutputPath` y `-Format metadata|text|eml|evtx`. Opera sobre una copia de archivo, no sobrescribe la salida y registra SHA-256 antes y después; admite `-WhatIf`. Texto y EML requieren UTF-8 y no pueden superar 10 MiB. EML solo exporta encabezados sin decodificar; EVTX usa `Get-WinEvent` y `-MaxEvents` entre 1 y 1.000 (100 predeterminado). PCAP, E01/RAW, RAM y formatos comerciales necesitan herramientas externas compatibles y aprobación; no son analizados por este script. No se ha comprobado el lector EVTX con todos los archivos o versiones de Windows.

## Uso de SOC Triage

Agente Ciberseguridad Loto enruta alertas y respuesta al skill `soc-incident-triage` y al perfil Blue Team. Para texto inerte y extracción de indicadores usa `safe-threat-deobfuscation`; DFIR participa cuando haya evidencia que preservar. El `soc-specialist-committee` estructura una revisión con disensos antes de decisiones de alto impacto, pero no ejecuta acciones ni sustituye la aprobación humana.

En un caso técnico completo con contenido sospechoso, el orden es desofuscación estática → triage SOC → comité antes de la recomendación de alto impacto. Sin contenido sospechoso, inicia directamente con triage. Para una petición puntual —por ejemplo, clasificar una alerta— el skill correspondiente puede usarse sin invocar todos los demás.

Las utilidades `Extract-StaticIndicators.ps1` y `Measure-SocSeverity.ps1` funcionan localmente con PowerShell 5.1. No requieren Python, no ejecutan muestras y no usan red. Trata IOCs como candidatos y el puntaje como orientación; usa la matriz institucional, registra incertidumbre y revisa `docs/VALIDATION.md` antes de probarlas.

## Plantillas Word y governance

No se requiere Microsoft Word para verificar el paquete. Los DOCX son OOXML estándar y se validan con `scripts/Test-Docx.ps1`. Word puede usarse posteriormente para diligenciar una copia de trabajo aprobada.

Conserve `docs/word-templates` y `governance` juntos. Las plantillas se usan cuando la organización o la tarea lo requieran; no son necesarias para cada ejecución coordinada. Consulte [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md). La instalación del paquete no concede autorización sobre activos.

## Reversa

Si se instaló en un workspace nuevo, cierre VS Code y elimine únicamente los archivos copiados bajo `.github`, incluida la copia `.github/loto`. Si existían archivos previos o se utilizó `-Force`, restaure el respaldo o revierta mediante control de versiones. La reversa requiere revisión del propietario del workspace.
