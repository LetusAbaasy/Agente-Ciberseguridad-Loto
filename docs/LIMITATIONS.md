# Limitaciones y pendientes humanos

**Clasificación de distribución:** Confidencial; proyecto privado

## Limitaciones técnicas

- La carga efectiva de agentes y habilidades depende de la versión y configuración corporativa de VS Code/GitHub Copilot.
- La generación común se prescribe en los siete perfiles y el validador del paquete comprueba esas referencias; el paquete no instala un hook del host que pueda garantizar la ejecución en cada turno. La llamada real depende de los permisos y capacidades de herramientas de VS Code/Copilot.
- Windows PowerShell 5.1 se usa para la instalación autocontenida y validación en Windows. Copiar solo agentes o habilidades deja fuera sus dependencias; no se ha validado un instalador para otros sistemas.
- Las herramientas mencionadas por los perfiles —SIEM, EDR, firewalls, AXIOM, FTK, ZAP, Burp y otras— no se incluyen. Deben validarse localmente antes de afirmar sintaxis o capacidad.
- La copia privada incluye Mindmaps de terceros e índice OCR porque el operador declaró autorización para copiarlos al proyecto privado. No se verificó licencia pública; antes de distribuir debe confirmarse el alcance de los derechos.
- El inventario local registra rutas, tamaños y hashes; no contiene los comandos de las fuentes, no copia su contenido y no garantiza que estén completos o vigentes.
- La sintaxis exacta debe confirmarse con la versión y ayuda instaladas. Ningún catálogo puede garantizar que “no se escape” un comando cuando las herramientas evolucionan.
- La búsqueda local consulta fichas e instantáneas incluidas. El hash solo confirma si la ficha local coincide con el índice, no que la instalación remota conserve la misma versión. Los índices no garantizan cobertura de todos los comandos de Kali o Parrot.
- El índice Mindmap se migró desde una versión sin hashes: la línea base actual no verifica que la extracción OCR histórica corresponda al original actual. Las nuevas extracciones registran el hash de la fuente y el método por fragmento; la procedencia histórica sigue siendo `unknown`. Compruebe siempre el archivo o página antes de citar.
- Algunas imágenes Mindmap superan el límite preventivo de tamaño de Pillow: seis generan advertencias y tres exceden el límite de error predeterminado. Su tamaño no demuestra que sean maliciosas, pero la decodificación u OCR pueden consumir mucha memoria; no desactive límites sin evaluar recursos y riesgos.
- El inventario WSL opcional registra referencias de herramientas, versiones y hashes de manuales disponibles, pero no copia los manuales ni consulta todas las variantes de nombres. Usa Python 3, `man` y `dpkg-query` de la distribución indicada; no prueba disponibilidad en otra distribución ni garantiza un tutorial para las herramientas sin manual local.
- La inteligencia de vulnerabilidades no contiene feeds vigentes. Busca en orden fuentes locales, documentación empaquetada y fuentes Públicas externas; falla cerrado cuando el host no ofrece consulta web segura o las fuentes primarias no confirman el dato.
- `scripts/New-SecurityAssessment.ps1` convierte assessment 1.1 JSON, JSON con `findings[]`/`indicators[]`, CSV de columnas estándar, SARIF, Nmap XML, OpenVAS/GVM XML, OWASP ZAP JSON, Nuclei JSONL, vulnerabilidades Trivy JSON, texto de IoCs y EML. Trivy con secretos, configuraciones o licencias se rechaza; no interpreta automáticamente cualquier PDF/DOCX o formato privado.
- El importador es pasivo y local: no lanza escáneres, no visita URL/targets ni consulta proveedores de IoC. Para cualquier lookup externo se exige confirmación por consulta y solo se puede enviar el indicador Público autorizado.
- El generador admite salidas fuera del paquete o dentro de `.loto-local`, rechaza otras rutas internas y enlaces y admite CLOUD disponible localmente. `.loto-local` se excluye del manifiesto del proyecto y del instalador; `.gitignore` no cifra ni garantiza privacidad. El respaldo opcional cifra solo la copia con DPAPI del usuario y equipo actuales; no protege el original ni ofrece recuperación independiente del equipo. Permisos, retención y ubicación aprobada siguen dependiendo del sistema y del operador.
- CVSS v3.1 se calcula desde un vector base completo y se compara con el score de entrada. CVSS v4.0 se importa desde una fuente; EPSS y KEV requieren valores de origen o consulta externa aprobada. ATT&CK/SSVC no se deducen de un texto por sí solos. El riesgo ajustado, owner y SLA requieren contexto y políticas del propietario.
- La revisión EML se limita a encabezados/resultados disponibles y extracción local de indicadores. No verifica que un buzón exista, no envía correo, no consulta DNS automáticamente y no determina por sí sola que un mensaje sea malicioso.
- El inventario DFIR identifica candidatos por extensión, no todos los programas ni sus contenidos comprimidos, licencias, firmas o funcionamiento. Su salida contiene rutas privadas. El análisis local DFIR extrae metadatos, texto UTF-8, encabezados EML o eventos EVTX limitados; no procesa MIME completo, PCAP, imágenes E01/RAW, RAM ni formatos privados comerciales. EVTX se ha probado con un lector simulado; la compatibilidad real depende del registro y de Windows. Ninguna de estas operaciones cifra resultados ni sustituye cadena de custodia.
- La recuperación de inventarios DFIR solo restaura JSON previamente guardados en `.loto-local\dfir-reports`; no sincroniza modificaciones externas, no restaura programas ni incluye datos en instalaciones independientes, Git o el manifiesto. Hay que proteger y respaldar esa carpeta privada por separado.
- El paquete no incorpora una colección MITRE ATT&CK persistente. La búsqueda reproducible de grupos y TTP requiere un bundle STIX 2.1 oficial preservado por el operador con fecha y SHA-256, o una consulta HTTPS segura del host a las fuentes oficiales.
- Una relación ATT&CK confirma una asociación en la colección consultada; no demuestra por sí sola atribución en un incidente, ejecución observada ni cobertura defensiva.
- Los scripts ATT&CK validan estructura, objetos, relaciones, tácticas y secuencia de diez pasos; no sustituyen revisión analítica, telemetría del caso ni validación de detecciones en SIEM/EDR.
- Cada análisis de vulnerabilidades genera un PDF moderno desde Markdown con el exportador PowerShell incluido. Renderiza encabezado, clasificación, títulos, párrafos, listas, citas, código, tablas y paginación con fuentes PDF estándar y codificación WinAnsi. No incorpora imágenes remotas, HTML arbitrario, fuentes externas ni accesibilidad PDF/UA etiquetada.
- Mermaid depende del renderizador disponible en VS Code/Copilot; cuando el host no lo renderice, la fuente sigue siendo válida y revisable, pero debe exportarse con una herramienta corporativa aprobada.
- El generador SVG local admite barras, líneas, circular, mapa de calor y embudo. No implementa paneles interactivos, telemetría web, seguimiento individual, mapas geográficos ni renderizado UML formal.
- La validación de reglas es estructural; no sustituye compilación ni pruebas en la plataforma real.
- La búsqueda de secretos y marcadores es heurística y requiere revisión humana.
- El manifiesto SHA-256 no constituye firma digital ni cadena de custodia legal.
- El manifiesto, el instalador, el validador del paquete, el indexador y el generador aceptan puntos CLOUD disponibles localmente y rechazan enlaces; otras herramientas conservan controles propios y pueden rechazarlos. Las comprobaciones de ruta no son atómicas frente a cambios concurrentes.
- La validación DOCX confirma estructura OOXML y campos visibles mínimos; no comprueba identidad, firmas, autoridad del aprobador, exactitud del contenido ni vigencia.
- El validador YAML comprueba una plantilla estática mínima y no sustituye un parser YAML completo ni el registro del ciclo.
- El acta general es una plantilla modernizada con campos vacíos y no acredita autorización por sí sola. El ejemplo OWASP ZAP conserva datos sintéticos y no autoriza ejecución.
- Ningún DOCX o YAML ejecuta Nmap, HTTPX, Nuclei, HexStrike u otra herramienta; una prueba activa requiere expediente vigente y controles de governance.

## Componentes excluidos

- Canvas experimental: requiere Node y un SDK no versionado en el origen.
- Scripts Python originales: reemplazados por PowerShell 5.1 para evitar otro runtime.
- Los repositorios de terceros y sus historiales Git no se incluyen; sí se incluyen imágenes y PDF Mindmap autorizados únicamente para este uso privado.
- Datos personales, secretos, evidencia, archivos generales de Descargas y contenido Restringido.
- Feeds, catálogos remotos persistentes, colecciones ATT&CK, conectores, binarios y paquetes externos. La consulta puntual de fuentes Públicas depende de las herramientas web seguras del host.

## Decisiones humanas pendientes

1. Revisar y aprobar cada publicación Pública del paquete.
2. Confirmar compatibilidad con la versión corporativa de VS Code/Copilot.
3. Revisar los conflictos antes de usar `-Force` durante una instalación.
4. Revisar cualquier ampliación del catálogo por licencia, originalidad y clasificación.
5. Aprobar las herramientas web y dominios de fuentes Públicas que pueden usarse cuando no exista evidencia local o empaquetada suficiente.
6. Validar reglas y cambios en las plataformas reales antes de producción.
7. Designar propietario, solicitante, aprobador, custodio y revisor para cada ciclo.
8. Aprobar ubicación, acceso, retención, distribución y eliminación de expedientes Confidenciales.
9. Definir el mecanismo corporativo válido de firma/aprobación y revocación.
10. Aprobar límites, ventana, telemetría, parada segura y rollback antes de cualquier prueba activa.
11. Decidir si los documentos governance creados en el paquete serán la fuente canónica, dado que no se encontró una plantilla preexistente en la referencia local `.github`.
