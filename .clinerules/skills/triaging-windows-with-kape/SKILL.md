---
name: triaje-de-windows-con-kape
description: Ejecuta KAPE (Kroll Artifact Parser and Extractor) para recopilar
  artefactos forenses específicos (subárboles del registro, $MFT, registros de eventos,
  prefetch, datos del navegador) mediante Targets y analizarlos con Modules que
  envuelven las herramientas EZ Tools de Eric Zimmerman (PECmd, MFTECmd, RECmd).
  Úselo durante la contención/triaje inicial de incidentes cuando la creación de
  imágenes completas de disco no sea práctica pero se necesite rápidamente un conjunto
  de artefactos de Windows defendible y analizable, incluso en recopilación remota
  a escala.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense-digital
- kape
- triaje
- recoleccion-de-artefactos
- respuesta-a-incidentes
- eric-zimmerman
- dfir
- forense-windows
nist_csf:
- RS.AN-03
mitre_attack:
- T1005
---
# Triaje de Windows con KAPE

> **Solo uso autorizado:** KAPE recopila artefactos forenses de los sistemas. Ejecute KAPE únicamente en sistemas de su propiedad o en los que tenga autorización explícita por escrito para adquirir y analizar evidencia. Preserve la cadena de custodia y siga los procedimientos de manejo de evidencia de su organización.

## Descripción general

KAPE (Kroll Artifact Parser and Extractor) es una herramienta de triaje gratuita y nativa para Windows, creada por Eric Zimmerman y distribuida por Kroll. Realiza dos fases distintas controladas por conjuntos de configuración separados:

- **Targets** (archivos `.tkape`) definen *qué recopilar*. KAPE utiliza el sistema de archivos NTFS sin procesar (mediante acceso directo al volumen) para copiar archivos bloqueados o en uso, como subárboles del registro, `$MFT`, registros de eventos, prefetch, bases de datos del navegador y archivos LNK sin activar protecciones contra manipulación. Los Targets pueden encadenarse en targets "compuestos" (por ejemplo `KapeTriage`, `!SANS_Triage`) que extraen un subconjunto rico en evidencia forense en minutos.
- **Modules** (archivos `.mkape`) definen *cómo procesar* los datos recopilados (o en vivo). Los Modules envuelven binarios externos —principalmente las herramientas de Eric Zimmerman (PECmd, MFTECmd, RECmd, etc.)— y generan salida normalizada en CSV/JSON. El módulo compuesto `!EZParser` ejecuta la suite completa de EZ Tools contra una recopilación de targets.

KAPE incluye tanto una interfaz CLI (`kape.exe`) como una interfaz gráfica (`gkape.exe`). Gracias a su velocidad, KAPE permite a los responsables de respuesta priorizar qué hosts justifican una imagen forense profunda, convirtiéndolo en una piedra angular del triaje DFIR remoto y a escala.

## Cuándo utilizar

- Durante la fase temprana de contención/triaje de un incidente, cuando necesita rápidamente artefactos de ejecución, persistencia y cuentas de uno o varios hosts.
- Cuando la adquisición completa de disco no es práctica (discos grandes, sitios remotos, presión de tiempo), pero aún necesita un conjunto de artefactos defendible y analizable.
- Al automatizar la recopilación en toda una flota mediante ejecución remota (PSExec, respuesta en vivo de EDR, SOAR) usando archivos por lotes `_kape.cli`.
- Cuando necesita recopilar datos de copias de instantáneas de volumen (Volume Shadow Copies) para recuperar estados históricos de artefactos.

## Requisitos previos

- Host Windows (KAPE se ejecuta en Windows; los módulos de EZ Tools requieren el entorno de ejecución .NET incluido con las herramientas).
- Descargue KAPE desde la fuente oficial (gratuito, requiere registro): https://www.kroll.com/kape
- Privilegios de administrador (necesarios para acceso directo al volumen y VSS).
- Actualice los Targets, Modules y binarios incluidos:
  ```cmd
  REM From the KAPE directory, sync community Targets/Modules from GitHub
  kape.exe --sync

  REM Download/update the EZ Tools binaries that Modules invoke
  Get-KAPEUpdate.ps1
  ```
- Un destino limpio y protegido contra escritura (unidad externa o recurso compartido de red) separado de la fuente de evidencia.

## Objetivos

- Recopilar un conjunto de artefactos de triaje forense sólido desde un volumen de destino.
- Incluir opcionalmente Volume Shadow Copies para recuperación histórica.
- Empaquetar la salida como un contenedor VHDX/ZIP con cálculo de hashes para cadena de custodia.
- Ejecutar módulos para analizar la recopilación en archivos CSV/JSON listos para el analista.
- Crear una recopilación repetible en modo por lotes para despliegue en flota.

## Mapeo de MITRE ATT&CK

| ID | Nombre oficial de la técnica | Relevancia para esta habilidad |
|----|------------------------------|--------------------------------|
| T1005 | Datos del sistema local | KAPE lee artefactos directamente del sistema de archivos local; los defensores usan la misma capacidad para adquirir esos datos de forma forense para su análisis. |

KAPE es una herramienta defensiva de DFIR. El mapeo refleja los artefactos de origen de datos (sistema de archivos local) que las acciones del adversario dejan atrás y que KAPE preserva para la investigación.

## Flujo de trabajo

### 1. Sincronizar configuraciones y actualizar binarios
Trabaje siempre con los Targets/Modules y binarios EZ Tools actuales para que los analizadores coincidan con los últimos formatos de artefactos.
```cmd
cd C:\KAPE
kape.exe --sync
```

### 2. Inventariar los Targets y Modules disponibles
Enumere lo disponible antes de construir una recopilación para acotar con precisión el alcance.
```cmd
REM Show all Targets
kape.exe --tlist

REM Show all Modules
kape.exe --mlist
```

### 3. Recopilar un conjunto de targets de triaje
Los Targets requieren los tres modificadores `--tsource`, `--target` y `--tdest`. `--tflush` vacía primero el destino. Use un target compuesto como `KapeTriage` para una extracción rápida y amplia.
```cmd
kape.exe --tsource C: ^
         --target KapeTriage ^
         --tdest E:\kape_out\HOST01\tdest ^
         --tflush
```

### 4. Incluir Volume Shadow Copies
Agregue `--vss` para procesar también cada instantánea VSS en el volumen de origen y recuperar estados históricos de artefactos.
```cmd
kape.exe --tsource C: ^
         --target !SANS_Triage ^
         --tdest E:\kape_out\HOST01\tdest ^
         --vss --tflush
```

### 5. Empaquetar la recopilación como un contenedor con hash
`--vhdx` (o `--zip`) envuelve la salida en un único contenedor montable y transportable. `--vhdx` recibe un nombre base (un identificador), NO un nombre de archivo. KAPE escribe un registro de consola y un registro de copia que debe conservar.
```cmd
kape.exe --tsource C: ^
         --target KapeTriage ^
         --tdest E:\kape_out\HOST01\tdest ^
         --vhdx HOST01 --tflush --gui
```

### 6. Procesar la recopilación con Modules
Los Modules requieren `--module` y `--mdest`. Apunte `--msource` a la salida recopilada de targets y ejecute `!EZParser` para analizar todo a CSV/JSON.
```cmd
kape.exe --msource E:\kape_out\HOST01\tdest\C ^
         --mdest E:\kape_out\HOST01\mdest ^
         --module !EZParser ^
         --mflush
```

### 7. Recopilación y análisis en un solo paso
Puede recopilar y procesar en una sola invocación proporcionando los modificadores de Target y Module juntos.
```cmd
kape.exe --tsource C: ^
         --target KapeTriage ^
         --tdest E:\kape_out\HOST01\tdest ^
         --mdest E:\kape_out\HOST01\mdest ^
         --module !EZParser ^
         --tflush --mflush --vss
```

### 8. Crear un `_kape.cli` en modo por lotes para despliegue en flota
KAPE lee un archivo `_kape.cli` (un conjunto de argumentos por línea) colocado junto a `kape.exe` y ejecuta cada línea en secuencia, ideal para enviar la misma recopilación mediante EDR/PSExec. Genere la línea CLI exacta desde el botón "Copy command line" de la GUI y colóquela en `_kape.cli`.
```cmd
REM Contents of _kape.cli (each line = one full KAPE run):
--tsource C: --target KapeTriage --tdest %%d\Disk\%%m --vhdx %%m --zv false
```
`%%d` se resuelve al directorio de KAPE y `%%m` al nombre de la máquina, por lo que una sola CLI nombra automáticamente la salida por host. Inícielo ejecutando `kape.exe` sin argumentos.

### 9. Verificar la integridad
Confirme que los CSV `CopyLog`, `ConsoleLog` y `SkipLog` de KAPE estén presentes en la salida del target y valide los hashes SHA-1 que KAPE registra para cada archivo copiado frente al origen siempre que sea posible.

## Herramientas y recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| Descarga de KAPE | Distribución oficial de Kroll (gratuita) | https://www.kroll.com/kape |
| Documentación de KAPE | Documentación MDwiki para modificadores y configuración | https://ericzimmerman.github.io/KapeDocs/ |
| Repositorio KapeFiles | Targets y Modules de la comunidad | https://github.com/EricZimmerman/KapeFiles |
| EZ Tools | Analizadores invocados por los Modules de KAPE | https://ericzimmerman.github.io/ |
| KAPE en SANS | Antecedentes, historia y metodología | https://www.sans.org/tools/kape/ |

## Modificadores clave

| Modificador | Fase | Propósito |
|-------------|------|-----------|
| `--tsource` | Target | Volumen/unidad de origen desde donde recopilar |
| `--target` | Target | Nombre del target o target compuesto |
| `--tdest` | Target | Destino para los archivos recopilados |
| `--tflush` | Target | Vaciar `--tdest` antes de recopilar |
| `--vss` | Target | Procesar todas las Volume Shadow Copies |
| `--vhdx` / `--zip` | Target | Empaquetar la salida en un contenedor (nombre base) |
| `--module` | Module | Nombre del módulo o módulo compuesto |
| `--msource` | Module | Datos de origen para el procesamiento del módulo |
| `--mdest` | Module | Destino para la salida analizada |
| `--mflush` | Module | Vaciar `--mdest` antes de procesar |
| `--sync` | Ambas | Actualizar Targets/Modules desde GitHub |
| `--tlist` / `--mlist` | Ambas | Listar Targets / Modules disponibles |

## Criterios de validación

- [ ] Targets/Modules de KAPE y binarios EZ Tools sincronizados a versiones actuales
- [ ] Target de triaje recopilado con `--tsource`, `--target`, `--tdest`
- [ ] Volume Shadow Copies incluidas cuando se necesite estado histórico
- [ ] Salida empaquetada como VHDX o ZIP para transporte y cadena de custodia
- [ ] CopyLog/ConsoleLog/SkipLog presentes y revisados
- [ ] Modules ejecutados (`!EZParser`) generando CSV/JSON en `--mdest`
- [ ] Hashes de archivos registrados y verificados contra el origen
- [ ] Archivo por lotes `_kape.cli` validado para despliegue en flota cuando corresponda
