[English](KNOWLEDGE-LIBRARY-OPERATIONS.md) | **Español**

# Operaciones de la Biblioteca de Conocimiento

Esta guía documenta el flujo local, controlado por aprobación, implementado por [`scripts/loto_feed_update.py`](../scripts/loto_feed_update.py). No concede autorización para acceder a sistemas ni cambia la política de retención.

## Rutas y alcance

El idioma del workspace determina la ruta de la biblioteca:

- Español: `.loto-local\inventario\biblioteca`
- Inglés: `.loto-local\inventory\library`

Use la ruta resuelta por la configuración del workspace; no cree una segunda biblioteca por idioma. El actualizador acepta un destino existente fuera del paquete o dentro de `.loto-local`; rechaza otras rutas del paquete.

Las fuentes públicas configuradas son exactamente:

| Nombre | URL |
|---|---|
| CISA Known Exploited Vulnerabilities (KEV) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| Distribución actual EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` |
| API NVD CVE 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` |

El actualizador valida HTTPS, DNS público, redirecciones aprobadas, límites de tamaño/tiempo y vigencia del catálogo. NVD se descarga por páginas y puede tardar o encontrar cuotas del proveedor.

## Historial del chat y aprobación

Antes de una solicitud a Internet, revise `historial-chats` (español) o `chat-history` (inglés) cuando exista. Reutilice únicamente el contexto preparado anteriormente: fuentes, destino, alcance, restricciones y propósito. El historial reduce preguntas repetidas; no demuestra que la solicitud actual esté aprobada. No puede aprobar una fuente, destino, redirección, uso de datos o programación nuevos. Obtenga aprobación vigente para la operación solicitada.

Una descarga única requiere aprobación explícita para las fuentes seleccionadas, el destino y cada redirección exacta. Una tarea recurrente de Windows requiere aprobación separada para recurrencia, fuentes, redirecciones, destino, nombre de tarea y hora. La programación solo está disponible en Windows, es diaria y experimental; no se crea durante la instalación.

## Preparar, actualizar y purgar

`prepare` es una vista previa sin red e imprime fuentes, destino, descripción de los datos transmitidos y la necesidad de aprobación:

```powershell
python scripts\loto_feed_update.py prepare --output .loto-local\inventario\biblioteca --sources kev epss nvd
```

Después de revisar la salida y conceder aprobación de una sola vez, `update` descarga y publica atómicamente una carpeta `snapshot-YYYYMMDDTHHMMSSZ-xxxxxxxx` nueva:

```powershell
python scripts\loto_feed_update.py update --output .loto-local\inventario\biblioteca --sources kev epss nvd --approve-download
```

Use `--approve-redirect <URL-https-exacta-sin-consulta>` solo para una redirección revisada y aprobada. La solicitud envía GET de catálogos, no indicadores, assessments, evidencia, credenciales ni historial de chat; el proveedor puede observar la IP del cliente y metadatos normales de la solicitud.

`purge` es una simulación salvo que se indique `--approve-delete`:

```powershell
python scripts\loto_feed_update.py purge --output .loto-local\inventario\biblioteca
python scripts\loto_feed_update.py purge --output .loto-local\inventario\biblioteca --retention-days epss=30 --retention-days nvd=30 --retention-days kev=90 --approve-delete
```

Los valores predeterminados son EPSS 30 días, NVD 30 días y KEV 90 días. La purga protege la instantánea válida más nueva en general y la más nueva que contenga cada fuente. Rechaza enlaces, uniones, nombres de instantánea malformados y entradas inseguras. Guarde y revise el JSON de simulación antes de borrar.

Para una tarea recurrente de Windows, prepare primero y después use aprobación recurrente explícita:

```powershell
python scripts\loto_feed_update.py schedule --output .loto-local\inventario\biblioteca --sources kev epss nvd --task-name Loto-feeds --start-time 07:00 --approve-recurring
python scripts\loto_feed_update.py status --task-name Loto-feeds
python scripts\loto_feed_update.py disable --task-name Loto-feeds --approve-disable
```

Las tareas existentes no se sobrescriben. Verifique estado y permisos; el registro y la ejecución reales dependen de la cuenta del Programador de tareas de Windows y no se establecen con esta documentación.

## Privacidad y minimización

Seleccione solo los catálogos necesarios. No incluya indicadores, datos de casos, datos personales, credenciales ni URLs internas en solicitudes o argumentos. Mantenga el destino local y con controles de acceso. La procedencia pública no vuelve no sensibles las instantáneas locales: los manifiestos incluyen metadatos de fuente, marcas de tiempo, hashes de páginas y limitaciones. Un hash SHA-256 detecta cambios locales; no autentica al proveedor, no prueba integridad en tránsito ni establece cadena de custodia legal.

## Instantáneas, manifiestos, hashes y recuperación

Cada actualización correcta escribe datos y `snapshot.json` en una carpeta de staging y luego renombra la carpeta completa publicada. El manifiesto registra versión, hora de descarga, metadatos de fuente, URLs de origen/destino, vigencia y hashes por página NVD. NVD se guarda como `nvd.sqlite`; KEV como `kev.json`; EPSS como `epss.csv.gz`.

Trate el manifiesto y la salida JSON de la purga simulada como checkpoints. Si falla una actualización o purga, no borre manualmente la instantánea válida más reciente: consérvela, vuelva a ejecutar `prepare` o `purge` en simulación, revise el error JSON y reintente después de corregir la causa. El actualizador limpia el staging fallido; una eliminación interrumpida puede requerir restaurar la instantánea válida restante desde un respaldo aprobado. La recuperación es local y no reconstruye una respuesta del proveedor que ya no exista.

## Dimensionamiento del almacenamiento

El actualizador impone un máximo de 128 MiB por respuesta descargada, mientras que NVD se acumula en páginas SQLite. El tamaño real depende del contenido del proveedor y de las fuentes seleccionadas. Mida la carpeta antes y después y reserve espacio para la instantánea nueva, las instantáneas retenidas y el staging temporal:

```powershell
Get-ChildItem .loto-local\inventario\biblioteca -Force -Recurse | Measure-Object -Property Length -Sum
Get-PSDrive -Name (Get-Location).Drive.Name
```

No deduzca la capacidad necesaria de una sola ejecución: la paginación de NVD y el crecimiento de los catálogos pueden cambiarla.

## Solución de problemas

- **Destino rechazado:** use una carpeta existente fuera del paquete o bajo `.loto-local`; quite enlaces/uniones y revise permisos.
- **Error de aprobación:** vuelva a ejecutar `prepare`; añada solo la bandera explícita que corresponda a la operación revisada.
- **Redirección rechazada:** inspeccione el destino HTTPS exacto y páselo con `--approve-redirect`; no apruebe redirecciones con consulta.
- **Error HTTP, timeout, tamaño, cuota o catálogo antiguo:** reintente después, seleccione menos fuentes o revise la respuesta del proveedor. No considere publicada una ejecución fallida.
- **Error de paginación/integridad NVD:** conserve la instantánea válida anterior, repita la actualización completa y no combine páginas parciales manualmente.
- **La purga propone entradas inesperadas:** inspeccione el JSON de simulación y los manifiestos; no se borra nada sin `--approve-delete`.
- **Tarea programada no disponible:** la programación es solo para Windows; consulte `status`, permisos, ruta exacta de Python y existencia previa de la tarea.

## Almacén offline SQLite + FTS5 y traspasos (CLI `loto`)

Cuando la CLI `loto` esté instalada, prefiérala sobre los scripts heredados de PowerShell/Python para indexar el inventario, realizar consultas cruzadas entre catálogos y gestionar traspasos de caso (base ubicada en `intel\loto-intel.sqlite` dentro del workspace configurado):

```powershell
# Frase de paso opcional para cifrado autenticado en reposo (LOTOENC1)
$env:LOTO_ENCRYPTION_KEY = "<frase-de-paso-robusta>"

loto intel index-inventory .loto-local\inventario --encrypt
loto intel search-inventory "CVE-2026-1234"
loto intel ingest kev .\kev.json --encrypt
loto intel ingest epss .\epss.csv.gz --encrypt
loto intel ingest nvd .\nvd.sqlite --encrypt
loto intel ingest osv .\osv-dir --encrypt
loto intel ingest stix .\enterprise-attack.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventario\biblioteca --dry-run
loto intel lookup "CVE-2026-1234"
loto intel status

loto handoff write .\handoff.json --case-id CASO-001 --input .\payload.json --encrypt
loto handoff inspect .\handoff.json --case-id CASO-001
loto handoff read .\handoff.json --case-id CASO-001
loto handoff purge .\handoff.json --case-id CASO-001 --expected-revision 2 --confirm
```

La carpeta `intel` y `loto-intel.sqlite` no se crean al inicializar el workspace: se crean de forma diferida cuando una operación de escritura de `loto intel` abre la base (por ejemplo, `ingest`, `index-inventory` o un `refresh` sin `--dry-run`). `status`, `lookup` y un `refresh --dry-run` no crean la base. La ruta se toma del workspace configurado; si no hay workspace, se usa `.loto-local\intel\loto-intel.sqlite` relativo al directorio actual.

Use `--passphrase-env VARIABLE` si guarda la frase de paso en una variable distinta. Sin `--encrypt`, la base SQLite y los traspasos se guardan sin cifrar en disco. Las rutas heredadas (`scripts\Invoke-LotoInventoryIndex.ps1`, `scripts\loto_offline_intelligence.py` y `scripts\Invoke-LotoHandoff.ps1`) siguen disponibles cuando la CLI `loto` no está instalada.

## Validación

Desde la raíz del repositorio, estas comprobaciones son locales y las pruebas del actualizador usan transporte sintético:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoExternalIndicatorCases.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
python scripts\loto_feed_update.py prepare --output .loto-local\inventario\biblioteca --sources kev epss nvd
python scripts\loto_feed_update.py purge --output .loto-local\inventario\biblioteca
```

Los dos últimos comandos son vistas previas seguras; `update` y `schedule` acceden o configuran servicios externos solo después de sus aprobaciones respectivas. Consulte [la validación del paquete](VALIDATION.es.md) para el registro y las limitaciones generales.
