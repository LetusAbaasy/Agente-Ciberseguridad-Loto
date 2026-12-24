[English](SCAN-REQUEST-PROCEDURE.md) | [Español](SCAN-REQUEST-PROCEDURE.es.md)

# Procedimiento de ejecución coordinada

**Clasificación:** Pública. Este procedimiento no concede autorización sobre activos.

## Canal y ejecución

El usuario elige WSL o HexStrike para una solicitud de ejecución por esos canales; si no lo indica, el agente pregunta. Una consulta informativa o la preparación de documentos no requieren elegir canal. El agente puede ejecutar la herramienta solicitada mediante las capacidades disponibles del host, sin exigir que una persona escriba el comando. No hay una allowlist documental que limite los nombres de herramientas. La disponibilidad de WSL, MCP o un ejecutable no garantiza permisos ni compatibilidad.

La acción y los objetivos deben estar autorizados por sus responsables. El usuario instala las herramientas externas DFIR y proporciona sus rutas; el agente puede instalar Vagrant y VirtualBox para laboratorios tras confirmación. El perfil del espacio determina la fricción: `Lab` permite ejecutar automáticamente cambios, instalaciones y borrados autorizados dentro de un laboratorio aislado, autorizado y reversible; `fast-triage` se limita a lo local y pasivo; `Production` agrupa las operaciones y exige validaciones y autorizaciones. Una aprobación global del uso de agentes no concede derechos sobre sistemas de terceros; las reglas de la organización y las denegaciones del host siguen vigentes. No cambiar de canal para eludir una denegación. No modificar el firewall para facilitar un escaneo.

## Guía para el usuario

El agente explica primero si la solicitud requiere solo información pública, evidencia local del servidor o tráfico al objetivo, y qué puede demostrar cada opción. Si no tiene acceso a evidencia del servidor, pide al responsable que aporte únicamente lo necesario; no presenta declaraciones como verificaciones propias. Para una acción activa, explica la acción propuesta, su destino, método y límites antes de pedir el siguiente dato o decisión que falte.

El agente reutiliza la autorización aplicable y los datos ya proporcionados. Si falta un permiso o existe una contradicción, identifica la condición concreta y quién debe resolverla. Puede aceptar una aprobación explícita en el chat de quien declara tener facultad para autorizar, atribuyendo la declaración sin afirmar que autenticó su identidad. No exige correo, acta, imágenes ni otros adjuntos salvo que la organización o el responsable los requieran. Una referencia de correo, un registro válido o un archivo con campos aprobados no autentican por sí solos la aprobación ni prueban alcance, vigencia no revocada o permisos del host.

Un expediente `manual-only` aplicable no autoriza ejecución por el agente mientras no exista una decisión posterior explícita del responsable que autorice al agente y resuelva la restricción. Su campo `synthetic_only` debe interpretarse junto con las restricciones de manejo de datos aprobadas; no se cambia ni se supone una excepción. Una aclaración del responsable debe cubrir el método, objetivo y condiciones que se pretenden ejecutar; confirma su relación con el expediente aplicable antes de continuar. No eludas restricciones cambiando de canal o expediente.

Por ejemplo, una única petición `HEAD` a una ruta autorizada observa la respuesta para ese método, origen y momento: es actividad de red y una respuesta `403` no confirma por sí sola que una vulnerabilidad esté corregida. Los límites, redirecciones, reintentos, parada y conservación de evidencia deben estar autorizados; no se asume que el método garantice ausencia de efectos.

## Registro reutilizable

El agente guía al usuario en la elección de una carpeta de trabajo y ejecuta `scripts/Initialize-LotoWorkspace.ps1 -Workspace $rutaElegida -Language $idioma`, con ruta absoluta e idioma `es` o `en`. El proyecto guarda ruta e idioma en `.loto-local/workspace.json`; el espacio contiene `plantillas`, `autorizaciones`, `resultados`, `inventario` para `es`, o `templates`, `authorizations`, `results`, `inventory` para `en`. Las configuraciones anteriores sin idioma usan `es`. Las plantillas y ejemplos ficticios copiados no sustituyen autorizaciones existentes. No se sobrescriben archivos. Dentro del proyecto selecciona `.loto-local` o una carpeta de ella; también se admite una carpeta externa.

El ejemplo ficticio DOCX se guarda en la carpeta de autorizaciones, separado de los formularios. Las aprobaciones y expedientes de autorización permanecen allí. Salvo indicación distinta del usuario, los informes, registros de ejecución, salidas, evidencias saneadas y hashes se guardan juntos en la carpeta de resultados del caso, con subcarpetas cuando sean necesarias. El caso referencia las autorizaciones pertinentes sin duplicarlas innecesariamente. No muevas ni borres evidencia o expedientes previos sin indicación explícita; si se requiere copiar evidencia, conserva procedencia y verifica sus hashes.

El registro `execution-authorization.json` es necesario para ejecutar mediante Loto, además de la autorización aplicable al objetivo y la acción. El agente lo crea en la carpeta de autorizaciones desde [`execution-authorization.template.json`](./execution-authorization.template.json), rellenando `owner`, `approval_reference`, `valid_from` y `valid_until` con zona horaria, y `channels` con `wsl`, `hexstrike` o ambos. Solo tras aprobación explícita del responsable y confirmación del cambio puede escribir `enabled: true`. La aprobación puede recibirse en el chat si la política aplicable lo permite; registra una referencia localizable o la confirmación atribuida al responsable declarado y su fecha/hora con zona. No guardar secretos en él ni presentar la referencia como autenticación de identidad. La plantilla se entrega deshabilitada. Si ya hay una autorización aplicable, el agente la consulta y la referencia sin copiarla ni afirmar que el registro verifica su contenido.

### Preparación guiada del JSON y el YAML

Cuando el usuario pida ambos archivos, el agente los prepara en la carpeta de autorizaciones configurada; no traslada al usuario la edición manual. El JSON es el registro requerido para ejecución por Loto; el YAML es opcional salvo que la organización lo exija o el usuario lo solicite. Ninguno sustituye la aprobación del objetivo.

1. Reutiliza objetivo, propósito, responsable y ventana ya proporcionados; pregunta solo el siguiente dato que falte. Una persona de contacto no es necesariamente quien puede aprobar y una dirección de correo de contacto no es una aprobación.
2. Crea `execution-authorization.json` con `enabled: false`; deja vacíos los datos no confirmados y `channels: []` si no hay canal elegido. Anota una referencia real a la aprobación explícita, incluso una confirmación atribuida en chat con responsable declarado y fecha/hora, sin secretos. La fecha y hora deben incluir zona y segundos; en COT se usa `-05:00`. El instante `valid_until` es exclusivo en el validador.
3. Si se pidió, crea `scan-request.yaml` desde la plantilla, con la ruta exacta y los datos conocidos; conserva el borrador y sus restricciones, y registra los pendientes para revisión humana. No inventes acción, límites, firmas, aprobador ni exclusiones. `manual-only` y `synthetic_only: true` no autorizan ejecución por el agente ni tratamiento de datos reales.
4. Si hay borradores existentes, informa los cambios propuestos y actualízalos con confirmación; también puedes ofrecer un borrador separado. No alteres una aprobación o alcance existentes sin decisión explícita del responsable y confirmación de la modificación. Valida la lectura del JSON y la estructura YAML con herramientas disponibles; `Test-Governance.ps1` revisa la plantilla del paquete, no el YAML del usuario.
5. Informa las rutas, el contenido incorporado y lo que falta. Si existe canal, ejecuta el validador del JSON y explica que un borrador deshabilitado o incompleto no pasa. Tras una aprobación explícita aplicable, incluso por chat cuando proceda, y confirmación de los cambios, el agente puede habilitar el registro. Si el responsable autoriza ejecución por el agente, registra `status: "approved"`, `approver.decision: "approved"`, fecha/hora de aprobación y `execution_mode: "agent-authorized"` en el YAML; `completed` corresponde solo a una actividad realmente terminada. No declares firmas completas si no constan. Comprueba ventana y restricciones antes de ejecutar; ninguna preparación documental envía tráfico.

Antes de ejecutar mediante Loto, el agente verifica el registro, con `$rutaAutorizaciones` correspondiente al idioma del espacio configurado:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/Test-ExecutionAuthorization.ps1 -Path (Join-Path $rutaAutorizaciones 'execution-authorization.json') -Channel wsl
```

Para HexStrike usa `-Channel hexstrike`. Si el registro falta, es inválido, está deshabilitado, vencido o no incluye el canal, informa la causa y no ejecutes. Una autorización aplicable ya existente puede referenciarse sin duplicar el documento. El resultado `record_valid` no autentica al aprobador, ni verifica firmas, revocación, permisos del host o autorización de un objetivo. La verificación de esos hechos depende del usuario y de los mecanismos institucionales aplicables.

## Operación

- Consulta [`execution-coordination`](../.github/skills/execution-coordination/SKILL.md) y la habilidad del canal elegido.
- Identifica la herramienta y su versión, el origen, objetivo y alcance de la solicitud. Cumple los límites y condiciones que correspondan a la autorización.
- WSL ejecuta mediante `wsl.exe --exec` y los permisos del host. HexStrike utiliza las herramientas MCP realmente disponibles; no se presupone que cualquier comando tenga un wrapper.
- Informa fallos y resultados sin registrar secretos; conserva la evidencia pertinente en el espacio configurado salvo indicación distinta del usuario. No reportes éxito si no se ejecutó.
- Los documentos DOCX y `scan-request.template.yml` son opcionales salvo que la organización los exija. Su modo `manual-only` solo afecta a una solicitud que use esa plantilla, no al flujo coordinado anterior.

Los perfiles de observabilidad anteriores y su plantilla no son el registro común de ejecución y no se activan automáticamente. El agente no debe sustituir ni inventar autorizaciones.
