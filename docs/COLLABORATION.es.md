[English](COLLABORATION.md) | **Español**

# Colaboración segura entre analistas

Este documento especifica un flujo; Loto no crea repositorios, cuentas, servicios compartidos ni permisos. Su adopción depende de una plataforma, clasificación y política aprobadas por la organización. No habilita ejecución sobre objetivos.

## Separar información y responsabilidades

1. El responsable del caso establece alcance, clasificación, propietarios, participantes, retención y ubicaciones aprobadas. Evita secretos y datos personales innecesarios.
2. Usa un repositorio privado únicamente para contenido cuya clasificación permita esa plataforma: plantillas, metodología, reglas saneadas y referencias mínimas. Un repositorio privado no garantiza cifrado apropiado, borrado completo ni cumplimiento de retención. No incluyas por defecto evidencias, credenciales, archivos de memoria, inventarios internos ni informes sensibles.
3. Conserva evidencias y entregables sensibles en almacenamiento compartido cifrado aprobado para su clasificación, con control de acceso por identidad y rol, privilegio mínimo y registro de acceso. El cifrado del respaldo portable de Loto protege la copia, no los originales; su contraseña y recuperación deben gestionarse mediante un mecanismo organizativo seguro.
4. Asigna roles reales: propietario de caso, analista, revisor, custodio y aprobador cuando corresponda. Separa autor, revisor y aprobador si la política lo exige. Define altas, bajas, caducidad de acceso, revocación, cuentas de servicio, rotación y protección de claves.

## Flujo propuesto

1. Crea un identificador de caso y un registro mínimo con clasificación, responsable, alcance, fechas, versión y referencias a evidencias autorizadas. Las referencias no deben contener rutas, tokens o nombres sensibles cuando se compartan con destinatarios no autorizados.
2. El analista conserva la evidencia original sin alterarla y documenta procedencia, hora, custodio y SHA-256. Un hash detecta cambios, pero no autentica origen ni constituye firma o cadena de custodia legal por sí solo.
3. El trabajo pasa entre perfiles mediante delegación nativa cuando el host la demuestre o mediante el traspaso local de Loto cuando aplique. En Cline, `hooks/TaskResume.ps1` puede recuperar un handoff local explícitamente indicado por `workspace`, `caseId` y `language`; no busca casos, no consulta red y no sustituye la validación del handoff. El traspaso actual usa ACL locales de Windows y no cifra ni coordina por sí solo una carpeta compartida entre equipos; no presentarlo como mecanismo colaborativo seguro.
4. Red y Blue pueden preparar cambios separados para revisión. El repositorio conserva revisiones y comentarios, pero un nombre de autor, un commit o su hash no prueba identidad ni aprobación. Usa los mecanismos institucionales de identidad, aprobación y firma si se requieren.
5. Antes de ejecutar una acción, el responsable autorizado aprueba objetivo, método, origen, límites, canal y ventana. El registro común solo comprueba campos y vigencia declarada. Un revisor o agente no puede aprobar por otra persona ni resolver automáticamente contradicciones del alcance.
6. Publica el informe y su manifiesto en una ubicación autorizada, vincula las revisiones pertinentes y conserva las decisiones y resultados reales. Evita sobrescribir evidencia o informes anteriores; ante conflictos conserva ambas versiones y solicita resolución al responsable.
7. El custodio revisa accesos, expiración y respaldo, verifica restauración en una ubicación aprobada y documenta la decisión de conservar o eliminar cada conjunto. No hagas purga automática sin política y autorización aplicables.

## Requisitos para una futura implementación

- Autenticación verificable y autorización por caso y clasificación; cifrado de transporte y almacenamiento con gestión y recuperación de claves.
- Registro de acceso y decisiones resistente a alteraciones, sincronización consistente, control de concurrencia y manejo de versiones conflictivas.
- Minimización, límites de acceso, notificación de errores y procedimientos de revocación y recuperación.
- Pruebas de permisos y aislamiento entre casos, filtración accidental, acceso revocado, conflictos, restauración y disponibilidad antes de producción.

El diseño y las decisiones dependen de la plataforma elegida y de la revisión del propietario, seguridad y privacidad. Ninguna de estas propiedades se obtiene automáticamente por usar Git o cifrar un archivo.

## Aprobaciones firmadas localmente

Loto puede firmar un JSON de aprobación con Ed25519 y verificarlo contra una clave pública indicada por el operador. La firma cubre identidad declarada, caso, alcance, destino y expiración; la validación también compara esos campos con los esperados para la consulta.

```powershell
loto approval sign .\approval.json --private-key .\approver-private.pem --output .\approval.signed.json
loto approval verify .\approval.signed.json --public-key .\trusted-approver.pem
loto mcp request virustotal --indicator CVE-2026-1234 --approval-file .\approval.signed.json --approval-public-key .\trusted-approver.pem --require-signed-approval --identity analyst@example.test --case-id CASE-001 --scope-json '{"connector":"virustotal","indicator":"CVE-2026-1234"}'
```

La verificación criptográfica prueba que los bytes firmados corresponden a la clave pública suministrada; **no** autentica por sí sola a la persona, valida la autoridad de esa clave, emite aprobación institucional ni implementa revocación. Obtenga la clave pública por un canal de confianza aprobado, proteja la clave privada y establezca identidad, revocación y custodia fuera de Loto. La firma tampoco ejecuta una consulta: `--execute`, canal seguro, allowlist y los controles restantes siguen siendo independientes. La función requiere el extra opcional `agente-loto[crypto]`.

`loto mcp request --profile` aplica la política `external_queries` del perfil antes de preparar o ejecutar la solicitud de un conector. El perfil `lab` exige una firma Ed25519 válida, vinculada a identidad, caso, alcance, destino y expiración esperados; `--approved` por sí solo no basta. `fast-triage` y `production` conservan la política explícita de aprobación requerida. Elegir un perfil es una decisión local de política, no una prueba de que el proceso esté dentro de un laboratorio autorizado; este gateway no intercepta `web_fetch` del host, comandos shell arbitrarios ni otros servidores MCP.
