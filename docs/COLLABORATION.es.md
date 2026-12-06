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
