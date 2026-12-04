[English](ACTIVE-SCAN-CONTROLS.md) | [Español](ACTIVE-SCAN-CONTROLS.es.md)

# Controles para prueba activa

**Clasificación de distribución:** Pública

El flujo de [`SCAN-REQUEST-PROCEDURE.md`](SCAN-REQUEST-PROCEDURE.es.md) permite que el agente ejecute herramientas mediante el canal elegido, no requiere ejecución manual y no fija una allowlist documental de herramientas.

Antes de actuar verifica la autorización aplicable al objetivo, el registro reutilizable y los permisos del host. Respeta las condiciones y límites de la autorización; solicita confirmación explícita antes de cambios de configuración, instalaciones o borrados. El usuario instala las herramientas externas DFIR y proporciona sus rutas; Vagrant y VirtualBox pueden instalarse para laboratorios con confirmación. No desactives ni modifiques firewalls para facilitar la actividad. No eludas denegaciones cambiando de canal.

El validador del registro comprueba únicamente su estructura y vigencia declarada. No acredita firma, identidad, revocación, alcance o propiedad del objetivo.
