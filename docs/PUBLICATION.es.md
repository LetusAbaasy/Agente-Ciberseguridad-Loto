[English](PUBLICATION.md) | [Español](PUBLICATION.es.md)

# Distribución pública y atribución

**Clasificación actual del repositorio:** Paquete Público; los datos privados de casos permanecen excluidos

El árbol de publicación debe excluir observaciones privadas de Kali e índices JSON/OCR locales salvo que sus derechos y redistribución hayan sido revisados. La clasificación pública no establece por sí misma licencias ni procedencia para material de terceros.

## Titularidad y atribución

El material original identificado en `NOTICE` se atribuye a Sergio Martinez (`@LetusAbaasy`). El proyecto solicita atribución en publicaciones que lo usen o analicen; `CITATION.cff` proporciona la cita preferida y GitHub puede utilizar ese archivo para mostrar una opción de citación.

Apache-2.0 no transfiere la propiedad de los derechos de autor. Concede amplios permisos para usar, modificar y redistribuir el material original cubierto, sujetos a sus términos. Requiere conservar avisos aplicables al redistribuir, pero no impone una exigencia universal de cita académica en toda publicación. Este documento es orientación del proyecto, no asesoría jurídica.

El propietario del proyecto debe conservar el repositorio fuente, etiquetas de versión, historial de revisión y copias del trabajo original. Use commits/tags firmados y ramas protegidas cuando estén disponibles. No declare que el propietario posee derechos sobre material de terceros; mantenga licencias y avisos de terceros separados.

## Puerta de publicación

Antes de publicar una versión:

1. Revise `LICENSE`, `NOTICE`, `CITATION.cff`, `docs/THIRD-PARTY-NOTICES.es.md` y [`docs/SECURITY-AUDIT-INTEGRATION.es.md`](SECURITY-AUDIT-INTEGRATION.es.md).
2. Confirme que cada archivo distribuido es original, tiene licencia para redistribución o queda excluido. El reconocimiento por sí solo no concede permiso.
3. Revise el historial completo de Git, tags y versiones anteriores en busca de metadatos derivados de document knowledge eliminados, secretos, información personal, objetivos internos, rutas privadas y evidencia de clientes. Eliminar un archivo del árbol actual no lo elimina del historial publicado. No reescriba el historial sin respaldo y aprobación explícita del propietario.
4. Revise los archivos actuales en busca de credenciales, información personal, objetivos internos, rutas privadas, evidencia de clientes y metadatos en archivos binarios.
5. Ejecute `scripts/Test-Package.ps1`, `scripts/Test-Assessment.ps1` y las comprobaciones de `.github/workflows/validate.yml`.
6. Regenerar y verificar el manifiesto SHA-256 con clasificación `Pública`.
7. Cree una versión numerada solo después de revisión humana del diff y avisos de terceros; conserve tag y artefactos.

Los registros operativos creados con plantillas pueden contener información sensible. Su clasificación se asigna al completarlos y puede ser Confidencial o Restringida; este repositorio fuente está preparado como paquete Público. Los datos privados de casos y el material derivado sin revisión permanecen excluidos de la distribución.
