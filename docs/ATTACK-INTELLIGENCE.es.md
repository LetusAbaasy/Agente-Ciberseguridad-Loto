[English](ATTACK-INTELLIGENCE.md) | [Español](ATTACK-INTELLIGENCE.es.md)

# Inteligencia de grupos APT y TTP MITRE ATT&CK

**Clasificación de distribución:** Pública

## Objetivo

El Agente Ciberseguridad Loto puede investigar grupos APT, alias, software y técnicas, y validar mapeos contra una colección oficial MITRE ATT&CK STIX 2.1. La función sirve para reportes, terminal, JSON, incidentes, hunting, reglas y ejercicios Purple Team.

La fuente pública preferida es `mitre-attack/attack-stix-data`. El paquete no incluye una copia del dataset para evitar datos obsoletos, dependencia de red y crecimiento innecesario. Un operador autorizado puede preservar localmente el bundle de Enterprise, Mobile o ICS, registrar procedencia y fecha, calcular SHA-256 y usar los scripts offline.

## Flujo

1. Obtener la colección STIX mediante una herramienta HTTPS aprobada del host o un canal corporativo.
2. Registrar repositorio, dominio, versión o fecha, archivo, tamaño, SHA-256 y fecha de consulta.
3. Buscar el grupo por nombre, alias o `G####`.
4. Resolver únicamente relaciones STIX `uses` vigentes hacia técnicas `T####` o subtécnicas `T####.###`.
5. Correlacionar cada relación con evidencia del caso; ATT&CK no prueba por sí solo la atribución.
6. Elaborar los pasos 1 a 10 de cada TTP por separado.
7. Validar el JSON del mapeo contra el mismo bundle y conservar el resultado.
8. Aplicar validación defensiva, revisión humana y manifiesto antes de distribuir.

## Búsqueda local

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Search-AttackStix.ps1 -BundlePath .\evidencia-publica\enterprise-attack.json -Query APT29 -ObjectType group -IncludeTechniques
```

La salida incluye hash del bundle, objeto del grupo, aliases, estado y técnicas relacionadas. El script no consulta Internet.

## Validación del mapeo

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Test-AttackMapping.ps1 -Path .\evidencia-publica\mapeo.json -BundlePath .\evidencia-publica\enterprise-attack.json
```

El formato está documentado en `.github/skills/threat-actor-intelligence/schemas/attack-mapping.schema.json`. La validación comprueba:

- hash exacto del bundle;
- grupo y técnica existentes y vigentes;
- nombres e identificadores canónicos;
- relación activa grupo → técnica;
- tácticas declaradas;
- evidencia no vacía;
- estado `validated`;
- diez pasos consecutivos y sus fases;
- revisión humana obligatoria.

## Secuencia requerida por TTP

Cada técnica debe presentar exactamente esta secuencia:

1. Contexto.
2. Precondiciones.
3. Procedimiento observado.
4. Evidencia.
5. Telemetría.
6. Detección.
7. Prevención y mitigación.
8. Validación segura.
9. Contención, reversa y recuperación.
10. Resultado y riesgo residual.

Los campos desconocidos se registran como `no determinado`; nunca se completan con suposiciones silenciosas.

## Interpretación

- **Objeto de grupo validado:** MITRE mantiene ese objeto en la colección consultada.
- **Relación validada:** el bundle contiene una relación vigente `uses` entre grupo y técnica.
- **TTP del incidente validado:** además existe evidencia del caso que sustenta el comportamiento.
- **Atribución validada:** una fuente primaria identificable atribuye la actividad; sigue siendo una afirmación de esa fuente.
- **Cobertura validada:** una regla o control fue probado contra telemetría real o sintética apropiada; una etiqueta ATT&CK no basta.

## Límites

No se permite descarga automática de repositorios, malware o PoC. No se envía evidencia interna a servicios externos. Las colecciones ATT&CK cambian y deben fecharse. Una técnica relacionada con un grupo no demuestra que se haya usado en un incidente concreto. La emulación requiere laboratorio aislado o autorización específica.
