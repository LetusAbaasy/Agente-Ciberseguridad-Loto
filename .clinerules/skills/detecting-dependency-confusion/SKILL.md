---
name: deteccion-de-confusion-de-dependencias
description: Detecta y previene la confusión de dependencias (resolución de nombres de paquetes públicos sobre privados) en npm, PyPI y Maven enumerando nombres de paquetes internos reclamables con herramientas como `confused` y OWASP `dep-scan`, y luego aplicando restricciones de origen mediante `.npmrc`, `pip.conf`/`pyproject.toml` y Maven `settings.xml`. Úsese al incorporar un repositorio a un programa de seguridad de la cadena de suministro, al auditar lockfiles/manifiestos en busca de dependencias confundibles o tras un incidente que pueda haber filtrado nombres de paquetes internos.
domain: ciberseguridad
subdomain: seguridad-de-la-cadena-de-suministro
tags:
- seguridad-de-la-cadena-de-suministro
- confusion-de-dependencias
- npm
- pypi
- maven
- gestion-de-paquetes
- devsecops
- secuestro-de-espacios-de-nombres
nist_csf:
- ID.RA-09
mitre_attack:
- T1195.001
---
# Detección de confusión de dependencias

> **Aviso legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas, ingeniería defensiva y fines educativos. Registrar o reclamar espacios de nombres de paquetes que no le pertenecen, o probar canalizaciones de compilación sin autorización por escrito, puede ser ilegal y violar los términos de servicio de los registros públicos. Realice actividades de reclamación de espacios de nombres o pruebas de resolución únicamente sobre nombres e infraestructura que controle o esté explícitamente autorizado a evaluar.

## Descripción general

La confusión de dependencias (también llamada ataque de sustitución o suplantación de espacio de nombres) fue popularizada por Alex Birsan en 2021 cuando logró introducir código malicioso en los sistemas de compilación internos de Apple, Microsoft, PayPal y docenas de otras organizaciones. La causa raíz es que muchos gestores de paquetes, cuando se configuran para resolver desde un registro interno/privado y uno público a la vez, prefieren la copia con el **número de versión más alto** en lugar de respetar el origen. Un atacante que conozca el nombre de un paquete privado (`@acme/internal-utils`, `acme-billing-sdk`) puede publicar un paquete malicioso con el **mismo nombre** en el registro público (npmjs.com, PyPI, Maven Central) con una versión muy alta (p. ej., `99.0.0`). Cuando el ejecutor de CI/CD o la máquina de un desarrollador de la víctima resuelve las dependencias, descarga el paquete público del atacante, ejecuta sus scripts de instalación y la cadena de suministro queda comprometida.

Esta habilidad cubre ambas mitades del problema: la **detección** —enumerar nombres de paquetes internos que no están registrados (ocupados defensivamente) en los registros públicos y, por lo tanto, son reclamables, utilizando `confused` y OWASP `dep-scan`— y la **prevención** —fijar ámbitos/espacios de nombres (scopes) a registros privados, registrar paquetes marcadores de posición (placeholder) y aplicar restricciones de origen en `.npmrc`, `pip.conf`/`pyproject.toml` y Maven `settings.xml`. Los nombres de paquetes internos se filtran constantemente: en lockfiles confirmados, sourcemaps, paquetes JS públicos, capas de Docker y trazas de pila de errores, por lo que esto se trata como un problema de gestión de superficie de ataque, no como una verificación única.

## Cuándo usarlo

- Al incorporar un repositorio u organización a un programa de seguridad de la cadena de suministro y necesitar establecer una línea base de qué paquetes internos son reclamables en registros públicos.
- Cuando los pipelines de CI/CD resuelven dependencias desde registros tanto privados como públicos (feeds mixtos/híbridos).
- Después de cualquier incidente en el que los nombres de paquetes internos puedan haber quedado expuestos (código fuente filtrado, paquete público, repositorio comprometido).
- Al auditar archivos `package.json`, `requirements.txt`, `pom.xml`, `composer.json` o `Gemfile.lock` en busca de dependencias confundibles.
- Como control periódico programado para detectar nuevos paquetes internos que aún no han sido registrados defensivamente.

## Requisitos previos

- Go 1.20+ para instalar `confused`:
  ```bash
  go install github.com/visma-prodsec/confused@latest
  # binary lands in $(go env GOPATH)/bin/confused
  ```
- Python 3.10+ para OWASP dep-scan:
  ```bash
  pip install owasp-depscan
  # or container: docker pull ghcr.io/owasp-dep-scan/dep-scan
  ```
- Node.js + npm (para remediación con `.npmrc` y `npm config`) y acceso a su registro privado (Artifactory, Nexus, Azure Artifacts, GitHub Packages, AWS CodeArtifact).
- Acceso de lectura a los repositorios / lockfiles evaluados y acceso de escritura a su registro privado para el registro defensivo.

## Objetivos

- Enumerar cada dependencia interna declarada en manifiestos de proyecto en npm, PyPI, Maven, Composer y RubyGems.
- Determinar qué nombres internos **no** están presentes en el registro público correspondiente y, por lo tanto, son reclamables.
- Distinguir la exposición real de los falsos positivos (paquetes con ámbito/scope, nombres ya reflejados).
- Aplicar controles de fijación de registro y restricción de ámbito que hagan imposible la sustitución pública.
- Registrar defensivamente paquetes marcadores de posición para nombres internos no reclamados.
- Establecer un control de detección recurrente en CI para detectar dependencias confundibles recién introducidas.

## Mapeo MITRE ATT&CK

| ID de técnica | Nombre de técnica | Relevancia |
|---------------|-------------------|------------|
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Técnica principal: el atacante sustituye una dependencia interna por un paquete público malicioso. |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Categoría más amplia que cubre los artefactos de compilación comprometidos que se producen una vez que la confusión tiene éxito. |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Los scripts de ciclo de vida `preinstall`/`postinstall` de npm ejecutan JavaScript del atacante durante la resolución. |
| T1071.001 | Application Layer Protocol: Web Protocols | El paquete sustituido envía información del entorno o credenciales robadas al endpoint HTTP(S) del atacante. |

## Flujo de trabajo

### 1. Inventariar manifiestos en todo el código base
Localice cada manifiesto de dependencias para que no se pase nada por alto.
```bash
# Find all supported manifests in a monorepo
find . -type f \( \
  -name package.json -o \
  -name requirements.txt -o \
  -name pom.xml -o \
  -name composer.json -o \
  -name Gemfile.lock \
\) -not -path '*/node_modules/*' -print
```

### 2. Escanear manifiestos de npm con confused
`confused` lee el manifiesto e informa cada nombre de dependencia **no encontrado** en el registro público; esos son candidatos para confusión.
```bash
# npm (default language is npm)
confused -l npm package.json

# Treat your known-good scopes as secure to suppress false positives (supports wildcards)
confused -l npm -s '@acme/*,@acme-internal/*' package.json

# Verbose, to see each lookup
confused -l npm -v package.json
```

### 3. Escanear manifiestos de PyPI, Maven, Composer y RubyGems
La bandera `-l` selecciona el ecosistema; cada uno se asigna a su archivo de manifiesto estándar.
```bash
confused -l pip requirements.txt          # PyPI  -> requirements.txt
confused -l mvn pom.xml                    # Maven -> pom.xml
confused -l composer composer.json        # PHP   -> composer.json
confused -l rubygems Gemfile.lock         # Ruby  -> Gemfile.lock
```

### 4. Comprobación cruzada con el modo de espacio de nombres privado de OWASP dep-scan
dep-scan confirma la exposición a confusión para los espacios de nombres privados declarados y la incorpora a una auditoría de riesgos más amplia.
```bash
# Flag private namespaces accidentally claimable on public registries
depscan --src $PWD --reports-dir ./reports \
  --private-ns acme,acme_internal,@acme

# Enable deep package risk audit (npm + pypi): typosquats, takeover risk, etc.
depscan --src $PWD --reports-dir ./reports --risk-audit
```

### 5. Clasificar candidatos y confirmar reclamabilidad
Para cada nombre marcado, verifique que realmente no exista en el registro público (un 404 significa que es reclamable).
```bash
# npm: a 404 status means the name is unregistered on the public registry
curl -s -o /dev/null -w "%{http_code}\n" https://registry.npmjs.org/@acme%2finternal-utils

# PyPI: 404 from the JSON API means the project name is free
curl -s -o /dev/null -w "%{http_code}\n" https://pypi.org/pypi/acme-billing-sdk/json
```

### 6. Remediar npm con fijación de ámbito a registro (scope-to-registry pinning)
Vincule cada ámbito interno al registro privado para que nunca pueda resolverse un paquete público con el mismo nombre.
```ini
# .npmrc (project root, committed)
@acme:registry=https://artifactory.example.com/api/npm/npm-internal/
//artifactory.example.com/api/npm/npm-internal/:_authToken=${NPM_TOKEN}

# Force the default registry to a single proxy that does NOT merge public + private
registry=https://artifactory.example.com/api/npm/npm-virtual/
```
Verifique el origen de resolución antes de instalar:
```bash
npm config get @acme:registry
npm install --dry-run   # confirm @acme/* resolves from the private host
```

### 7. Remediar PyPI y Maven
Fije la resolución de índice de Python y el reflejo (mirroring) de Maven para que las fuentes públicas no puedan ocultar artefactos internos.
```toml
# pyproject.toml (PEP 621 / pip >= 23): explicit index pinning
[tool.pip]
index-url = "https://artifactory.example.com/api/pypi/pypi-internal/simple/"
# Do NOT use extra-index-url for internal packages — pip merges and picks highest version.
```
```xml
<!-- ~/.m2/settings.xml: mirror everything through a single virtual repo -->
<mirrors>
  <mirror>
    <id>internal-virtual</id>
    <mirrorOf>*</mirrorOf>
    <url>https://artifactory.example.com/artifactory/maven-virtual</url>
  </mirror>
</mirrors>
```

### 8. Registrar defensivamente paquetes marcadores de posición
Para los nombres que no pueda aislar completamente, reclame usted mismo el nombre público con un marcador de posición vacío y no funcional para que un atacante no pueda hacerlo.
```bash
# npm placeholder claim (scoped, public)
mkdir acme-internal-utils && cd acme-internal-utils
npm init -y
npm pkg set version=0.0.1-placeholder description="Reserved internal name. Do not use."
npm publish --access public
```

### 9. Integrar la detección en CI
Haga fallar el pipeline si aparece cualquier nueva dependencia confundible.
```yaml
# .github/workflows/depconfusion.yml
name: dependency-confusion
on: [push, pull_request]
jobs:
  confused:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: '1.22' }
      - run: go install github.com/visma-prodsec/confused@latest
      - name: Scan npm manifest
        run: $(go env GOPATH)/bin/confused -l npm -s '@acme/*' package.json
```

### 10. Ejecutar el script auxiliar incluido para clasificación por lotes
Utilice el archivo `agent.py` incluido para escanear un árbol de directorios y emitir un informe estructurado que combine `confused` y sondeos de registros en vivo.
```bash
python scripts/agent.py --path . --ecosystem npm \
  --secure-namespaces '@acme/*,@acme-internal/*' \
  --output report.json
```

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| confused | Detectar espacios de nombres libres pendientes para dependencias declaradas | https://github.com/visma-prodsec/confused |
| ConfusedDotnet | La misma comprobación para NuGet/.NET | https://github.com/visma-prodsec/ConfusedDotnet |
| OWASP dep-scan | Auditoría de riesgos incl. comprobación de confusión `--private-ns` | https://github.com/owasp-dep-scan/dep-scan |
| OWASP CI/CD Top 10 | CICD-SEC-03 Dependency Chain Abuse | https://owasp.org/www-project-top-10-ci-cd-security-risks/ |
| Investigación de Birsan | Artículo original sobre confusión de dependencias | https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610 |
| Documentación de scopes de npm | Referencia de fijación de ámbito a registro | https://docs.npmjs.com/cli/v10/using-npm/scope |

## Criterios de validación

- [ ] Todos los manifiestos de dependencias en el código base enumerados.
- [ ] `confused` ejecutado para cada ecosistema relevante con espacios de nombres seguros proporcionados.
- [ ] OWASP dep-scan `--private-ns` ejecutado y conciliado con la salida de `confused`.
- [ ] Cada nombre marcado confirmado como reclamable (404) o descartado como falso positivo.
- [ ] Ámbitos internos fijados al registro privado en `.npmrc` / configuración de `pip` / espejo de Maven.
- [ ] `extra-index-url` y feeds virtuales combinados revisados para detectar riesgo de extracción de la versión más alta.
- [ ] Paquetes marcadores de posición registrados para nombres que no pueden aislarse.
- [ ] Trabajo de CI aplica la comprobación en cada push/PR.
- [ ] Hallazgos documentados con responsable y estado de remediación.
