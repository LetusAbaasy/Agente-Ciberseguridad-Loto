---
name: realizar-analisis-estatico-de-aplicaciones-android-con-mobsf
description: 'Realiza un análisis estático automatizado de aplicaciones Android usando
  Mobile Security Framework (MobSF) para identificar secretos codificados de forma rígida,
  permisos inseguros, componentes vulnerables, criptografía débil y fallas de seguridad
  a nivel de código sin ejecutar la aplicación. Úsalo al evaluar archivos APK/AAB de
  Android en busca de vulnerabilidades de seguridad antes del despliegue, durante pruebas
  de penetración o como parte de puertas de seguridad en CI/CD. Se activa para solicitudes
  relacionadas con análisis estático de Android, escaneo con MobSF, evaluación de seguridad
  de APK o revisión de código de aplicaciones móviles.'
domain: cybersecurity
subdomain: mobile-security
tags:
- seguridad-movil
- android
- mobsf
- analisis-estatico
- owasp-mobile
- pruebas-de-penetracion
nist_csf:
- PR.PS-01
- PR.AA-05
- ID.RA-01
- DE.CM-09
mitre_attack:
- T1059
- T1056
- T1036
- T1078
---

# Análisis estático de aplicaciones Android con MobSF

## Cuándo utilizarlo

Usa esta habilidad cuando:
- Realices evaluaciones de seguridad de archivos APK o AAB de Android antes de su lanzamiento a producción
- Integres escaneo automatizado de seguridad móvil en pipelines de CI/CD
- Ejecutes el triaje inicial de aplicaciones Android durante ejercicios de pruebas de penetración
- Revises aplicaciones Android de terceros para detectar riesgos de seguridad en la cadena de suministro

**No uses** esta habilidad como reemplazo de la revisión manual de código o del análisis dinámico: el análisis estático de MobSF detecta vulnerabilidades basadas en patrones, pero no identifica fallas lógicas en tiempo de ejecución.

## Requisitos previos

- MobSF v4.x instalado mediante Docker (`docker pull opensecurity/mobile-security-framework-mobsf`) o configuración local
- Archivo APK, AAB o ZIP de código fuente de Android objetivo
- Python 3.10+ para la integración con la API REST de MobSF
- Descompilador JADX (incluido con MobSF) para recuperar código fuente Java/Kotlin
- Acceso de red a la interfaz web de MobSF (por defecto: http://localhost:8000)

## Flujo de trabajo

### Paso 1: Desplegar MobSF y obtener la clave de API

Lanza MobSF mediante Docker para un escaneo aislado y reproducible:

```bash
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
```

Obtén la clave de la API REST desde la interfaz web de MobSF en `http://localhost:8000/api_docs` o desde la salida de consola al iniciar. La clave de API permite realizar escaneos de forma programática.

### Paso 2: Subir el APK para análisis estático

Sube el APK objetivo mediante la API REST de MobSF:

```bash
curl -F "file=@target_app.apk" http://localhost:8000/api/v1/upload \
  -H "Authorization: <API_KEY>"
```

La respuesta incluye el identificador `hash` que se usa para las llamadas posteriores a la API. MobSF descompila automáticamente el APK con JADX, extrae el archivo `AndroidManifest.xml` e indexa todos los recursos.

### Paso 3: Iniciar y obtener los resultados del escaneo estático

Inicia el escaneo estático y obtén los resultados:

```bash
# Trigger scan
curl -X POST http://localhost:8000/api/v1/scan \
  -H "Authorization: <API_KEY>" \
  -d "scan_type=apk&file_name=target_app.apk&hash=<FILE_HASH>"

# Retrieve JSON report
curl -X POST http://localhost:8000/api/v1/report_json \
  -H "Authorization: <API_KEY>" \
  -d "hash=<FILE_HASH>"
```

### Paso 4: Analizar hallazgos críticos

El análisis estático de MobSF cubre estas categorías mapeadas a OWASP Mobile Top 10 2024:

**Análisis del manifiesto (M8 - Configuración incorrecta de seguridad)**:
- Activities, services, receivers y content providers exportados sin restricciones de permisos
- `android:debuggable="true"` dejado habilitado
- `android:allowBackup="true"` que permite la extracción de datos mediante ADB
- Falta de `android:networkSecurityConfig` para fijación de certificados (certificate pinning)

**Análisis de código (M1 - Uso inadecuado de credenciales)**:
- Claves de API, contraseñas y tokens codificados de forma rígida en el código fuente Java/Kotlin
- Uso inseguro de SharedPreferences para almacenar datos sensibles
- Implementaciones criptográficas débiles o rotas (modo ECB, IV estático, claves fijas)

**Seguridad de red (M5 - Comunicación insegura)**:
- Ausencia de configuración de fijación de certificados
- TrustManagers personalizados que aceptan todos los certificados
- Tráfico HTTP en texto plano permitido sin excepciones de dominio

**Análisis binario (M7 - Protecciones binarias insuficientes)**:
- Falta de ofuscación con ProGuard/R8
- Vulnerabilidades en librerías nativas (stack canaries, bit NX, PIE)
- Ausencia de detección de depurador

### Paso 5: Generar y exportar informes

Exporta los hallazgos en múltiples formatos para comunicarlos a las partes interesadas:

```bash
# PDF report
curl -X POST http://localhost:8000/api/v1/download_pdf \
  -H "Authorization: <API_KEY>" \
  -d "hash=<FILE_HASH>" -o report.pdf

# JSON for programmatic processing
curl -X POST http://localhost:8000/api/v1/report_json \
  -H "Authorization: <API_KEY>" \
  -d "hash=<FILE_HASH>" -o report.json
```

### Paso 6: Integrar en el pipeline de CI/CD

Agrega el escaneo de MobSF como una puerta de control en la compilación:

```yaml
# GitHub Actions example
- name: MobSF Static Analysis
  run: |
    UPLOAD=$(curl -s -F "file=@app/build/outputs/apk/release/app-release.apk" \
      http://mobsf:8000/api/v1/upload -H "Authorization: $MOBSF_API_KEY")
    HASH=$(echo $UPLOAD | jq -r '.hash')
    curl -s -X POST http://mobsf:8000/api/v1/scan \
      -H "Authorization: $MOBSF_API_KEY" \
      -d "scan_type=apk&file_name=app-release.apk&hash=$HASH"
    SCORE=$(curl -s -X POST http://mobsf:8000/api/v1/scorecard \
      -H "Authorization: $MOBSF_API_KEY" -d "hash=$HASH" | jq '.security_score')
    if [ "$SCORE" -lt 60 ]; then exit 1; fi
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Análisis estático** | Examen del código y los recursos de la aplicación sin ejecutar el programa; detecta vulnerabilidades estructurales y basadas en patrones |
| **Descompilación de APK** | Proceso de recuperación del código fuente Java/Kotlin a partir del bytecode Dalvik compilado usando herramientas como JADX o apktool |
| **AndroidManifest.xml** | Archivo de configuración que declara los componentes, permisos y atributos de seguridad de la aplicación; objetivo principal para el análisis del manifiesto |
| **Fijación de certificados (Certificate Pinning)** | Técnica que vincula una aplicación a certificados de servidor específicos para prevenir ataques de intermediario mediante CA maliciosas |
| **ProGuard/R8** | Herramientas de ofuscación y reducción de código que dificultan la ingeniería inversa al renombrar clases y eliminar código no utilizado |

## Herramientas y sistemas

- **MobSF**: Marco automatizado de análisis de seguridad móvil compatible con análisis estático y dinámico de aplicaciones Android e iOS
- **JADX**: Descompilador de Dex a Java para recuperar código fuente legible a partir de archivos APK de Android
- **apktool**: Herramienta para ingeniería inversa de archivos APK de Android que decodifica recursos a una forma cercana a la original
- **Android Lint**: Herramienta de análisis estático de Google para detectar problemas de calidad de código y seguridad específicos de Android
- **Semgrep**: Motor de análisis estático basado en patrones con paquetes de reglas específicas para móviles para detección personalizada de vulnerabilidades

## Errores comunes

- **Ignorar falsos positivos**: MobSF marca patrones como `password` en nombres de variables incluso cuando no almacenan credenciales reales. Realiza el triaje manual de todos los hallazgos de severidad ALTA antes de informarlos.
- **No detectar código ofuscado**: La precisión del análisis estático disminuye significativamente frente a aplicaciones ofuscadas. Complementa con análisis dinámico para aplicaciones que usen DexGuard o empaquetadores personalizados.
- **Reglas de MobSF desactualizadas**: Las reglas de seguridad evolucionan con los niveles de API de Android. Asegúrate de que MobSF esté actualizado para coincidir con la versión `targetSdkVersion` de la aplicación objetivo.
- **Omitir el análisis de código nativo**: MobSF analiza Java/Kotlin, pero tiene cobertura limitada para librerías nativas C/C++. Usa `checksec` y revisión manual para archivos `.so`.
