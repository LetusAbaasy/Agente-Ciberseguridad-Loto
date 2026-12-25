---
name: implementando-deteccion-de-kill-switch-de-ransomware
description: 'Analiza mecanismos kill switch en ransomware, incluyendo guardas de ejecución
  basadas en mutex, interruptores basados en dominio (al estilo WannaCry) y comprobaciones de terminación
  en el registro, y luego implementa vacunación de mutex y monitoreo de dominios kill switch para detener
  el ransomware antes de que se ejecute. Úsalo al analizar guardas de ejecución de una muestra o desplegar
  vacunación y monitoreo como control defensivo.

  '
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- kill-switch
- mutex
- detection
- WannaCry
- malware-analysis
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1486
- T1490
mitre_f3:
  tactics:
  - positioning
  - monetization
  techniques:
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1017
    name: Conversion to Physical Monetary Instruments
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer of funds
    tactic: monetization
    source: f3
---


# Implementación de detección de kill switch de ransomware

## Cuándo utilizarlo

- Al analizar una muestra de ransomware para determinar si contiene un mecanismo kill switch (mutex, dominio o registro)
- Al desplegar vacunación proactiva de mutex en endpoints para evitar la ejecución de familias conocidas de ransomware
- Al supervisar DNS en busca de consultas a dominios kill switch que indiquen intentos de verificación antes del cifrado
- Durante la respuesta a incidentes para determinar rápidamente si una variante puede detenerse activando su kill switch
- Al crear firmas de detección para eventos de creación de mutex de ransomware mediante telemetría Sysmon o EDR

**No utilizar** la vacunación de kill switch como defensa principal. No todas las familias de ransomware implementan kill switches y las que sí lo hacen pueden eliminarlos en versiones más recientes. Es una capa complementaria de detección y prevención.

## Requisitos previos

- Python 3.8+ con `ctypes` (Windows) para creación y enumeración de mutex
- Sysmon instalado con Event ID 1 (creación de procesos) y Event ID 17/18 (eventos de canalización/mutex) configurados
- Acceso a un entorno sandbox de análisis de malware para identificar mecanismos kill switch en muestras
- Capacidad de monitoreo DNS para detectar intentos de resolución de dominios kill switch
- Familiaridad con componentes internos de Windows: mutex (mutants), objetos del kernel y canalizaciones con nombre
- Base de datos de referencia de mutex conocidos de ransomware (`github.com/albertzsigovits/malware-mutex`)

## Flujo de trabajo

### Paso 1: Identificar mecanismos kill switch en ransomware

Analiza las muestras en busca de patrones comunes de kill switch:

```
Kill Switch Types Found in Ransomware:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. MUTEX-BASED (most common):
   - Ransomware creates a named mutex at startup
   - If mutex already exists → another instance is running → exit
   - Defense: Pre-create the mutex to prevent execution
   - Examples:
     WannaCry:     Global\MsWinZonesCacheCounterMutexA
     Conti:        kasKDJSAFJauisiudUASIIQWUA82
     REvil:        Global\{GUID-based-on-machine}
     Ryuk:         Global\YOURPRODUCT_MUTEX

2. DOMAIN-BASED:
   - Ransomware resolves a hardcoded domain before executing
   - If domain resolves → security sandbox detected → exit
   - Defense: Register/sinkhole the domain to activate kill switch
   - Examples:
     WannaCry v1:  iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com
     WannaCry v1:  fferfsodp9ifjaposdfjhgosurijfaewrwergwea.com

3. REGISTRY-BASED:
   - Check for specific registry key/value before executing
   - If key exists → exit (anti-analysis or kill switch)
   - Defense: Create the registry key proactively

4. FILE-BASED:
   - Check for existence of specific file or directory
   - If marker file exists → exit
   - Defense: Create the marker file on all endpoints

5. LANGUAGE-BASED:
   - Check system language/keyboard layout
   - Exit if Russian/CIS country keyboard detected
   - Common in Eastern European ransomware groups
```

### Paso 2: Desplegar vacunación de mutex

Crea de forma previa mutex conocidos de ransomware en los endpoints para impedir su ejecución:

```python
# Windows mutex vaccination using ctypes
import ctypes
from ctypes import wintypes

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

def create_mutex(name):
    """Create a named mutex to vaccinate against ransomware."""
    handle = kernel32.CreateMutexW(None, False, name)
    error = ctypes.get_last_error()
    if handle == 0:
        return False, f"Failed to create mutex: error {error}"
    if error == 183:  # ERROR_ALREADY_EXISTS
        return True, f"Mutex already exists (already vaccinated): {name}"
    return True, f"Mutex created successfully: {name}"

KNOWN_RANSOMWARE_MUTEXES = [
    "Global\\MsWinZonesCacheCounterMutexA",        # WannaCry
    "Global\\kasKDJSAFJauisiudUASIIQWUA82",        # Conti
    "Global\\YOURPRODUCT_MUTEX",                     # Ryuk variant
    "Global\\JhbGjhBsSQjz",                         # Maze
    "Global\\sdjfhksjdhfsd",                         # Generic ransomware
]
```

### Paso 3: Supervisar eventos de creación de mutex

Utiliza Sysmon para detectar cuándo el ransomware crea sus mutex característicos:

```xml
<!-- Sysmon configuration for mutex monitoring -->
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <!-- Event ID 1: Process creation with mutex indicators -->
    <ProcessCreate onmatch="include">
      <CommandLine condition="contains">mutex</CommandLine>
      <CommandLine condition="contains">CreateMutex</CommandLine>
    </ProcessCreate>
  </EventFiltering>
</Sysmon>
```

```
Detection via Event Logs:
━━━━━━━━━━━━━━━━━━━━━━━━
Windows Security Log:
  Event ID 4688: Process creation (enable command line logging)

Sysmon:
  Event ID 1:  Process create (includes command line and hashes)
  Event ID 17: Pipe created (named pipes, similar to mutexes)

PowerShell detection:
  Event ID 4104: Script block logging (detect mutex creation in scripts)

Velociraptor artifact:
  Windows.Detection.Mutants - Enumerates all named mutant objects
```

### Paso 4: Supervisar DNS en busca de dominios kill switch

Detecta intentos de resolución de dominios kill switch basados en DNS:

```
DNS Monitoring for Kill Switch Domains:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. Monitor DNS queries for known kill switch domains
2. High-entropy domain names (>4.0 entropy in domain label) may indicate
   ransomware kill switch domains or DGA-generated C2 domains
3. Queries to newly registered domains from endpoints that typically
   only access well-established domains

Indicators:
  - Domain with no prior resolution history
  - Domain registered in last 24-72 hours
  - High character entropy in domain name
  - Resolution attempt followed by either mass encryption (kill switch failed)
    or process termination (kill switch activated)
```

### Paso 5: Enumerar mutex activos para respuesta a incidentes

Durante un incidente activo, escanea los endpoints en busca de mutex asociados a ransomware:

```powershell
# PowerShell: List all named mutant objects using Sysinternals Handle
# handle.exe -a -p <PID> | findstr "Mutant"

# Velociraptor query for mutex hunting:
# SELECT * FROM glob(globs="\\BaseNamedObjects\\*") WHERE Name =~ "mutex_pattern"

# Python-based enumeration (requires pywin32):
# import win32event
# handle = win32event.OpenMutex(0x00100000, False, "Global\\MutexName")
```

## Verificación

- Verifica la vacunación de mutex intentando crear el mismo mutex (debería devolver `ERROR_ALREADY_EXISTS`)
- Comprueba que los mutex vacunados sobrevivan a un reinicio del sistema (no lo hacen por defecto; vuelve a aplicarlos al inicio mediante tarea programada)
- Confirma que el monitoreo DNS detecte consultas de prueba hacia dominios kill switch conocidos
- Valida la generación de eventos Sysmon para creación de mutex ejecutando un script de prueba
- Comprueba que la vacunación no interfiera con aplicaciones legítimas que usen nombres de mutex similares
- Prueba frente a muestras reales de ransomware en un sandbox aislado para confirmar la activación del kill switch

## Conceptos clave

| Término | Definición |
|------|------------|
| **Mutex (Mutant)** | Objeto de sincronización del kernel de Windows usado para asegurar que solo se ejecute una instancia de un programa; el ransomware emplea mutex con nombre para evitar reinfecciones |
| **Kill Switch** | Mecanismo en un ransomware que provoca su terminación sin cifrar si se cumple cierta condición (mutex existente, dominio resoluble o archivo presente) |
| **Vacunación de mutex** | Creación proactiva en endpoints de mutex con nombres coincidentes con mutex de ransomware conocidos para impedir su ejecución |
| **Sumidero de dominio (Sinkhole)** | Registro o redirección de un dominio malicioso hacia un servidor controlado; se usa para activar kill switches basados en dominio |
| **DGA (Domain Generation Algorithm)** | Algoritmo empleado por malware para generar nombres de dominio pseudoaleatorios para comunicación C2, incorporando en ocasiones verificaciones de kill switch |

## Herramientas y sistemas

- **Sysmon**: Monitor del sistema de Microsoft que proporciona Event ID 17/18 para supervisar creación de canalizaciones con nombre y mutex
- **Velociraptor**: Herramienta de visibilidad en endpoints con artefactos integrados para enumerar objetos mutant (mutex) en Windows
- **Sysinternals Handle**: Herramienta CLI para listar controladores abiertos, incluidos mutex con nombre por proceso
- **malware-mutex (GitHub)**: Base de datos mantenida por la comunidad con mutex utilizados por familias conocidas de malware
- **ANY.RUN**: Sandbox interactivo de malware que reporta la creación de mutex durante el análisis dinámico
- **PassiveDNS**: Infraestructura de monitoreo DNS para detectar intentos de resolución de dominios kill switch