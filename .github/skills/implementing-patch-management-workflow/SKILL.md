---
name: implementacion-de-flujo-de-gestion-de-parches
description: La gestión de parches es el proceso sistemático de identificar, probar, desplegar
  y verificar actualizaciones de software para remediar vulnerabilidades en toda la infraestructura
  de TI de una organización. Un flujo de trabajo eficaz de gestión de parches reduce la superficie
  de ataque y minimiza la interrupción operativa mediante pruebas estructuradas, puertas de aprobación
  y despliegues escalonados.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- gestion-de-vulnerabilidades
- gestion-de-parches
- wsus
- sccm
- ansible
- riesgo
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---
# Implementación del flujo de trabajo de gestión de parches

## Descripción general
La gestión de parches es el proceso sistemático de identificar, probar, desplegar y verificar actualizaciones de software para remediar vulnerabilidades en toda la infraestructura de TI de una organización. Un flujo de trabajo eficaz de gestión de parches reduce la superficie de ataque y minimiza la interrupción operativa mediante pruebas estructuradas, puertas de aprobación y despliegues escalonados.

## Cuándo usarlo

- Al implementar o configurar capacidades de flujo de trabajo de gestión de parches en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos
- Resultados de escaneos de vulnerabilidades que identifiquen parches faltantes
- Herramientas de gestión de parches (WSUS, SCCM/MECM, Ansible, Intune, Jamf)
- Entorno de pruebas que refleje producción
- Proceso de gestión de cambios (ITIL o equivalente)
- Inventario de activos con versiones de SO y aplicaciones

## Conceptos clave

### Fases del ciclo de vida de parches
1. **Descubrimiento**: Identificar parches disponibles de proveedores y escaneos de vulnerabilidades
2. **Evaluación**: Evaluar la aplicabilidad y el riesgo del parche
3. **Priorización**: Clasificar parches por gravedad, explotabilidad y criticidad del activo
4. **Pruebas**: Validar parches en un entorno no productivo
5. **Aprobación**: Revisión y aprobación por el comité asesor de cambios (CAB)
6. **Despliegue**: Implementación escalonada en sistemas de producción
7. **Verificación**: Confirmar la instalación exitosa y la ausencia de regresiones
8. **Informes**: Documentar métricas de cumplimiento y excepciones

### Categorías de parches
- **Parches de seguridad**: Corrigen CVEs y vulnerabilidades de seguridad
- **Actualizaciones críticas**: Correcciones de errores no relacionados con seguridad que afectan la estabilidad
- **Paquetes de servicio (Service Packs)**: Colecciones acumulativas de actualizaciones
- **Actualizaciones de características**: Nueva funcionalidad (actualizaciones de características de Windows, etc.)
- **Actualizaciones de firmware**: Firmware de BIOS/UEFI, NIC y controladores de almacenamiento
- **Parches de terceros**: Adobe, Java, Chrome, Firefox, etc.

### Anillos de despliegue (Despliegue escalonado)
| Anillo | Entorno | % de la flota | Tiempo de observación | Propósito |
|--------|---------|---------------|-----------------------|-----------|
| Ring 0 | Laboratorio/Pruebas | N/A | 24-48 hrs | Validación funcional |
| Ring 1 | Adoptantes tempranos de TI | 5% | 48-72 hrs | Piloto en condiciones reales |
| Ring 2 | Piloto de negocio | 15% | 5-7 días | Compatibilidad más amplia |
| Ring 3 | Despliegue general | 50% | 7-14 días | Implementación principal |
| Ring 4 | Misión crítica | 30% | Después de Ring 3 | Despliegue final |

## Flujo de trabajo

### Paso 1: Configurar fuentes de parches

```bash
# WSUS (Windows Server Update Services)
# Configure WSUS server to sync with Microsoft Update
# Via PowerShell on WSUS server:
Install-WindowsFeature -Name UpdateServices -IncludeManagementTools
& "C:\Program Files\Update Services\Tools\WsusUtil.exe" postinstall CONTENT_DIR=D:\WSUS

# Configure GPO for WSUS clients
# Computer Configuration > Administrative Templates > Windows Components > Windows Update
# Specify intranet Microsoft update service location: http://wsus-server:8530
```

```yaml
# Ansible: Configure patch repositories for Linux
# roles/patch-management/tasks/configure_repos.yml
---
- name: Configure RHEL patch repository
  yum_repository:
    name: rhel-patches
    description: RHEL Security Patches
    baseurl: https://satellite.corp.local/pulp/repos/patches
    gpgcheck: yes
    gpgkey: file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release
    enabled: yes

- name: Configure Ubuntu patch sources
  apt_repository:
    repo: "deb https://apt-mirror.corp.local/ubuntu {{ ansible_distribution_release }}-security main"
    state: present
  when: ansible_os_family == "Debian"
```

### Paso 2: Evaluación automatizada de parches

```python
# patch_assessment.py - Correlate vulnerability scans with available patches
import subprocess
import platform
import json

def get_windows_pending_patches():
    """Query Windows Update for pending patches via PowerShell."""
    ps_cmd = """
    $Session = New-Object -ComObject Microsoft.Update.Session
    $Searcher = $Session.CreateUpdateSearcher()
    $Results = $Searcher.Search("IsInstalled=0 AND Type='Software'")
    $Results.Updates | ForEach-Object {
        [PSCustomObject]@{
            Title = $_.Title
            KB = ($_.KBArticleIDs -join ',')
            Severity = $_.MsrcSeverity
            Size = [math]::Round($_.MaxDownloadSize / 1MB, 2)
            Published = $_.LastDeploymentChangeTime.ToString('yyyy-MM-dd')
            CVE = ($_.CveIDs -join ',')
        }
    } | ConvertTo-Json
    """
    result = subprocess.run(
        ["powershell", "-Command", ps_cmd],
        capture_output=True, text=True, timeout=120
    )
    return json.loads(result.stdout) if result.stdout.strip() else []

def get_linux_pending_patches():
    """Query package manager for available security updates."""
    if platform.system() != "Linux":
        return []

    # Try apt (Debian/Ubuntu)
    try:
        result = subprocess.run(
            ["apt", "list", "--upgradable"],
            capture_output=True, text=True, timeout=60
        )
        packages = []
        for line in result.stdout.strip().split("\n")[1:]:
            if line:
                parts = line.split("/")
                packages.append({
                    "package": parts[0],
                    "available_version": parts[1].split()[0] if len(parts) > 1 else "",
                    "source": "apt"
                })
        return packages
    except FileNotFoundError:
        pass

    # Try yum/dnf (RHEL/CentOS)
    try:
        result = subprocess.run(
            ["dnf", "updateinfo", "list", "security", "--available"],
            capture_output=True, text=True, timeout=60
        )
        packages = []
        for line in result.stdout.strip().split("\n"):
            parts = line.split()
            if len(parts) >= 3:
                packages.append({
                    "advisory": parts[0],
                    "severity": parts[1],
                    "package": parts[2],
                    "source": "dnf"
                })
        return packages
    except FileNotFoundError:
        return []
```

### Paso 3: Automatización de pruebas de parches

```yaml
# Ansible playbook: test_patches.yml
---
- name: Test Patches in Lab Environment
  hosts: test_servers
  become: yes
  vars:
    rollback_snapshot: "pre-patch-{{ ansible_date_time.date }}"

  tasks:
    - name: Create VM snapshot before patching
      community.vmware.vmware_guest_snapshot:
        hostname: "{{ vcenter_host }}"
        username: "{{ vcenter_user }}"
        password: "{{ vcenter_pass }}"
        datacenter: "{{ datacenter }}"
        name: "{{ inventory_hostname }}"
        snapshot_name: "{{ rollback_snapshot }}"
        state: present
      delegate_to: localhost

    - name: Apply security patches (RHEL/CentOS)
      dnf:
        name: "*"
        state: latest
        security: yes
        update_cache: yes
      when: ansible_os_family == "RedHat"
      register: patch_result

    - name: Apply security patches (Ubuntu/Debian)
      apt:
        upgrade: dist
        update_cache: yes
        only_upgrade: yes
      when: ansible_os_family == "Debian"
      register: patch_result

    - name: Reboot if required
      reboot:
        reboot_timeout: 600
        msg: "Rebooting for patch installation"
      when: patch_result.changed

    - name: Run post-patch validation
      include_tasks: validate_services.yml

    - name: Report patch results
      debug:
        msg: "Patching {{ 'succeeded' if patch_result.changed else 'no updates' }} on {{ inventory_hostname }}"
```

### Paso 4: Despliegue en producción

```yaml
# deploy_patches.yml - Phased production rollout
---
- name: Ring 1 - IT Early Adopters
  hosts: ring1_hosts
  serial: "25%"
  max_fail_percentage: 10
  become: yes
  tasks:
    - import_tasks: apply_patches.yml
    - import_tasks: validate_services.yml
    - name: Wait for soak period
      pause:
        hours: 48
      run_once: true

- name: Ring 2 - Business Pilot
  hosts: ring2_hosts
  serial: "20%"
  max_fail_percentage: 5
  become: yes
  tasks:
    - import_tasks: apply_patches.yml
    - import_tasks: validate_services.yml

- name: Ring 3 - General Deployment
  hosts: ring3_hosts
  serial: "10%"
  max_fail_percentage: 3
  become: yes
  tasks:
    - import_tasks: apply_patches.yml
    - import_tasks: validate_services.yml
```

### Paso 5: Verificación e informes

Ejecute un escaneo de vulnerabilidades posterior al parche para confirmar su instalación:
```bash
# Trigger post-patch verification scan
curl -k -X POST "https://nessus:8834/scans/$VERIFY_SCAN_ID/launch" \
  -H "X-Cookie: token=$TOKEN"

# Compare pre-patch and post-patch results
# Expecting reduction in vulnerabilities matching deployed patches
```

## Acuerdos de nivel de servicio (SLA) de gestión de parches
| Gravedad | SLA (expuesto a Internet) | SLA (interno) | SLA (aislado / air-gapped) |
|----------|---------------------------|---------------|----------------------------|
| Crítica (CVSS 9+) | 48 horas | 7 días | 14 días |
| Alta (CVSS 7-8.9) | 7 días | 14 días | 30 días |
| Media (CVSS 4-6.9) | 30 días | 30 días | 60 días |
| Baja (CVSS 0.1-3.9) | 90 días | 90 días | 90 días |

## Prácticas recomendadas
1. Mantener un inventario de activos actualizado para garantizar la cobertura completa de parches
2. Probar todos los parches en un entorno no productivo antes del despliegue
3. Usar despliegues escalonados con capacidades de reversión automática
4. Coordinar las ventanas de mantenimiento con el proceso de gestión de cambios
5. Realizar seguimiento de las métricas de cumplimiento de parches e informar a la dirección
6. Automatizar donde sea posible para reducir el esfuerzo manual y los errores humanos
7. Mantener documentación de excepciones para sistemas que no pueden parchearse
8. Incluir el parcheo de aplicaciones de terceros (no solo parches del sistema operativo)

## Errores comunes
- Parchear solo sistemas operativos e ignorar aplicaciones de terceros
- No contar con un plan de reversión si los parches causan interrupciones del servicio
- Tratar todos los parches con igual urgencia (sin priorización basada en riesgo)
- Procesos manuales de parcheo que no pueden escalar
- No realizar verificación posterior al parche para confirmar la instalación exitosa
- Ignorar actualizaciones de firmware y BIOS

## Habilidades relacionadas
- prioritizing-vulnerabilities-with-cvss-scoring
- implementing-vulnerability-remediation-sla
- implementing-continuous-vulnerability-monitoring
