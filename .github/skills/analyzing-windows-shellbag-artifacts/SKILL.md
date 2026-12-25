---
name: analizando-artefactos-windows-shellbag
description: Analizar artefactos de registro Windows Shellbag (BagMRU) con SBECmd y
  Shellbags Explorer para reconstruir actividad de navegación por carpetas y probar
  interacción del usuario con directorios, incluidos dispositivos removibles y compartidos
  de red, incluso después de que las carpetas hayan sido eliminadas. Úsese cuando se deba
  reconstruir el historial de acceso a carpetas por parte de un usuario o probar acceso
  a directorios eliminados en trabajos de DFIR.
domain: ciberseguridad
subdomain: informática-forense-digital
tags:
- shellbags
- registro-windows
- sbecmd
- shellbags-explorer
- acceso-carpetas
- actividad-usuario
- dispositivos-removibles
- compartidos-red
- bagmru
- dfir
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1083
- T1074.001
- T1135
- T1025
- T1070.004
---
# Análisis de Artefactos Windows Shellbag

## Descripción general

Los Shellbags son artefactos del registro de Windows que registran cómo los usuarios interactúan con carpetas mediante Windows Explorer, almacenando configuraciones de vista como tamaño de icono, posición de ventana, orden de clasificación y modo de visualización. Desde una perspectiva forense, los Shellbags proporcionan evidencia definitiva del acceso a carpetas — incluso aquellas que ya no existen en el sistema. Cuando un usuario navega por una carpeta mediante Windows Explorer, el cuadro de diálogo Abrir/Guardar o el Panel de control, se crea o actualiza una entrada Shellbag en la hive de registro del usuario. Estas entradas persisten después de la eliminación de carpetas, desconexión de unidades y hasta tras reinicios de perfiles de usuarios, haciéndolos valiosísimos para probar que un usuario navegó por directorios específicos en discos locales, dispositivos USB, compartidos de red o archivos ZIP.

## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren el análisis de artefactos Windows Shellbag
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de informática forense digital
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Ubicaciones del Registro

### Windows 7/8/10/11

| Hive | Ruta de clave | Almacena |
|------|--------------|----------|
| NTUSER.DAT | Software\Microsoft\Windows\shell\BagMRU | Árbol jerárquico de carpetas |
| NTUSER.DAT | Software\Microsoft\Windows\shell\Bags | Configuraciones de vista por carpeta |
| UsrClass.dat | local Settings\Software\Microsoft\Windows\shell\BagMRU | Shell de escritorio/Explorador |
| UsrClass.dat | local Settings\Software\Microsoft\Windows\shell\Bags | Configuraciones adicionales de vista |

### Estructura BagMRU

La clave BagMRU contiene un árbol jerárquico de subclaves numeradas que representan la estructura del directorio. Cada valor de subclave contiene un shell item (SHITEMID) en formato binario que codifica la identidad de la carpeta:

- **Raíz (BagMRU)**: Raíz del espacio de nombres de escritorio
- **BagMRU\0**: Normalmente "Mi Computadora"
- **BagMRU\0\0**: Primer disco (por ejemplo, C:)
- **BagMRU\0\0\0**: Primera subcarpeta en C:

Cada shell item contiene:
- Tipo de elemento (carpeta, unidad, red, ZIP, panel de control)
- Nombre corto (formato 8.3)
- Nombre largo (Unicode)
- Timestamps de creación/modificación
- Entrada/Secuencia MFT para carpetas NTFS

## Análisis con herramientas EZ

### SBECmd (línea de comandos)

```powershell
# Parse shellbags from a directory of registry hives
SBECmd.exe -d "C:\Evidence\Registry" --csv C:\Output --csvf shellbags.csv

# Parse from a live system (requires admin)
SBECmd.exe --live --csv C:\Output --csvf live_shellbags.csv

# Key output columns:
# AbsolutePath - Full reconstructed path
# CreatedOn - When the folder was first browsed
# ModifiedOn - When view settings were last changed
# AccessedOn - Last access timestamp
# ShellType - Type of shell item (Directory, Drive, Network, etc.)
# Value - Raw shell item data
```

### ShellBags Explorer (GUI)

```powershell
# Launch GUI tool for interactive analysis
ShellBagsExplorer.exe

# Load registry hives: File > Load Hive
# Navigate the tree structure to see folder hierarchy
# Right-click entries for detailed shell item properties
```

## Escenarios de investigación forense

### Probar navegación por dispositivo USB

```text
Shellbag Path: My Computer\E:\Confidential\Project_Files
ShellType: Directory (on removable volume)
CreatedOn: 2025-03-15 09:30:00 UTC

This proves the user navigated to E:\Confidential\Project_Files
via Windows Explorer, even if the USB drive is no longer connected.
The volume letter E: and directory timestamps can be correlated
with USBSTOR and MountPoints2 registry entries.
```

### Detectar acceso a compartidos de red

```text
Shellbag Path: \\FileServer01\Finance\Q4_Reports
ShellType: Network Location
AccessedOn: 2025-02-20 14:15:00 UTC

This proves the user browsed to a network share, even if
the share has been decommissioned or access revoked.
```

### Identificar conocimiento de carpetas eliminadas

```text
Shellbag Path: C:\Users\suspect\Documents\Exfiltration_Staging
ShellType: Directory
CreatedOn: 2025-01-10 08:00:00 UTC

Even though C:\Users\suspect\Documents\Exfiltration_Staging
no longer exists, the Shellbag entry proves the user
created and navigated to this folder.
```

## Limitaciones

- Los Shellbags solo registran interacciones a nivel de carpeta, no acceso individual a archivos
- Solo se generan mediante el shell de Windows Explorer y cuadros de diálogo Abrir/Guardar
- El acceso desde línea de comandos (cmd, PowerShell) no genera entradas Shellbag
- El acceso programático a archivos mediante APIs no genera entradas Shellbag
- Los timestamps pueden reflejar cambios en configuraciones de vista, no necesariamente accesos a carpetas
- Windows puede actualizar en batch las entradas Shellbag durante el cierre de Explorador

## Referencias

- Análisis Forense de Shellbags 2025: https://www.cybertriage.com/blog/shellbags-forensic-analysis-2025/
- Informática forense Shellbag de SANS: https://www.sans.org/blog/computer-forensic-artifacts-windows-7-shellbags
- Análisis forense Shellbag de Magnet: https://www.magnetforensics.com/blog/forensic-analysis-of-windows-shellbags/
- ShellBags Explorer: https://ericzimmerman.github.io/

## Ejemplo de salida

```text
$ SBECmd.exe -d "C:\Evidence\Users\jsmith" --csv /analysis/shellbag_output

SBECmd v2.1.0 - ShellBags Explorer (Command Line)
====================================================
Processing hives for user: jsmith
  NTUSER.DAT:  C:\Evidence\Users\jsmith\NTUSER.DAT
  UsrClass.dat: C:\Evidence\Users\jsmith\AppData\Local\Microsoft\Windows\UsrClass.dat

[+] NTUSER.DAT shellbag entries:   456
[+] UsrClass.dat shellbag entries: 1,234
[+] Total shellbag entries:        1,690

--- Folder Access Timeline (Incident Window) ---
Last Accessed (UTC)     | Folder Path                                             | Type        | Access Count
------------------------|---------------------------------------------------------|-------------|-------------
2024-01-15 14:34:05     | C:\Users\jsmith\Downloads                               | File System | 45
2024-01-15 14:36:25     | C:\ProgramData\Updates                                  | File System | 3
2024-01-15 15:05:00     | \\FILESERV01\Finance                                    | Network     | 2
2024-01-15 15:12:30     | \\FILESERV01\Finance\Q4_Reports                          | Network     | 1
2024-01-15 15:30:00     | E:\                                                     | Removable   | 4
2024-01-15 15:30:45     | E:\Backup                                               | Removable   | 3
2024-01-15 15:31:20     | E:\Backup\Corporate_Data                                | Removable   | 2
2024-01-15 16:12:45     | \\FILESERV01\HR\Employees                                | Network     | 1
2024-01-15 16:15:00     | \\FILESERV01\HR\Employees\Records_2024                   | Network     | 1
2024-01-16 02:35:00     | C:\Windows\Temp                                         | File System | 5
2024-01-17 02:44:00     | C:\ProgramData\svc                                     | File System | 2
2024-01-18 01:10:00     | C:\Users\jsmith\AppData\Local\Temp                      | File System | 8

--- Network Share Access ---
  \\FILESERV01\Finance             First: 2023-09-10  Last: 2024-01-15
  \\FILESERV01\Finance\Q4_Reports  First: 2024-01-15  Last: 2024-01-15  (NEW)
  \\FILESERV01\HR\Employees        First: 2024-01-15  Last: 2024-01-15  (NEW)
  \\DC01\SYSVOL                    First: 2023-03-15  Last: 2024-01-16  (anomalous access time)

--- Removable Device Access ---
  E:\ (USB Drive)
    Volume Name:    BACKUP_DRIVE
    First Accessed: 2024-01-15 15:30:00 UTC
    Last Accessed:  2024-01-15 15:45:22 UTC
    Folders Browsed: 3 (E:\, E:\Backup, E:\Backup\Corporate_Data)

--- Deleted/No Longer Existing Paths ---
  C:\ProgramData\Updates\                (folder deleted, shellbag persists)
  C:\ProgramData\svc\                    (folder deleted, shellbag persists)
  C:\Windows\Temp\tools\                 (folder deleted, shellbag persists)

Summary:
  Total unique folders accessed:  1,690
  Network shares accessed:        4 (2 newly accessed during incident)
  Removable media:                1 USB device (data staging suspected)
  Deleted folder evidence:        3 paths (anti-forensics indicator)
  CSV exported to:                /analysis/shellbag_output/
```