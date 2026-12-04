[English](VAGRANT-LABS.md) | [Español](VAGRANT-LABS.es.md)

# Laboratorios con Vagrant y VirtualBox

Use un host Windows con Vagrant y Oracle VirtualBox. El agente comprueba ejecutables con `scripts/Test-LotoLabPrerequisites.ps1`. Si alguno no aparece, puede comprobar una ubicación proporcionada con `-VagrantPath` o `-VBoxManagePath`; las carpetas no se buscan recursivamente. Si falta, puede instalar Vagrant o VirtualBox mediante `scripts/Install-LotoLabPrerequisite.ps1` y winget después de revisar versión, fuente, licencias y obtener confirmación. `-WhatIf` previsualiza la operación. Winget, UAC, los acuerdos o un reinicio pueden requerir intervención; la presencia no garantiza versión ni funcionamiento.

El agente puede inventariar VM registradas y boxes locales sin iniciarlas:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/Get-LotoLabInventory.ps1 -Directory $carpetaDeVM
```

La búsqueda de Vagrantfile se limita a la carpeta y sus hijos directos; no ejecuta esos archivos. Vagrant lista solo boxes instaladas, no todas las imágenes disponibles.

Para cada VM activa, el inventario informa las IPv4 declaradas por sus propiedades de invitado (`ipv4`) y su estado: `reported`, `unavailable`, `not_running` o `query_failed`. Puede requerir Guest Additions; no se muestran datos antiguos de VM apagadas ni se consultan IPv6. Una IP NAT puede no ser accesible desde WSL: la conectividad requiere comprobación independiente autorizada. Las IP son datos internos y no se envían a servicios externos.

Si una VM Linux administrada por Vagrant no publica sus direcciones, el agente puede, con aprobación explícita, revisar su Vagrantfile y consultar sus interfaces por SSH:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/Get-LotoVagrantGuestIPv4.ps1 -Directory $laboratorio -Machine $maquina
```

El comando exige una VM VirtualBox activa, acceso SSH y `ip` en el invitado; no enciende máquinas. Vagrant carga el Vagrantfile y plugins locales, por lo que deben ser confiables. La consulta muestra también loopback y redes internas como Docker, sin demostrar acceso desde WSL. No está implementada para invitados Windows.

Para consultar un listado en línea, desde un directorio vacío y confiable, use `vagrant cloud search --provider virtualbox --limit 10 --no-auth ubuntu` o cambie `ubuntu` por `windows`. Esta búsqueda transmite el término a Vagrant Cloud; los resultados no acreditan confianza, compatibilidad o licencia. Revise las fuentes y solicite confirmación antes de cualquier descarga.

El agente solicita una carpeta nueva vacía y prepara una especificación JSON local con esta forma. El nombre de la box es ilustrativo: antes de usarlo seleccione una box real confiable, compatible con VirtualBox y autorizada.

```json
{
  "machines": [
    { "name": "ubuntu-lab", "box": "proveedor/ubuntu", "box_version": "1.0", "os": "ubuntu", "memory_mb": 2048, "cpus": 2 },
    { "name": "windows-lab", "box": "proveedor/windows", "box_version": "1.0", "os": "windows", "memory_mb": 4096, "cpus": 2 }
  ]
}
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/New-LotoVagrantLab.ps1 -Directory $laboratorio -SpecPath $especificacion -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/New-LotoVagrantLab.ps1 -Directory $laboratorio -SpecPath $especificacion
```

La generación no descarga ni inicia máquinas. Tras revisar el plan y aprobar descargas de boxes de sistemas operativos, licencias y efectos, el agente ejecuta `vagrant up --provider virtualbox` desde el laboratorio y consulta el inventario para mostrar las IPv4 disponibles. Esa aprobación no autoriza instalar herramientas DFIR o plugins adicionales. El contenido de una box o Vagrantfile puede ejecutar código; utilice fuentes verificadas. Windows requiere licencia e imagen compatibles con WinRM.

VirtualBox usa NAT de forma predeterminada; no garantiza comunicación entre VM ni desde WSL. El Vagrantfile generado no agrega red puente ni host-only y deshabilita la carpeta compartida predeterminada, pero una box puede incluir su propia configuración. Vagrant normalmente añade puertos locales para SSH o WinRM; revise el comportamiento de la versión y box reales. El agente debe validar conectividad y solicitar aprobación antes de añadir redes o puertos. La carpeta de discos es la predeterminada de VirtualBox y puede diferir de la del Vagrantfile; no se cambia globalmente. Los archivos generados deben guardarse en el espacio de trabajo elegido; los recursos de VM permanecen bajo control del usuario.
