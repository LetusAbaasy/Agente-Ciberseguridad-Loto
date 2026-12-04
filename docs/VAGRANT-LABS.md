[English](VAGRANT-LABS.md) | [Español](VAGRANT-LABS.es.md)

# Vagrant and VirtualBox Laboratories

Use a Windows host with Vagrant and Oracle VirtualBox. The agent checks executables with `scripts\Test-LotoLabPrerequisites.ps1`. If either is unavailable, it can check a user-provided location with `-VagrantPath` or `-VBoxManagePath`; folders are not searched recursively. If needed, it may install Vagrant or VirtualBox with `scripts\Install-LotoLabPrerequisite.ps1` and winget after reviewing the version, source, licenses, and obtaining confirmation. `-WhatIf` previews the operation. Winget, UAC, agreements, or a restart may require intervention; presence does not guarantee a compatible version or working installation.

The agent can inventory registered VMs and local boxes without starting them:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Get-LotoLabInventory.ps1 -Directory $vmFolder
```

Vagrantfile discovery is limited to the specified folder and its direct children; the agent does not execute those files. Vagrant lists only installed boxes, not every image available.

For each running VM, inventory reports the IPv4 address declared by guest properties (`ipv4`) and its state: `reported`, `unavailable`, `not_running`, or `query_failed`. Guest Additions may be required. It does not show stale data for stopped VMs or query IPv6. A NAT IP may not be reachable from WSL; connectivity requires separately authorized verification. IP addresses are internal data and are not sent to external services.

If a Vagrant-managed Linux VM does not publish its addresses, the agent may, with explicit approval, inspect its Vagrantfile and query its interfaces over SSH:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Get-LotoVagrantGuestIPv4.ps1 -Directory $lab -Machine $machine
```

The command requires a running VirtualBox VM, SSH access, and `ip` inside the guest; it does not start machines. Vagrant loads the Vagrantfile and local plugins, so they must be trustworthy. The query also shows loopback and internal networks such as Docker, but does not demonstrate access from WSL. It is not implemented for Windows guests.

To query an online listing, from an empty, trusted directory, use `vagrant cloud search --provider virtualbox --limit 10 --no-auth ubuntu` or replace `ubuntu` with `windows`. This search transmits the term to Vagrant Cloud; the results do not establish trust, compatibility, or licensing. Review sources and request confirmation before downloading anything.

The agent asks for a new, empty folder and prepares a local JSON specification in this form. The box name is illustrative: before use, select a real, trusted box that is compatible with VirtualBox and authorized.

```json
{
  "machines": [
    { "name": "ubuntu-lab", "box": "provider/ubuntu", "box_version": "1.0", "os": "ubuntu", "memory_mb": 2048, "cpus": 2 },
    { "name": "windows-lab", "box": "provider/windows", "box_version": "1.0", "os": "windows", "memory_mb": 4096, "cpus": 2 }
  ]
}
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-LotoVagrantLab.ps1 -Directory $lab -SpecPath $specification -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-LotoVagrantLab.ps1 -Directory $lab -SpecPath $specification
```

Generation does not download or start machines. After reviewing the plan and approving operating-system box downloads, licenses, and effects, the agent runs `vagrant up --provider virtualbox` from the laboratory and queries inventory to display available IPv4 addresses. That approval does not authorize installing additional DFIR tools or plugins. Box or Vagrantfile content may execute code; use verified sources. Windows requires a license and image compatible with WinRM.

VirtualBox uses NAT by default and does not guarantee communication between VMs or from WSL. The generated Vagrantfile does not add bridged or host-only networking and disables the default shared folder, but a box may include its own configuration. Vagrant normally adds local ports for SSH or WinRM; review the behavior of the actual version and box. The agent must validate connectivity and request approval before adding networks or ports. The disk folder is VirtualBox's default and may differ from the Vagrantfile's folder; it is not changed globally. Generated files must be saved in the selected workspace; VM resources remain under the user's control.
