[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [string]$Distribution = 'kali-linux'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$packageRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
if ($output.Equals($packageRoot, [StringComparison]::OrdinalIgnoreCase) -or $output.StartsWith($packageRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputDirectory must be outside the package.'
}
$current = $output
while ($current) {
    if (Test-Path -LiteralPath $current) {
        $item = Get-Item -LiteralPath $current -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Output path contains a reparse point: $current" }
    }
    $parent = [IO.Directory]::GetParent($current)
    if ($null -eq $parent) { break }
    $current = $parent.FullName
}
if (Test-Path -LiteralPath $output) { throw "OutputDirectory already exists; choose a new directory: $output" }

$names = @(
    '0trace','aircrack-ng','airgeddon','amass','anonsurf','apache-users','apktool','armitage','arping','arpwatch','asleap','autopsy','autorecon','backdoor-factory','beef-xss','bettercap','binwalk','bloodhound','sharphound','bluelog','bluesnarfer','btscanner','bully','burpsuite','cadaver','cewl','chisel','chntpw','cisco-torch','cisco-ocs','commix','cowpatty','crackmapexec','netexec','crunch','cymothoa','davtest','dirb','dirbuster','dmitry','dnsenum','dnsmap','dnsrecon','dnstracer','dotdotpwn','driftnet','enum4linux','enum4linux-ng','ettercap','evil-winrm','evilginx2','exiftool','exploitdb','searchsploit','fern-wifi-cracker','feroxbuster','ffuf','fierce','foremost','scalpel','fping','hping3','gdb','ghidra','gnuradio','gqrx','gobuster','gvm','openvas','guymager','hackrf','hash-identifier','hashid','hashcat','httrack','hydra','ike-scan','impacket','inspeckage','jadx','john','joomscan','kerberoast','kismet','laudanum','legion','linpeas','winpeas','lynis','macchanger','maltego','masscan','medusa','metasploit-framework','msfconsole','msfvenom','mimikatz','mitmproxy','nbtscan','netcat','ncat','socat','netdiscover','nikto','nishang','nmap','zenmap','nuclei','ophcrack','zaproxy','p0f','patator','pixiewps','powersploit','proxychains','radare2','reaver','recon-ng','responder','rkhunter','chkrootkit','rubeus','samdump2','seclists','setoolkit','skipfish','sleuthkit','smbmap','smbclient','smtp-user-enum','sn1per','snmpcheck','onesixtyone','sqlmap','sslscan','sslyze','testssl','sublist3r','tcpdump','termineter','theharvester','unicornscan','unix-privesc-check','volatility','volatility3','wafw00f','wapiti','weevely','wfuzz','whatweb','wifite','wifite2','wireshark','wordlists','wpscan','xfreerdp','xsser','yersinia','httpx'
)
$python = @'
import glob, hashlib, json, os, shutil, subprocess, sys

def sha(path):
    with open(path, 'rb') as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1048576), b''):
            digest.update(chunk)
        return digest.hexdigest()

def run(args, timeout=30):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    return result.returncode, result.stdout.strip()

if not shutil.which('man') or not shutil.which('dpkg-query'):
    raise SystemExit('man and dpkg-query must be available in the selected WSL distribution')
records = []
paths = {name: shutil.which(name) for name in sys.argv[1:]}
ownership = {}
selected_paths = sorted(set(candidate for path in paths.values() if path for candidate in (path, os.path.realpath(path))))
if selected_paths:
    code, output = run(['dpkg-query', '-S'] + selected_paths, timeout=120)
    if not output:
        raise SystemExit('dpkg-query returned no ownership data')
    for line in output.splitlines():
        if ': ' in line:
            packages, path = line.split(': ', 1)
            ownership[path] = packages.split(', ')[0]
code, output = run(['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${db:Status-Status}\n'], timeout=120)
if code != 0:
    raise SystemExit('dpkg-query package list failed')
versions = {}
for line in output.splitlines():
    fields = line.split('\t')
    if len(fields) == 3 and fields[2] == 'installed':
        versions[fields[0]] = fields[1]
for name in sys.argv[1:]:
    path = paths[name]
    code, manpath = run(['man', '-w', name])
    manpath = manpath.splitlines()[0] if code == 0 and manpath else None
    package = ownership.get(path) or (ownership.get(os.path.realpath(path)) if path else None)
    version = versions.get(package)
    docs = sorted(glob.glob('/usr/share/doc/' + package.split(':')[0] + '/README*')) if package else []
    doc = next((p for p in docs if os.path.isfile(p)), None)
    records.append({'name': name, 'binary': path, 'binary_sha256': sha(path) if path and os.path.isfile(path) else None,
                    'package': package, 'package_version': version,
                    'manual': manpath, 'manual_sha256': sha(manpath) if manpath and os.path.isfile(manpath) else None,
                    'package_doc': doc, 'package_doc_sha256': sha(doc) if doc else None})
print(json.dumps(records))
'@
$previousErrorActionPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $raw = @(& wsl.exe -d $Distribution --exec python3 -c $python @names 2>&1)
    $code = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($code -ne 0) { throw "WSL inventory failed ($code): $($raw -join ' ')" }
try {
    $parsedRecords = ($raw -join "`n") | ConvertFrom-Json
    $records = @($parsedRecords)
} catch { throw "WSL inventory returned invalid JSON: $($_.Exception.Message)" }
if ($records.Count -ne $names.Count) { throw "WSL inventory count mismatch: $($records.Count) / $($names.Count)" }

New-Item -ItemType Directory -Path $output | Out-Null
$date = [DateTimeOffset]::UtcNow.ToString('o')
$encoding = New-Object Text.UTF8Encoding($false)
foreach ($record in $records) {
    $name = [string]$record.name
    if ($name -notmatch '^[a-z0-9][a-z0-9+._-]*$') { throw "Unexpected tool name: $name" }
    $lines = @(
        "# Referencia local: $name",
        '',
        "Consulta UTC: $date. Entorno: WSL $Distribution. Es una observacion historica, no garantiza el estado actual.",
        "Nombre solicitado: $name",
        "Ejecutable localizado: $($record.binary)",
        "SHA-256 del ejecutable: $($record.binary_sha256)",
        "Paquete del ejecutable: $($record.package)",
        "Version del paquete: $($record.package_version)",
        "Manual local: $($record.manual)",
        "SHA-256 del manual: $($record.manual_sha256)",
        "Documento local de paquete: $($record.package_doc)",
        "SHA-256 del documento de paquete: $($record.package_doc_sha256)",
        '',
        'Una ruta vacia significa no encontrado o no determinado para este nombre; no demuestra que la herramienta no exista bajo otro nombre.',
        'Si existe manual, consultar su contenido en WSL con man y contrastar el hash antes de interpretar su sintaxis. No se copia el manual en esta referencia.',
        'La presencia de un ejecutable o manual no autoriza ejecucion, trafico, pruebas de credenciales, explotacion ni cambios.',
        'No generar opciones o ejemplos no confirmados por documentacion y version verificadas.'
    )
    [IO.File]::WriteAllLines((Join-Path $output ($name + '.md')), [string[]]$lines, $encoding)
}
[ordered]@{
    status = 'created'
    distribution = $Distribution
    output_directory = $output
    tool_count = $records.Count
    executable_count = @($records | Where-Object { $_.binary }).Count
    manual_count = @($records | Where-Object { $_.manual_sha256 }).Count
    package_doc_count = @($records | Where-Object { $_.package_doc_sha256 }).Count
    manual_or_package_doc_count = @($records | Where-Object { $_.manual_sha256 -or $_.package_doc_sha256 }).Count
    no_executable_or_manual_count = @($records | Where-Object { -not $_.binary -and -not $_.manual }).Count
    tool_commands_executed = $false
    network_scans_performed = $false
} | ConvertTo-Json -Depth 4
