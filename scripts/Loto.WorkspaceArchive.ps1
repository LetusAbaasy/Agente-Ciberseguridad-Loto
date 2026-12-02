function Get-LotoArchiveName([string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 30000 -or $Name.Contains('\') -or $Name.Contains(':') -or $Name.StartsWith('/')) { throw 'Ruta de respaldo inválida.' }
    foreach ($part in ($Name -split '/')) {
        if (-not $part -or $part -in @('.', '..') -or $part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part -match '[\x00-\x1f<>:"|?*]' -or $part -match '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)') { throw 'Ruta de respaldo inválida.' }
    }
    return $Name
}

function Write-LotoArchive {
    param([string]$Root, [string]$ExcludedFile, [IO.Stream]$Output)
    $items = @(Get-SafeTreeItem -Root $Root | Where-Object { -not $_.FullName.Equals($ExcludedFile, [StringComparison]::OrdinalIgnoreCase) } |
        Sort-Object @{ Expression = { ($_.FullName.Substring($Root.Length) -split '\\').Count } }, FullName)
    if ($items.Count -gt 1000000) { throw 'El espacio contiene más de un millón de entradas.' }
    $writer = New-Object IO.BinaryWriter($Output, (New-Object Text.UTF8Encoding($false, $true)), $true)
    $files = New-Object Collections.Generic.List[object]
    $total = 0L
    try {
        $writer.Write([Text.Encoding]::ASCII.GetBytes('LOTO-ARCHIVE-001'))
        $writer.Write([int]$items.Count)
        $buffer = New-Object byte[] 65536
        foreach ($item in $items) {
            $name = Get-LotoArchiveName ($item.FullName.Substring($Root.Length).TrimStart('\').Replace('\', '/'))
            $nameBytes = [Text.Encoding]::UTF8.GetBytes($name)
            $writer.Write([byte]$(if ($item.PSIsContainer) { 1 } else { 2 }))
            $writer.Write([int]$nameBytes.Length)
            $writer.Write($nameBytes)
            if ($item.PSIsContainer) { continue }
            Assert-SafePath -Path $item.FullName
            $source = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $length = $source.Length
                if ($length -gt ([long]::MaxValue - $total)) { throw 'El tamaño total del respaldo es inválido.' }
                $total += $length
                $writer.Write([long]$length)
                $remaining = $length
                while ($remaining -gt 0) {
                    $count = $source.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                    if ($count -eq 0) { throw "La fuente cambió durante la lectura: $name" }
                    [void]$sha.TransformBlock($buffer, 0, $count, $buffer, 0)
                    $writer.Write($buffer, 0, $count)
                    $remaining -= $count
                }
                if ($source.Length -ne $length) { throw "La fuente cambió durante la lectura: $name" }
                [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
                $writer.Write($sha.Hash)
                $files.Add([pscustomobject]@{ path = $item.FullName; hash = [BitConverter]::ToString($sha.Hash).Replace('-', '') })
            } finally { $sha.Dispose(); $source.Dispose() }
        }
        $writer.Flush()
        $current = @(Get-SafeTreeItem -Root $Root | Where-Object { -not $_.FullName.Equals($ExcludedFile, [StringComparison]::OrdinalIgnoreCase) })
        if ($current.Count -ne $items.Count) { throw 'El espacio cambió durante el respaldo.' }
        $names = @{}
        foreach ($item in $items) { $names[$item.FullName] = $item.PSIsContainer }
        foreach ($item in $current) {
            if (-not $names.ContainsKey($item.FullName) -or $names[$item.FullName] -ne $item.PSIsContainer) { throw 'El espacio cambió durante el respaldo.' }
        }
        foreach ($file in $files) {
            Assert-SafePath -Path $file.path
            if ((Get-FileHash -LiteralPath $file.path -Algorithm SHA256).Hash -ne $file.hash) { throw "Una fuente cambió durante el respaldo: $($file.path)" }
        }
        return [pscustomobject]@{ entries = $items.Count; files = $files.Count; bytes = $total }
    } finally { $writer.Dispose() }
}

function Read-LotoArchive {
    param([IO.Stream]$InputStream, [string]$RestoreRoot = '')
    $reader = New-Object IO.BinaryReader($InputStream, (New-Object Text.UTF8Encoding($false, $true)), $true)
    $seen = @{}
    $files = 0
    $total = 0L
    try {
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(16)) -cne 'LOTO-ARCHIVE-001') { throw 'Formato de respaldo inválido.' }
        $count = $reader.ReadInt32()
        if ($count -lt 0 -or $count -gt 1000000) { throw 'Número de entradas inválido.' }
        $buffer = New-Object byte[] 65536
        for ($i = 0; $i -lt $count; $i++) {
            $kind = $reader.ReadByte()
            $nameLength = $reader.ReadInt32()
            if ($kind -notin @(1, 2) -or $nameLength -lt 1 -or $nameLength -gt 65536) { throw 'Entrada de respaldo inválida.' }
            $nameBytes = $reader.ReadBytes($nameLength)
            if ($nameBytes.Length -ne $nameLength) { throw 'Respaldo truncado.' }
            $name = Get-LotoArchiveName ((New-Object Text.UTF8Encoding($false, $true)).GetString($nameBytes))
            if ($seen.ContainsKey($name)) { throw 'Ruta duplicada en el respaldo.' }
            $parentName = if ($name.Contains('/')) { $name.Substring(0, $name.LastIndexOf('/')) } else { '' }
            if ($parentName -and (-not $seen.ContainsKey($parentName) -or $seen[$parentName] -ne 1)) { throw 'Falta el directorio padre en el respaldo.' }
            $seen[$name] = $kind
            $target = ''
            if ($RestoreRoot) {
                $target = [IO.Path]::GetFullPath((Join-Path $RestoreRoot $name.Replace('/', '\')))
                if (-not $target.StartsWith($RestoreRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Ruta fuera del destino.' }
                Assert-SafePath -Path (Split-Path -Parent $target)
            }
            if ($kind -eq 1) {
                if ($RestoreRoot) { [void][IO.Directory]::CreateDirectory($target) }
                continue
            }
            $size = $reader.ReadInt64()
            if ($size -lt 0 -or $size -gt ([long]::MaxValue - $total)) { throw 'Tamaño de archivo inválido.' }
            $total += $size
            $sha = [Security.Cryptography.SHA256]::Create()
            $file = $null
            try {
                if ($RestoreRoot) { $file = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None) }
                $remaining = $size
                while ($remaining -gt 0) {
                    $n = $reader.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                    if ($n -eq 0) { throw 'Respaldo truncado.' }
                    [void]$sha.TransformBlock($buffer, 0, $n, $buffer, 0)
                    if ($null -ne $file) { $file.Write($buffer, 0, $n) }
                    $remaining -= $n
                }
                [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
                $expected = $reader.ReadBytes(32)
                if ($expected.Length -ne 32 -or [BitConverter]::ToString($expected) -cne [BitConverter]::ToString($sha.Hash)) { throw "Hash incorrecto: $name" }
                if ($null -ne $file) { $file.Flush($true) }
            } finally { if ($null -ne $file) { $file.Dispose() }; $sha.Dispose() }
            $files++
        }
        if ($InputStream.ReadByte() -ne -1) { throw 'El respaldo contiene datos adicionales.' }
        return [pscustomobject]@{ entries = $count; files = $files; bytes = $total }
    } finally { $reader.Dispose() }
}

function Start-LotoAge {
    param([string]$Age, [string]$Arguments)
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Age
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    if (-not $process.Start()) { throw 'No se pudo iniciar age.' }
    return $process
}

function Complete-LotoAge {
    param([Diagnostics.Process]$Process, [Threading.Tasks.Task[string]]$Errors)
    $Process.WaitForExit()
    $message = $Errors.GetAwaiter().GetResult()
    if ($Process.ExitCode -ne 0) { throw "age falló con código $($Process.ExitCode): $message" }
}

function Write-LotoAgeArchive {
    param([string]$Age, [string]$Root, [string]$OutputPath, [string]$Arguments = '-p')
    $file = [IO.File]::Open($OutputPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $process = $null
    $completed = $false
    try {
        $process = Start-LotoAge -Age $Age -Arguments $Arguments
        $errors = $process.StandardError.ReadToEndAsync()
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($file)
        $result = Write-LotoArchive -Root $Root -ExcludedFile $OutputPath -Output $process.StandardInput.BaseStream
        $process.StandardInput.Close()
        [void]$copy.GetAwaiter().GetResult()
        Complete-LotoAge -Process $process -Errors $errors
        $file.Flush($true)
        $completed = $true
        return $result
    } finally {
        if ($null -ne $process) {
            if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction Stop; $process.WaitForExit() }
            $process.Dispose()
        }
        $file.Dispose()
        if (-not $completed -and (Test-Path -LiteralPath $OutputPath -PathType Leaf)) { [IO.File]::Delete($OutputPath) }
    }
}

function Read-LotoAgeArchive {
    param([string]$Age, [string]$Source, [string]$Arguments = '-d', [string]$RestoreRoot = '')
    if ($Source.Contains('"')) { throw 'Ruta de respaldo inválida.' }
    $process = Start-LotoAge -Age $Age -Arguments ($Arguments + ' "' + $Source + '"')
    $errors = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.Close()
    try {
        $result = Read-LotoArchive -InputStream $process.StandardOutput.BaseStream -RestoreRoot $RestoreRoot
        Complete-LotoAge -Process $process -Errors $errors
        return $result
    } finally {
        if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction Stop; $process.WaitForExit() }
        $process.Dispose()
    }
}
