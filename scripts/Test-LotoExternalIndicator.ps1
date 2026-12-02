[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('cve', 'ip', 'domain', 'hash', 'url')]
    [string]$Type,
    [Parameter(Mandatory = $true)]
    [string]$Indicator,
    [string[]]$InternalDomains = @(),
    [ValidateSet('public_confirmed', 'unknown', 'internal')]
    [string]$Classification = 'unknown'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$value = $Indicator.Trim()
$reason = ''

function Test-GlobalAddress {
    param([Net.IPAddress]$Address)
    if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
    $bytes = $Address.GetAddressBytes()
    if ($bytes.Length -eq 16) {
        if (($bytes[0] -band 0xe0) -ne 0x20) { return $false }
        if ($bytes[0] -eq 0x20 -and $bytes[1] -eq 0x02) { return $false }
        if ($bytes[0] -eq 0x3f -and ($bytes[1] -band 0xf0) -eq 0xf0) { return $false }
        if ($bytes[0] -eq 0x20 -and $bytes[1] -eq 0x01 -and
            (($bytes[2] -eq 0x0d -and $bytes[3] -eq 0xb8) -or $bytes[2] -le 1)) { return $false }
        return $true
    }
    $a = [int]$bytes[0]
    $b = [int]$bytes[1]
    $c = [int]$bytes[2]
    if ($a -eq 0 -or $a -eq 10 -or $a -eq 127 -or $a -ge 224) { return $false }
    if ($a -eq 100 -and $b -ge 64 -and $b -le 127) { return $false }
    if ($a -eq 169 -and $b -eq 254) { return $false }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $false }
    if ($a -eq 192 -and ($b -eq 168 -or ($b -eq 0 -and $c -in @(0, 2)) -or ($b -eq 88 -and $c -eq 99))) { return $false }
    if ($a -eq 198 -and ($b -in @(18, 19) -or ($b -eq 51 -and $c -eq 100))) { return $false }
    if ($a -eq 203 -and $b -eq 0 -and $c -eq 113) { return $false }
    return $true
}

function Test-ExternalHost {
    param([string]$HostName)
    $hostValue = $HostName.Trim().TrimEnd('.').TrimStart('[').TrimEnd(']').ToLowerInvariant()
    $ip = $null
    if ([Net.IPAddress]::TryParse($hostValue, [ref]$ip)) { return (Test-GlobalAddress -Address $ip) }
    if ($hostValue -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$') { return $false }
    foreach ($suffix in @('local', 'localhost', 'internal', 'test', 'invalid', 'example') + $InternalDomains) {
        $normalized = $suffix.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($normalized)) { throw 'Un dominio interno configurado está vacío.' }
        if ($hostValue -eq $normalized -or $hostValue.EndsWith('.' + $normalized, [StringComparison]::Ordinal)) { return $false }
    }
    return $true
}

if ([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 2048 -or $value -match '[\r\n]') {
    $reason = 'invalid_indicator'
} elseif ($Classification -eq 'internal') {
    $reason = 'internal_indicator'
} else {
    switch ($Type) {
        'cve' { if ($value -notmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { $reason = 'invalid_cve' } else { $value = $value.ToUpperInvariant() } }
        'ip' {
            $ip = $null
            if (-not [Net.IPAddress]::TryParse($value, [ref]$ip) -or -not (Test-GlobalAddress -Address $ip)) { $reason = 'non_global_or_invalid_ip' }
            else { $value = $ip.ToString() }
        }
        'domain' { if (-not (Test-ExternalHost -HostName $value)) { $reason = 'internal_or_invalid_domain' } else { $value = $value.TrimEnd('.').ToLowerInvariant() } }
        'hash' { if ($value -notmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$') { $reason = 'invalid_hash' } else { $value = $value.ToLowerInvariant() } }
        'url' {
            $uri = $null
            if (-not [Uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -or
                $uri.Scheme -notin @('http', 'https') -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
                -not (Test-ExternalHost -HostName $uri.Host)) { $reason = 'internal_or_sensitive_url' }
            else { $value = $uri.AbsoluteUri }
        }
    }
}
if (-not $reason -and $Classification -ne 'public_confirmed') { $reason = 'public_provenance_not_confirmed' }
[pscustomobject]@{
    status = if ($reason) { 'blocked' } else { 'requires_approval' }
    reason = if ($reason) { $reason } else { 'public_classification_declared_not_independently_verified' }
    type = $Type
    indicator = if ($reason) { $null } else { $value }
    external_queries_performed = $false
} | ConvertTo-Json -Depth 3
