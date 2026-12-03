[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$Likelihood,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$Criticality,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$Privilege,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$Scope,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$DataExposure,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$PersistenceLateral,

    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 4)]
    [int]$Impact
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$weights = [ordered]@{
    likelihood = 20
    criticality = 15
    privilege = 15
    scope = 10
    data_exposure = 15
    persistence_lateral = 15
    impact = 10
}
$scores = [ordered]@{
    likelihood = $Likelihood
    criticality = $Criticality
    privilege = $Privilege
    scope = $Scope
    data_exposure = $DataExposure
    persistence_lateral = $PersistenceLateral
    impact = $Impact
}
$contributions = [ordered]@{}
$total = 0.0
foreach ($key in $weights.Keys) {
    $contribution = ([double]$scores[$key] / 4) * $weights[$key]
    $contributions[$key] = [Math]::Round($contribution, 2)
    $total += $contribution
}
$score = [Math]::Round($total, 2, [MidpointRounding]::ToEven)
$band = if ($score -ge 85) { 'Critical' }
    elseif ($score -ge 65) { 'High' }
    elseif ($score -ge 40) { 'Medium' }
    elseif ($score -ge 15) { 'Low' }
    else { 'Informational' }

[ordered]@{
    score = $score
    band = $band
    scale = '0-100; analyst support only'
    inputs = $scores
    weights = $weights
    weighted_contributions = $contributions
    requires_human_review = $true
    warning = 'This support score is not a verdict; follow the organization severity matrix and document evidence, uncertainty, and any analyst adjustment.'
} | ConvertTo-Json -Depth 5
