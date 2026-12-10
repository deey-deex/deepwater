# language: PowerShell, file: tools/capture.ps1
#
# Record a loader trace of a target process with the built-in ETW providers
# (no Procmon needed) and shape it into the Procmon CSV schema that
# `deepwater trace` consumes.
#
#   .\tools\capture.ps1 -Target C:\path\app.exe -OutDir C:\traces
#   .\tools\capture.ps1 -Target .\build\Release\deepwater_host.exe -Label fixture
#
# Produces <OutDir>\<Label>.etl and <OutDir>\<Label>.csv, then prints the
# `deepwater trace` command to run on it.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string[]]$TargetArgs = @(),
    [string]$Label = 'loader',
    [string]$OutDir = (Join-Path (Get-Location) 'traces')
)

$ErrorActionPreference = 'Stop'

$targetItem = Get-Item -LiteralPath $Target -ErrorAction Stop
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$etl = Join-Path $OutDir "$Label.etl"
$csv = Join-Path $OutDir "$Label.csv"
if (Test-Path $etl) { Remove-Item -LiteralPath $etl -Force }
if (Test-Path $csv) { Remove-Item -LiteralPath $csv -Force }

$session = "dwcapture_$Label"
# drop a leftover session from a previous interrupted run
& logman.exe query $session -ets *> $null
if ($LASTEXITCODE -eq 0) { & logman.exe stop $session -ets | Out-Null }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$shaper = Join-Path $here 'shape_etl.ps1'

Write-Host "capturing $($targetItem.Name) -> $etl"
& logman.exe create trace $session -o $etl `
    -p "Microsoft-Windows-Kernel-File" 0xFFFFFFFFFFFFFFFF 4 -ets | Out-Null
if ($LASTEXITCODE -ne 0) { throw "logman create failed ($LASTEXITCODE)" }
# logman accepts one -p per call: add the process/image provider afterwards
& logman.exe update trace $session -p "Microsoft-Windows-Kernel-Process" 0x50 4 -ets | Out-Null
if ($LASTEXITCODE -ne 0) { throw "logman update failed ($LASTEXITCODE)" }

try {
    Write-Host "running $($targetItem.FullName) $($TargetArgs -join ' ')"
    $proc = Start-Process -FilePath $targetItem.FullName -ArgumentList $TargetArgs -PassThru -Wait
    Write-Host "target exited with code $($proc.ExitCode)"
}
finally {
    & logman.exe stop $session -ets | Out-Null
}

& $shaper -Etl $etl -OutCsv $csv

Write-Host ""
Write-Host "done: $csv"
Write-Host "  deepwater trace `"$csv`""
