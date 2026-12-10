# Fetch the HijackLibs dataset (https://github.com/wietze/HijackLibs) into
# data/hijacklibs so `deepwater scan` can cross-reference candidates.
# The dataset is YML data, not code; deepwater parses it with its own
# in-house YAML-subset reader (src/hijack.cpp) — nothing is vendored.
param(
    [string]$Dest = (Join-Path (Split-Path $PSScriptRoot -Parent) "data\hijacklibs")
)
$ErrorActionPreference = "Stop"
$zip = Join-Path $env:TEMP "hijacklibs.zip"
$url = "https://github.com/wietze/HijackLibs/archive/refs/heads/main.zip"

Write-Host "downloading $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing

$stage = Join-Path $env:TEMP "hijacklibs_stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
Expand-Archive -Path $zip -DestinationPath $stage -Force

$src = Join-Path $stage "HijackLibs-main\yml"
if (-not (Test-Path $src)) { throw "yml/ not found in archive" }

if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Split-Path $Dest -Parent) | Out-Null
Copy-Item $src $Dest -Recurse -Force

$n = (Get-ChildItem $Dest -Recurse -Filter *.yml).Count
Write-Host "installed $n yml files into $Dest"
Remove-Item $zip, $stage -Recurse -Force -ErrorAction SilentlyContinue
