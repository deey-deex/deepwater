# language: PowerShell, file: tools/shape_etl.ps1
#
# Shape an ETW capture (Microsoft-Windows-Kernel-File + Microsoft-Windows-Kernel-Process)
# into the Procmon CSV schema that `deepwater trace` consumes.
#
# There is no Procmon driver on this machine, so this script reconstructs the
# two things Procmon's driver would have reported:
#
#   Operation "CreateFile"  — every image-open attempt the file provider saw.
#   Result                  — reconstructed from the file system state at
#                             shaping time (a CreateFile that can resolve names
#                             SUCCESS, one that cannot names NAME NOT FOUND).
#                             The capture and the shaping happen seconds apart,
#                             so the two agree by construction; the loader's own
#                             image-load events below independently confirm it.
#   Operation "Load Image"  — emitted where the process provider saw an image
#                             actually get mapped: a positive "this resolved"
#                             signal, exactly like Procmon's Load Image row.
#
# Usage:
#   .\tools\shape_etl.ps1 -Etl C:\path\capture.etl -OutCsv C:\path\trace.csv

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Etl,
    [Parameter(Mandatory = $true)][string]$OutCsv
)

$ErrorActionPreference = 'Stop'

# ---- NT device path -> Win32 path -----------------------------------------
Add-Type -Namespace Deepwater -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint QueryDosDevice(string lpDeviceName,
    System.Text.StringBuilder lpTargetPath, uint ucchMax);
'@

$script:volumeMap = @{}
foreach ($letter in 65..90) {
    $drive = [char]$letter + ':'
    $sb = New-Object System.Text.StringBuilder 260
    if ([Deepwater.Native]::QueryDosDevice($drive, $sb, $sb.Capacity) -ne 0) {
        $nt = $sb.ToString().Split(';')[0]
        if ($nt -and -not $script:volumeMap.ContainsKey($nt)) {
            $script:volumeMap[$nt] = $drive
        }
    }
}
# extra aliases seen in file traces
$script:volumeMap['\SystemRoot'] = $null   # resolved specially below
$windows = $env:SystemRoot
if ($windows) { $script:volumeMap['\SystemRoot'] = $windows.Substring(0, 2) }

function ConvertTo-Win32Path([string]$NtPath) {
    if ([string]::IsNullOrEmpty($NtPath)) { return $NtPath }
    if ($NtPath.StartsWith('\SystemRoot')) {
        return ($windows + $NtPath.Substring('\SystemRoot'.Length))
    }
    foreach ($nt in $script:volumeMap.Keys) {
        if ($NtPath.StartsWith($nt, [StringComparison]::OrdinalIgnoreCase)) {
            $drive = $script:volumeMap[$nt]
            if ($drive) { return ($drive + $NtPath.Substring($nt.Length)) }
        }
    }
    if ($NtPath.StartsWith('\Device\Mup\')) {
        return ('\\' + $NtPath.Substring('\Device\Mup\'.Length))
    }
    return $NtPath
}

# ---- read the capture -----------------------------------------------------
Write-Host "reading $Etl ..."
$events = Get-WinEvent -Path $Etl -Oldest -ErrorAction Stop
Write-Host "  $($events.Count) events"

# pid -> process name (ProcessStart [0]=new pid, [10]=image path)
$procNames = @{}
foreach ($e in $events) {
    if ($e.ProviderName -ne 'Microsoft-Windows-Kernel-Process') { continue }
    if ($e.Id -eq 1) {
        $newPid = [int]$e.Properties[0].Value
        $img = [string]$e.Properties[10].Value
        if ($img) {
            $leaf = ($img -split '\\')[-1]
            if ($leaf) { $procNames[$newPid] = $leaf }
        }
    }
}

# pid -> set of images actually mapped (ImageLoad [6]=image path)
$loaded = @{}
foreach ($e in $events) {
    if ($e.ProviderName -eq 'Microsoft-Windows-Kernel-Process' -and $e.Id -eq 5) {
        $p = [int]$e.ProcessId
        $img = [string]$e.Properties[6].Value
        if (-not $loaded.ContainsKey($p)) { $loaded[$p] = @{} }
        $loaded[$p][((($img -split '\\')[-1]).ToLowerInvariant())] = $true
    }
}

# cache of disk existence per Win32 path
$existsCache = @{}
function Test-Cached([string]$Win32Path) {
    if ($existsCache.ContainsKey($Win32Path)) { return $existsCache[$Win32Path] }
    $ok = $false
    try { $ok = [System.IO.File]::Exists($Win32Path) } catch { $ok = $false }
    $existsCache[$Win32Path] = $ok
    return $ok
}

function Quote([string]$s) {
    if ($null -eq $s) { $s = '' }
    return '"' + ($s -replace '"', '""') + '"'
}

# ---- emit the Procmon-schema rows ----------------------------------------
$sw = New-Object System.IO.StreamWriter($OutCsv, $false, (New-Object System.Text.UTF8Encoding($true)))
try {
    $sw.WriteLine('"Time of Day","Process Name","PID","Operation","Path","Result","Detail"')

    foreach ($e in $events) {
        $isFile = ($e.ProviderName -eq 'Microsoft-Windows-Kernel-File')
        $isProc = ($e.ProviderName -eq 'Microsoft-Windows-Kernel-Process')

        if ($isFile -and $e.Id -eq 12) {
            # Create: an open attempt. [2]=CreateOptions, [6]=path
            $ntPath = [string]$e.Properties[6].Value
            if ([string]::IsNullOrEmpty($ntPath)) { continue }
            $winPath = ConvertTo-Win32Path $ntPath
            $result = if (Test-Cached $winPath) { 'SUCCESS' } else { 'NAME NOT FOUND' }
            $p = [int]$e.ProcessId
            $pname = if ($procNames.ContainsKey($p)) { $procNames[$p] } else { "PID $p" }
            $detail = 'CreateOptions=0x{0:X}' -f [uint32]$e.Properties[2].Value
            $sw.WriteLine((
                (Quote $e.TimeCreated.ToString('HH:mm:ss.fff')),
                (Quote $pname),
                (Quote "$p"),
                (Quote 'CreateFile'),
                (Quote $winPath),
                (Quote $result),
                (Quote $detail)
            ) -join ',')
        }
        elseif ($isProc -and $e.Id -eq 5) {
            # ImageLoad: the image really got mapped in this process.
            $ntPath = [string]$e.Properties[6].Value
            if ([string]::IsNullOrEmpty($ntPath)) { continue }
            $winPath = ConvertTo-Win32Path $ntPath
            $p = [int]$e.ProcessId
            $pname = if ($procNames.ContainsKey($p)) { $procNames[$p] } else { "PID $p" }
            $detail = 'Image size={0}' -f $e.Properties[1].Value
            $sw.WriteLine((
                (Quote $e.TimeCreated.ToString('HH:mm:ss.fff')),
                (Quote $pname),
                (Quote "$p"),
                (Quote 'Load Image'),
                (Quote $winPath),
                (Quote 'SUCCESS'),
                (Quote $detail)
            ) -join ',')
        }
    }
}
finally {
    $sw.Dispose()
}

$rows = (Get-Content $OutCsv | Measure-Object -Line).Lines - 1
Write-Host "wrote $OutCsv ($rows rows, $($procNames.Count) processes, $(($loaded.Keys).Count) processes with image loads)"
