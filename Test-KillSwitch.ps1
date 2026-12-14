#Requires -Version 5.1
<#
.SYNOPSIS
    Non-admin, self-running test for the Hiddify kill switch.

.DESCRIPTION
    Run this BEFORE disconnecting Hiddify. It waits for the tunnel to go away,
    then records - at +3, +10, +20 and +35 seconds - what the watcher itself
    can see:

        armed  : the state file still says armed
        core   : Hiddify's mixed proxy port is still listening (core running)
        cim    : Get-NetAdapter says the tunnel adapter is Up
        net    : .NET NetworkInterface says it is Up (what the watcher uses)
        if     : the interface the default route currently uses
        probe  : HTTP codes for -ProbeUrl; 000 means no direct internet

    Then it releases on its own (so you are never stuck) and measures when the
    direct connection returns.

    Results: %LOCALAPPDATA%\HiddifyKillSwitch\test-result.log

.PARAMETER ProbeUrl
    One or more URLs that are reachable on your normal connection WITHOUT the
    VPN. They are used to tell "blocked" (000) from "online". Do not use a URL
    that your network blocks even without the VPN, or the result is meaningless.

.EXAMPLE
    .\Test-KillSwitch.ps1 -ProbeUrl https://www.example.com
#>
[CmdletBinding()]
param(
    [string[]]$ProbeUrl = @('https://www.example.com')
)

$ErrorActionPreference = 'Continue'

$StateFile   = 'C:\ProgramData\HiddifyKillSwitch\state.json'
$ResultDir   = Join-Path $env:LOCALAPPDATA 'HiddifyKillSwitch'
$ResultFile  = Join-Path $ResultDir 'test-result.log'
$ReleaseFile = Join-Path $ResultDir 'release.request'
$ConfigPath  = Join-Path $env:APPDATA 'Hiddify\hiddify\current-config.json'

if (-not (Test-Path -LiteralPath $ResultDir)) {
    New-Item -ItemType Directory -Path $ResultDir -Force | Out-Null
}

function Write-Result {
    param([string]$Message)
    $line = '{0} {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    Add-Content -LiteralPath $ResultFile -Value $line -Encoding UTF8
}

function Test-Armed {
    if (-not (Test-Path -LiteralPath $StateFile)) { return $false }
    try {
        $s = Get-Content -LiteralPath $StateFile -Raw -ErrorAction Stop | ConvertFrom-Json
        return [bool]$s.armed
    }
    catch { return $false }
}

function Test-TunnelCim {
    $a = Get-NetAdapter -Name 'tun0' -ErrorAction SilentlyContinue
    return [bool]($a -and $a.Status -eq 'Up')
}

function Test-TunnelNet {
    try {
        foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($nic.Name -eq 'tun0' -or $nic.Description -match 'sing-tun|wintun') { return $true }
        }
    }
    catch { }
    return $false
}

function Get-DefaultIf {
    try {
        $r = Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction SilentlyContinue | Select-Object -First 1
        return [string]$r.InterfaceAlias
    }
    catch { return '?' }
}

function Get-MixedPort {
    try {
        $c = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
        $m = $c.inbounds | Where-Object { $_.type -eq 'mixed' } | Select-Object -First 1
        if ($m -and $m.listen_port) { return [int]$m.listen_port }
    }
    catch { }
    return $null
}

function Test-CoreAlive {
    $pids = @(Get-Process -Name 'Hiddify', 'HiddifyCli' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    if (-not $pids) { return $false }
    $port = Get-MixedPort
    if (-not $port) { return $false }
    $listener = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue |
        Where-Object { $pids -contains $_.OwningProcess } | Select-Object -First 1
    return [bool]$listener
}

function Get-Probe {
    $codes = foreach ($url in $ProbeUrl) {
        curl.exe -s -o NUL -w '%{http_code}' --max-time 3 $url
    }
    return ($codes -join '/')
}

function Test-Online {
    return ((Get-Probe) -notmatch '^(000/?)+$')
}

function Get-Snapshot {
    return ('armed={0} core={1} cim={2} net={3} if={4} probe={5}' -f
        (Test-Armed), (Test-CoreAlive), (Test-TunnelCim), (Test-TunnelNet), (Get-DefaultIf), (Get-Probe))
}

Write-Result '=== TEST RUN ==='
$armed = Test-Armed
Write-Result ('start: ' + (Get-Snapshot))

if (-not $armed) {
    Write-Result 'NOT ARMED - connect Hiddify, wait until Status says armed, then run this again.'
    Write-Result '=== TEST END (not armed) ==='
    return
}
if (-not (Test-TunnelCim)) {
    Write-Result 'Hiddify is already disconnected - connect first, then run this.'
    Write-Result '=== TEST END (already disconnected) ==='
    return
}

Write-Result 'Waiting for you to disconnect Hiddify (up to 10 minutes)...'
$waitStart = Get-Date
while ((Test-TunnelCim) -and (((Get-Date) - $waitStart).TotalSeconds -lt 600)) {
    Start-Sleep -Milliseconds 500
}
if (Test-TunnelCim) {
    Write-Result 'No disconnect seen within 10 minutes - aborting.'
    Write-Result '=== TEST END (timeout) ==='
    return
}

$t0 = Get-Date
Write-Result 'DISCONNECT observed'

foreach ($at in @(3, 10, 20, 35)) {
    while (((Get-Date) - $t0).TotalSeconds -lt $at) { Start-Sleep -Milliseconds 250 }
    if (Test-TunnelCim) {
        Write-Result ("t+{0}s: RECONNECTED; {1}" -f $at, (Get-Snapshot))
        Write-Result '=== TEST END (reconnected, block held) ==='
        return
    }
    Write-Result ("t+{0}s: {1}" -f $at, (Get-Snapshot))
}

# Fallback release, so the machine is never left blocked.
$still = ((Get-Date) - $t0).TotalSeconds
if (Test-Armed) {
    Write-Result ("t+{0:N0}s: still armed - requesting release (fallback)" -f $still)
    Set-Content -LiteralPath $ReleaseFile -Value (Get-Date).ToString('o') -Encoding UTF8
}
else {
    Write-Result ("t+{0:N0}s: watcher already released it" -f $still)
}

$disarmed = -not (Test-Armed)
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    if (-not $disarmed -and -not (Test-Armed)) {
        $disarmed = $true
        Write-Result ("disarmed at t+{0:N1}s from disconnect" -f ((Get-Date) - $t0).TotalSeconds)
    }
    if (Test-Online) {
        Write-Result ("direct internet back at t+{0:N1}s from disconnect" -f ((Get-Date) - $t0).TotalSeconds)
        Write-Result '=== TEST END (finished; reconnect Hiddify whenever) ==='
        return
    }
    Start-Sleep -Milliseconds 600
}

Write-Result 'ERROR: internet did not return within 30s after this point'
Write-Result '=== TEST END (did not return) ==='
