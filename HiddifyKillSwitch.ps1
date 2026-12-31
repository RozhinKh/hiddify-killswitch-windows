#Requires -Version 5.1
<#
.SYNOPSIS
    Fail-closed kill switch for Hiddify on Windows.

.DESCRIPTION
    Watches Hiddify's tunnel and, while it is up, blocks every outbound
    connection that would leave the machine outside the tunnel.

    When Hiddify connects (a TUN adapter with the address from Hiddify's own
    current-config.json appears), the tool:
      1. allows traffic on the TUN adapter,
      2. allows the Hiddify executables (they must reach the server),
      3. allows DHCP and, optionally, the local subnet,
      4. sets the firewall default outbound action to Block,
      5. disables every other enabled outbound allow rule.

    When Hiddify disconnects the tool does the opposite, in reverse order,
    and the machine is back on its normal connection.

    Protection is fail-closed: if the watcher dies while armed, the block
    stays. Run  -Action Reset  to recover.

.PARAMETER Mode
    Strict (default) - once armed, a lost tunnel stays blocked until Hiddify
    reconnects or you explicitly release it. This is what prevents your real
    IP from being exposed if Hiddify stops mid-session.
    Auto - release the block a few seconds after the tunnel disappears.
    Convenient, but a crash or unexpected stop exposes the normal connection.

.PARAMETER Action
    Watch    - run the watcher (default).
    Arm      - arm now (requires a live Hiddify tunnel, unless -Force).
    Disarm   - remove the block and restore the previous firewall state.
    Reset    - Disarm, then remove every rule the tool ever created.
    Status   - read-only report.
    Test     - show what the detector sees and what Arm would do.
    Install  - register a logon scheduled task that runs Watch elevated.
    Uninstall- remove the scheduled task.

.PARAMETER ConfigPath
    Hiddify's live config. The tool reads the TUN address from it so it can
    recognise Hiddify's adapter without guessing.

.PARAMETER InstallDir
    Hiddify's install directory. Every .exe in it is allowed while armed.

.PARAMETER PollMs
    Detector poll interval in milliseconds.

.PARAMETER ArmDelaySec
    How long the tunnel must stay up before arming.

.PARAMETER DisarmDelaySec
    Auto mode only: how long the tunnel must stay down before releasing.

.PARAMETER StopGraceSec
    How long Hiddify's core must stay stopped before the tool treats it as
    your own disconnect and restores the normal connection. A tunnel that
    disappears while the core is still listening is treated as an unexpected
    drop and stays blocked, no matter how long it lasts.

.PARAMETER NoLan
    Do not allow the local subnet while armed. Smaller attack surface, but
    the system resolver usually points at the router, so DNS stops working
    unless you point Windows at a DNS server that is routed into the tunnel
    (for example 1.1.1.1). Default: local subnet is allowed.

.PARAMETER DryRun
    Log what would happen without changing anything.

.PARAMETER Force
    Arm even when no Hiddify tunnel is detected.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\HiddifyKillSwitch.ps1 -Action Test

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\HiddifyKillSwitch.ps1 -Action Install
#>
[CmdletBinding()]
param(
    [ValidateSet('Watch', 'Arm', 'Disarm', 'Release', 'Reset', 'Status', 'Test', 'Install', 'Uninstall')]
    [string]$Action = 'Watch',

    [ValidateSet('Strict', 'Auto')]
    [string]$Mode = 'Strict',

    [string]$ConfigPath = (Join-Path $env:APPDATA 'Hiddify\hiddify\current-config.json'),

    [string]$InstallDir = 'C:\Program Files\Hiddify',

    [int]$PollMs = 500,

    [int]$ArmDelaySec = 1,

    [int]$DisarmDelaySec = 6,

    [int]$StopGraceSec = 10,

    [switch]$NoLan,

    [switch]$DryRun,

    [switch]$Force
)

$ErrorActionPreference = 'Continue'

# The local subnet stays reachable by default: Windows resolves names through
# the router's DNS server, which lives there. Blocking it takes DNS down with
# it. Use -NoLan when DNS is routed into the tunnel.
$AllowLan = -not $NoLan

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$script:Group    = 'HiddifyKillSwitch'
$script:DataDir  = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HiddifyKillSwitch'
$script:StateFile = Join-Path $script:DataDir 'state.json'
$script:LogFile   = Join-Path $script:DataDir 'killswitch.log'
$script:TaskName  = 'HiddifyKillSwitch'
$script:TunnelRule = 'HKS-Tunnel'
$script:PortCache = $null
# Per-user, so a non-elevated shortcut can drop this file and the elevated
# watcher will see it. ProgramData is not writable by a normal user.
$script:ReleaseFile = Join-Path $env:LOCALAPPDATA 'HiddifyKillSwitch\release.request'

# ---------------------------------------------------------------------------
# Logging / state helpers
# ---------------------------------------------------------------------------
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message
    switch ($Level) {
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'ERROR' { Write-Host $line -ForegroundColor Red }
        default { Write-Host $line }
    }
    try {
        if (-not (Test-Path -LiteralPath $script:DataDir)) {
            New-Item -ItemType Directory -Path $script:DataDir -Force | Out-Null
        }
        Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
        $fi = Get-Item -LiteralPath $script:LogFile -ErrorAction SilentlyContinue
        if ($fi -and $fi.Length -gt 2MB) {
            Move-Item -LiteralPath $script:LogFile -Destination ($script:LogFile + '.1') -Force
        }
    }
    catch { }
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Start-ElevatedSelf {
    $extra = @()
    if ($DryRun) { $extra += '-DryRun' }
    if ($NoLan)  { $extra += '-NoLan' }
    if ($Force)  { $extra += '-Force' }
    if ($Mode -ne 'Strict') { $extra += '-Mode'; $extra += $Mode }

    # EncodedCommand instead of -File: the script path contains spaces, and
    # ShellExecute mangles quoted -File arguments. The inner command quotes
    # the path itself, so nothing can be split.
    $inner = "& '{0}' -Action '{1}'" -f ($PSCommandPath -replace "'", "''"), $Action
    if ($extra.Count -gt 0) { $inner += ' ' + ($extra -join ' ') }
    $inner += '; Write-Host ""; Write-Host "Finished. This window stays open so you can read the output above."'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))

    Write-Host 'Administrator rights are required. Opening an elevated window...' -ForegroundColor Yellow
    Write-Host 'Accept the UAC prompt; the result appears in the new window, which stays open.' -ForegroundColor Yellow
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs `
            -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -NoExit -EncodedCommand {0}' -f $encoded) | Out-Null
    }
    catch {
        Write-Host 'Could not open an elevated window.' -ForegroundColor Red
        Write-Host 'Open PowerShell as Administrator and run:' -ForegroundColor Red
        Write-Host ('  & "{0}" -Action {1}' -f $PSCommandPath, $Action) -ForegroundColor Cyan
        exit 1
    }
    exit 0
}

function Read-State {
    if (-not (Test-Path -LiteralPath $script:StateFile)) { return $null }
    try { return Get-Content -LiteralPath $script:StateFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    catch { return $null }
}

function Write-State {
    param([Parameter(Mandatory)]$State)
    if (-not (Test-Path -LiteralPath $script:DataDir)) {
        New-Item -ItemType Directory -Path $script:DataDir -Force | Out-Null
    }
    $State | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:StateFile -Encoding UTF8
}

function Remove-State {
    Remove-Item -LiteralPath $script:StateFile -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------
function Get-HiddifyDetection {
    $result = [pscustomobject]@{
        Connected     = $false
        Reason        = ''
        TunnelAlias   = $null
        TunnelIfIndex = $null
        TunAddress    = $null
        MixedPort     = $null
        ProcessId     = $null
        ConfigFound   = $false
        ConfigPath    = $ConfigPath
    }

    $hprocs = @(Get-Process -Name 'Hiddify', 'HiddifyCli' -ErrorAction SilentlyContinue)
    $pids = @($hprocs | ForEach-Object { $_.Id })
    $proc = $hprocs | Select-Object -First 1
    if ($proc) { $result.ProcessId = $proc.Id }

    $cfg = $null
    if (Test-Path -LiteralPath $ConfigPath) {
        try {
            $cfg = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
            $result.ConfigFound = $true
        }
        catch {
            Start-Sleep -Milliseconds 150
            try {
                $cfg = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
                $result.ConfigFound = $true
            }
            catch { }
        }
    }

    $tunIp = $null
    $ifName = $null
    if ($cfg -and $cfg.inbounds) {
        $tun = $cfg.inbounds | Where-Object { $_.type -eq 'tun' } | Select-Object -First 1
        if ($tun) {
            if ($tun.inet4_address) { $tunIp = ($tun.inet4_address -split '/')[0] }
            if ($tun.interface_name) { $ifName = [string]$tun.interface_name }
        }
        $mix = $cfg.inbounds | Where-Object { $_.type -in @('mixed', 'http', 'socks') } | Select-Object -First 1
        if ($mix -and $mix.listen_port) { $result.MixedPort = [int]$mix.listen_port }
    }
    $result.TunAddress = $tunIp

    # Enumerated through .NET: this runs several times per second, and the
    # Get-NetAdapter/Get-NetIPAddress cmdlets are too slow for a poll loop.
    $adapters = @()
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        $ips = @()
        try {
            $ips = @($nic.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.IPAddressToString })
        }
        catch { }
        $idx = $null
        try { $idx = $nic.GetIPProperties().GetIPv4Properties().Index } catch { }
        $adapters += [pscustomobject]@{
            Name        = $nic.Name
            Description = $nic.Description
            IPs         = $ips
            IfIndex     = $idx
        }
    }

    $match = $null
    if ($ifName) {
        $match = $adapters | Where-Object { $_.Name -eq $ifName } | Select-Object -First 1
    }
    if (-not $match -and $tunIp) {
        $match = $adapters | Where-Object { $_.IPs -contains $tunIp } | Select-Object -First 1
    }
    if (-not $match) {
        # Fallback for Hiddify builds that do not write the config we expect.
        $match = $adapters |
            Where-Object { $_.Description -match 'sing-tun|wintun|hiddify' } |
            Select-Object -First 1
        if ($match) { $result.Reason = 'fallback-adapter-match' }
    }

    if ($match) {
        $result.TunnelAlias = $match.Name
        $result.TunnelIfIndex = $match.IfIndex
    }

    # A Hiddify TUN is not proof on its own: another client can use the same
    # adapter name and subnet. Hiddify's own proxy port must be listening from
    # a Hiddify process as well. Cached briefly: connect/disconnect is driven by
    # the adapter, so this only needs to corroborate the match.
    $portOwned = $true
    if ($result.MixedPort -and $pids.Count -gt 0) {
        $cacheKey = '{0}|{1}' -f $result.MixedPort, $result.TunnelAlias
        $cache = $script:PortCache
        if ($cache -and $cache.Key -eq $cacheKey -and ((Get-Date) - $cache.At).TotalSeconds -lt 5) {
            $portOwned = $cache.Owned
        }
        else {
            $listener = Get-NetTCPConnection -State Listen -LocalPort $result.MixedPort -ErrorAction SilentlyContinue |
                Where-Object { $pids -contains $_.OwningProcess } | Select-Object -First 1
            $portOwned = [bool]$listener
            $script:PortCache = [pscustomobject]@{ Key = $cacheKey; Owned = $portOwned; At = Get-Date }
        }
    }
    $result | Add-Member -NotePropertyName MixedPortOwned -NotePropertyValue $portOwned -Force

    $result.Connected = [bool]($result.TunnelAlias -and $result.ProcessId -and $portOwned)
    if (-not $result.ProcessId -and $result.TunnelAlias) {
        $result.Reason = 'adapter-up-but-hiddify-not-running'
    }
    elseif (-not $result.TunnelAlias -and $result.ProcessId) {
        $result.Reason = 'hiddify-running-no-tunnel'
    }
    elseif ($result.TunnelAlias -and -not $portOwned) {
        $result.Reason = 'tunnel-address-matches-but-proxy-port-is-not-hiddify'
    }
    elseif ($result.Connected -and -not $result.Reason) {
        $result.Reason = 'tunnel-up'
    }
    return $result
}

# A tunnel that exists but carries nothing is not armed. This proves the path
# end to end: the connection goes out the default route (the tunnel), through
# the proxy, to a public address.
function Test-TunnelConnectivity {
    param([int]$TimeoutMs = 3000)

    $targets = @(
        @('1.1.1.1', 443),
        @('9.9.9.9', 443),
        @('208.67.222.222', 443)
    )
    foreach ($target in $targets) {
        $client = $null
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $iar = $client.BeginConnect($target[0], $target[1], $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
                $client.EndConnect($iar)
                return $true
            }
        }
        catch { }
        finally {
            if ($client) { try { $client.Close() } catch { } }
        }
    }
    return $false
}

function Get-AllowedPrograms {
    $programs = @()
    if (Test-Path -LiteralPath $InstallDir) {
        $programs += Get-ChildItem -LiteralPath $InstallDir -Filter '*.exe' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch '^(unins|vc_redist|vcredist)' } |
            ForEach-Object { $_.FullName }
    }
    foreach ($p in (Get-Process -Name 'Hiddify', 'HiddifyCli' -ErrorAction SilentlyContinue)) {
        try { if ($p.Path) { $programs += $p.Path } } catch { }
    }
    return @($programs | Sort-Object -Unique)
}

# ---------------------------------------------------------------------------
# Arm / disarm
# ---------------------------------------------------------------------------
function Remove-OurRules {
    if ($DryRun) { Write-Log '[dry-run] would remove all rules in group HiddifyKillSwitch'; return }
    Get-NetFirewallRule -Group $script:Group -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Invoke-Arm {
    param([Parameter(Mandatory)]$Detection)

    if ($Detection.Connected -ne $true -and -not $Force) {
        throw 'No Hiddify tunnel detected. Connect Hiddify first, or use -Force to arm anyway.'
    }
    $alias = $Detection.TunnelAlias
    if (-not $alias) { throw 'Could not determine the tunnel adapter.' }

    $programs = Get-AllowedPrograms
    if ($programs.Count -eq 0) {
        Write-Log 'No Hiddify executables found; the core may be blocked on connect.' 'WARN'
    }

    $defaults = @{}
    foreach ($fwProfile in (Get-NetFirewallProfile)) {
        $defaults[$fwProfile.Name] = [string]$fwProfile.DefaultOutboundAction
    }

    $state = [ordered]@{
        armed          = $true
        armedAt        = (Get-Date).ToString('o')
        tunnelAlias    = $alias
        tunnelIfIndex  = $Detection.TunnelIfIndex
        tunAddress     = $Detection.TunAddress
        allowLan       = [bool]$AllowLan
        programs       = @($programs)
        defaultActions = $defaults
        disabledRules  = @()
        mode           = $Mode
        version        = 1
    }

    if ($DryRun) {
        Write-Log ('[dry-run] would allow interface "{0}", programs: {1}' -f $alias, ($programs -join '; '))
        Write-Log ('[dry-run] would set DefaultOutboundAction=Block (was: {0})' -f (($defaults.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', '))
        Write-Log '[dry-run] would disable all other enabled outbound allow rules'
        return
    }

    # State first: if anything fails half way, disarm can still restore.
    Write-State -State $state
    Remove-OurRules

    try {
        # 1. Allow traffic that is already inside the tunnel.
        New-NetFirewallRule -Name $script:TunnelRule -Group $script:Group `
            -DisplayName 'Hiddify Kill Switch - allow tunnel' `
            -Description 'Allow traffic that is already inside the Hiddify tunnel.' `
            -Direction Outbound -Action Allow -InterfaceAlias $alias -Profile Any -Enabled True `
            -ErrorAction Stop | Out-Null

        # 2. Allow the Hiddify executables: they carry the tunnel to the server.
        $i = 0
        $programRules = 0
        foreach ($program in $programs) {
            $i++
            $safe = [IO.Path]::GetFileName($program)
            try {
                New-NetFirewallRule -Name ('HKS-Prg-{0:D2}' -f $i) -Group $script:Group `
                    -DisplayName ("Hiddify Kill Switch - allow {0}" -f $safe) `
                    -Direction Outbound -Action Allow -Program $program -Profile Any -Enabled True `
                    -ErrorAction Stop | Out-Null
                $programRules++
            }
            catch {
                Write-Log ('Could not allow {0}: {1}' -f $program, $_.Exception.Message) 'WARN'
            }
        }
        if ($programs.Count -gt 0 -and $programRules -eq 0) {
            throw 'None of the Hiddify executables could be allowed; refusing to arm.'
        }

        # 3. Keep the DHCP lease alive; without it Wi-Fi dies when the lease expires.
        New-NetFirewallRule -Name 'HKS-DHCP' -Group $script:Group `
            -DisplayName 'Hiddify Kill Switch - allow DHCP' `
            -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 `
            -Profile Any -Enabled True -ErrorAction Stop | Out-Null

        # 4. Optional local network exception.
        if ($AllowLan) {
            New-NetFirewallRule -Name 'HKS-LAN' -Group $script:Group `
                -DisplayName 'Hiddify Kill Switch - allow local subnet' `
                -Direction Outbound -Action Allow -RemoteAddress LocalSubnet `
                -Profile Any -Enabled True -ErrorAction Stop | Out-Null
        }

        # 5. Fail closed: everything not matched by the rules above is blocked.
        foreach ($name in @('Domain', 'Private', 'Public')) {
            Set-NetFirewallProfile -Name $name -DefaultOutboundAction Block -ErrorAction Stop
        }

        # 6. Remove the surviving bypasses: every other outbound allow rule.
        $others = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
            Where-Object { $_.Group -ne $script:Group })
        $disabledNames = @()
        if ($others.Count -gt 0) {
            $disabledNames = @($others | ForEach-Object { $_.Name })
            $others | Disable-NetFirewallRule -ErrorAction SilentlyContinue
        }

        $state.disabledRules = $disabledNames
        Write-State -State $state

        $leaks = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
            Where-Object { $_.Group -ne $script:Group })
        if ($leaks.Count -gt 0) {
            Write-Log ('{0} outbound allow rule(s) could not be disabled (policy-managed?) and stay a bypass: {1}' -f
                $leaks.Count, (($leaks | Select-Object -First 6 -ExpandProperty DisplayName) -join ', ')) 'WARN'
        }

        # 7. Prove that inside the tunnel traffic still flows. If the tunnel
        #    allow rule is wrong, this fails and the rollback below restores
        #    normal connectivity instead of leaving the machine offline.
        Start-Sleep -Milliseconds 400
        if (-not (Test-TunnelConnectivity -TimeoutMs 3000)) {
            throw 'The block is in place but no traffic passes through the tunnel.'
        }

        Write-Log ('ARMED - tunnel={0}, programs={1}, rules disabled={2}, LAN={3}' -f
            $alias, $programs.Count, $disabledNames.Count, [bool]$AllowLan)
    }
    catch {
        Write-Log ('Arming failed: {0} - restoring the previous firewall state.' -f $_.Exception.Message) 'ERROR'
        try { Invoke-Disarm -Quiet } catch { }
        throw
    }
}

function Invoke-Disarm {
    param([switch]$Quiet)

    $state = Read-State
    if ($DryRun) {
        Write-Log '[dry-run] would restore default outbound actions, re-enable disabled rules and remove our rules'
        return
    }

    # 1. Restore the default outbound action first: the internet comes back
    #    at once, instead of after the 125-rule sweep below.
    if ($state -and $state.defaultActions) {
        foreach ($name in @($state.defaultActions.PSObject.Properties.Name)) {
            $value = [string]$state.defaultActions.$name
            Set-NetFirewallProfile -Name $name -DefaultOutboundAction $value -ErrorAction SilentlyContinue
        }
    }

    # 2. Put back every rule we disabled. Passing the rule objects is much
    #    faster than one Enable-NetFirewallRule -Name call per rule (~1s each).
    if ($state -and $state.disabledRules) {
        $names = @($state.disabledRules)
        Write-Log ('Re-enabling {0} firewall rule(s)...' -f $names.Count)
        $ruleObjects = @(Get-NetFirewallRule -Name $names -ErrorAction SilentlyContinue)
        if ($ruleObjects.Count -gt 0) {
            $ruleObjects | Enable-NetFirewallRule -ErrorAction SilentlyContinue
        }
    }

    # 3. Remove our rules.
    Remove-OurRules

    Remove-State
    if (-not $Quiet) { Write-Log 'DISARMED - normal connection restored' }
}

# ---------------------------------------------------------------------------
# Status / test
# ---------------------------------------------------------------------------
function Get-HiddifyVersion {
    $exe = Join-Path $InstallDir 'Hiddify.exe'
    if (Test-Path -LiteralPath $exe) {
        try { return (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion } catch { }
    }
    return 'unknown'
}

function Show-Status {
    $det = Get-HiddifyDetection
    $state = Read-State
    $ourRules = @(Get-NetFirewallRule -Group $script:Group -ErrorAction SilentlyContinue)
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue

    Write-Host ''
    Write-Host 'Hiddify Kill Switch' -ForegroundColor Cyan
    Write-Host ('  Hiddify version     : {0}' -f (Get-HiddifyVersion))
    Write-Host ('  Hiddify process     : {0}' -f ($(if ($det.ProcessId) { "PID $($det.ProcessId)" } else { 'not running' })))
    Write-Host ('  Tunnel              : {0}' -f ($(if ($det.TunnelAlias) { "$($det.TunnelAlias) (ifIndex $($det.TunnelIfIndex))" } else { 'none' })))
    Write-Host ('  Tunnel address      : {0}' -f ($(if ($det.TunAddress) { $det.TunAddress } else { 'unknown' })))
    Write-Host ('  Mixed proxy port    : {0}' -f ($(if ($det.MixedPort) { $det.MixedPort } else { 'unknown' })))
    Write-Host ('  Port owned by Hiddify: {0}' -f $det.MixedPortOwned)
    Write-Host ('  Detected state      : {0}' -f ($(if ($det.Connected) { 'CONNECTED' } else { 'disconnected' })))
    Write-Host ('  Detector reason     : {0}' -f $det.Reason)
    Write-Host ('  Kill switch armed   : {0}' -f ($(if ($state -and $state.armed -and $ourRules.Count -gt 0) { 'yes (since ' + $state.armedAt + ')' } elseif ($state -and $state.armed) { 'state says armed, but the rules are missing' } else { 'no' })))
    if ($state -and $state.armed) {
        Write-Host ('  Mode                : {0}' -f ($(if ($state.mode) { $state.mode } else { 'Strict (default)' })))
    }
    Write-Host ('  Our firewall rules  : {0}' -f $ourRules.Count)
    if ($state -and $state.armed) {
        Write-Host ('  Disabled allow rules: {0}' -f @($state.disabledRules).Count)
    }
    Write-Host ('  Default outbound    : {0}' -f (($profiles | ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }) -join ', '))
    Write-Host ''
}

function Show-Test {
    $det = Get-HiddifyDetection
    Write-Host ''
    Write-Host 'Detector result' -ForegroundColor Cyan
    $det | Format-List | Out-String | Write-Host
    $programs = Get-AllowedPrograms
    Write-Host ('Programs that would be allowed ({0}):' -f $programs.Count) -ForegroundColor Cyan
    $programs | ForEach-Object { Write-Host ('  ' + $_) }
    Write-Host ''
    Write-Host ('Default outbound now: {0}' -f (((Get-NetFirewallProfile) | ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }) -join ', '))
    if ($det.Connected) {
        Write-Host 'Arm now would: allow the tunnel + the executables above, then block everything else.' -ForegroundColor Yellow
    }
    else {
        Write-Host 'No tunnel detected, so Watch would be idle (no blocking).' -ForegroundColor Yellow
    }
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Watcher
# ---------------------------------------------------------------------------
function Start-Watcher {
    if (-not $DryRun -and -not (Test-Admin)) { Start-ElevatedSelf }

    $mutex = New-Object System.Threading.Mutex($false, 'Global\HiddifyKillSwitch.Watch')
    if (-not $mutex.WaitOne(0)) {
        Write-Log 'Another watcher instance is already running.' 'WARN'
        return
    }

    Write-Log ('Watcher started (mode={0}, poll={1}ms, armDelay={2}s, disarmDelay={3}s, stopGrace={4}s, allowLan={5})' -f
        $Mode, $PollMs, $ArmDelaySec, $DisarmDelaySec, $StopGraceSec, [bool]$AllowLan)

    # Reconcile leftovers from a crash or a reboot.
    $state = Read-State
    $det = Get-HiddifyDetection
    if ($state -and $state.armed) {
        $rules = @(Get-NetFirewallRule -Group $script:Group -ErrorAction SilentlyContinue)
        $notBlocked = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue |
            Where-Object { [string]$_.DefaultOutboundAction -ne 'Block' })
        if (-not $det.Connected -or $rules.Count -eq 0 -or $notBlocked.Count -gt 0 -or
            $det.TunnelAlias -ne $state.tunnelAlias) {
            Write-Log 'Previous armed state does not match reality; restoring first.'
            Invoke-Disarm -Quiet
        }
        else {
            Write-Log 'Resuming with the block already in place.'
        }
    }

    $upSince = $null
    $downSince = $null
    $armFailedAt = $null
    $waitLogged = $null
    $strictLogged = $null
    $lastSweep = Get-Date

    try {
        while ($true) {
            $det = Get-HiddifyDetection
            $state = Read-State
            $armed = [bool]($state -and $state.armed)

            if ($det.Connected) {
                $downSince = $null
                $strictLogged = $null
                if (-not $upSince) { $upSince = Get-Date }

                $retryOk = (-not $armFailedAt) -or (((Get-Date) - $armFailedAt).TotalSeconds -ge 15)
                $ready = (-not $armed) -and $retryOk -and (((Get-Date) - $upSince).TotalSeconds -ge $ArmDelaySec)

                if ($ready) {
                    if (-not (Test-TunnelConnectivity -TimeoutMs 1200)) {
                        # Hiddify has created the adapter but is still handshaking.
                        if (-not $waitLogged -or ((Get-Date) - $waitLogged).TotalSeconds -ge 30) {
                            Write-Log 'Tunnel is up but not carrying traffic yet; waiting before arming.' 'WARN'
                            $waitLogged = Get-Date
                        }
                    }
                    else {
                        try {
                            Invoke-Arm -Detection $det
                            $armFailedAt = $null
                            $waitLogged = $null
                        }
                        catch {
                            $armFailedAt = Get-Date
                            Write-Log ('Arm failed: {0}' -f $_.Exception.Message) 'ERROR'
                        }
                    }
                }
                elseif ($armed -and $det.TunnelAlias -ne $state.tunnelAlias) {
                    # Adapter was re-created under a new name; re-point the tunnel rule.
                    Write-Log ('Tunnel alias changed {0} -> {1}; updating rule.' -f $state.tunnelAlias, $det.TunnelAlias)
                    Get-NetFirewallRule -Name $script:TunnelRule -ErrorAction SilentlyContinue |
                        Remove-NetFirewallRule -ErrorAction SilentlyContinue
                    New-NetFirewallRule -Name $script:TunnelRule -Group $script:Group `
                        -DisplayName 'Hiddify Kill Switch - allow tunnel' `
                        -Direction Outbound -Action Allow -InterfaceAlias $det.TunnelAlias -Profile Any -Enabled True `
                        -ErrorAction SilentlyContinue | Out-Null
                    $state.tunnelAlias = $det.TunnelAlias
                    $state.tunnelIfIndex = $det.TunnelIfIndex
                    Write-State -State $state
                }
            }
            else {
                $upSince = $null
                if ($armed) {
                    # Hiddify's core keeps its mixed proxy port open while it is
                    # running. If the tunnel is gone but the port is still
                    # listening, the connection dropped on its own (network,
                    # server) and traffic must stay blocked. If the core is
                    # stopped, you clicked Disconnect or closed the app.
                    $coreAlive = [bool]($det.ProcessId -and $det.MixedPortOwned)

                    if ($Mode -eq 'Auto') {
                        if (-not $downSince) { $downSince = Get-Date }
                        if (((Get-Date) - $downSince).TotalSeconds -ge $DisarmDelaySec) {
                            Write-Log ('Hiddify disconnected for {0}s; restoring (auto mode).' -f $DisarmDelaySec)
                            Invoke-Disarm
                            $downSince = $null
                            $armed = $false
                        }
                    }
                    elseif ($coreAlive) {
                        $downSince = $null
                        if (-not $strictLogged -or ((Get-Date) - $strictLogged).TotalSeconds -ge 60) {
                            Write-Log 'Tunnel lost but Hiddify core is still running: staying blocked (unexpected drop). Reconnect, or run Release.cmd if you want out.' 'WARN'
                            $strictLogged = Get-Date
                        }
                    }
                    else {
                        if (-not $downSince) { $downSince = Get-Date }
                        if (((Get-Date) - $downSince).TotalSeconds -ge $StopGraceSec) {
                            Write-Log ('Hiddify core stopped for {0}s: treating it as your disconnect; restoring normal connection.' -f $StopGraceSec)
                            Invoke-Disarm
                            $downSince = $null
                            $armed = $false
                        }
                    }
                }
            }

            # Explicit release: Release.cmd drops this file; no admin needed.
            if (Test-Path -LiteralPath $script:ReleaseFile) {
                Remove-Item -LiteralPath $script:ReleaseFile -Force -ErrorAction SilentlyContinue
                if (-not $armed) {
                    Write-Log 'Release requested, but nothing is armed.'
                }
                elseif ($det.Connected) {
                    Write-Log 'Release requested while Hiddify is connected; ignoring. Disconnect first.' 'WARN'
                }
                else {
                    Write-Log 'Release requested; restoring the normal connection.'
                    Invoke-Disarm
                    $armed = $false
                    $downSince = $null
                    $strictLogged = $null
                }
            }

            # Windows and other software can add outbound allow rules while
            # armed. Sweep them so they cannot become a bypass.
            if ($armed -and ((Get-Date) - $lastSweep).TotalSeconds -ge 30) {
                $lastSweep = Get-Date
                $known = @($state.disabledRules)
                $fresh = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
                    Where-Object { $_.Group -ne $script:Group -and $known -notcontains $_.Name })
                if ($fresh.Count -gt 0) {
                    $freshNames = @($fresh | ForEach-Object { $_.Name })
                    Disable-NetFirewallRule -Name $freshNames -ErrorAction SilentlyContinue
                    $state.disabledRules = @($known + $freshNames)
                    Write-State -State $state
                    Write-Log ('Swept {0} new outbound allow rule(s) while armed.' -f $fresh.Count) 'WARN'
                }
            }

            Start-Sleep -Milliseconds $PollMs
        }
    }
    finally {
        # Deliberate stop (Ctrl+C): never leave the machine blocked with no watcher.
        $state = Read-State
        if ($state -and $state.armed) {
            Write-Log 'Watcher stopping; restoring normal connection.'
            Invoke-Disarm -Quiet
        }
        try { $mutex.ReleaseMutex() } catch { }
        Write-Log 'Watcher stopped.'
    }
}

# ---------------------------------------------------------------------------
# Scheduled task
# ---------------------------------------------------------------------------
function Install-Task {
    if ($DryRun) { Write-Log '[dry-run] would register the logon scheduled task'; return }
    if (-not (Test-Admin)) { Start-ElevatedSelf }

    # Same quote-proof launch as the elevation path.
    $inner = "& '{0}' -Action 'Watch'" -f ($PSCommandPath -replace "'", "''")
    if ($NoLan) { $inner += ' -NoLan' }
    if ($Mode -ne 'Strict') { $inner += ' -Mode ' + $Mode }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
    $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {0}' -f $encoded
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME) `
        -LogonType Interactive -RunLevel Highest

    Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Description 'Hiddify kill switch watcher' -Force | Out-Null

    Write-Log ('Scheduled task "{0}" installed (runs at logon, elevated).' -f $script:TaskName)
    Start-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
}

function Uninstall-Task {
    if ($DryRun) { Write-Log '[dry-run] would stop and remove the logon scheduled task, then disarm'; return }
    if (-not (Test-Admin)) { Start-ElevatedSelf }
    Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log ('Scheduled task "{0}" removed.' -f $script:TaskName)
    # Stopping the task kills the watcher without its cleanup path.
    $state = Read-State
    if ($state -and $state.armed) { Invoke-Disarm }
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
switch ($Action) {
    'Status' { Show-Status; break }
    'Test'   { Show-Test; break }

    'Arm' {
        if (-not $DryRun -and -not (Test-Admin)) { Start-ElevatedSelf }
        $det = Get-HiddifyDetection
        if (-not $det.Connected -and -not $Force) {
            Write-Log 'Hiddify is not connected; refusing to arm. Use -Force to override.' 'ERROR'
            Show-Status
            exit 1
        }
        if (-not $DryRun) {
            Write-Log 'One-shot arm: nothing disarms this automatically. Use -Action Watch (or Install) for connect/disconnect behaviour.' 'WARN'
        }
        try {
            Invoke-Arm -Detection $det
            Show-Status
        }
        catch {
            Write-Log $_.Exception.Message 'ERROR'
            exit 1
        }
        break
    }

    'Disarm' {
        if (-not $DryRun -and -not (Test-Admin)) { Start-ElevatedSelf }
        Invoke-Disarm
        Show-Status
        break
    }

    'Release' {
        $dir = Split-Path -Parent $script:ReleaseFile
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        Set-Content -LiteralPath $script:ReleaseFile -Value (Get-Date).ToString('o') -Encoding UTF8

        Write-Host 'Release requested.' -ForegroundColor Yellow
        $running = $false
        try {
            $m = [System.Threading.Mutex]::OpenExisting('Global\HiddifyKillSwitch.Watch')
            $running = $true
            $m.Dispose()
        }
        catch { }
        if ($running) {
            Write-Host 'The watcher will restore the normal connection within a second.' -ForegroundColor Green
        }
        else {
            Write-Host 'The watcher is not running, so nothing will happen.' -ForegroundColor Red
            Write-Host 'Run this in an elevated PowerShell:  .\HiddifyKillSwitch.ps1 -Action Reset' -ForegroundColor Cyan
        }
        break
    }

    'Reset' {
        if (-not $DryRun -and -not (Test-Admin)) { Start-ElevatedSelf }
        $hadState = [bool](Read-State)
        Invoke-Disarm
        if (-not $DryRun) {
            Remove-OurRules
            Remove-State
        }
        if (-not $hadState) {
            Write-Log 'No state file was found, so the default outbound action was left as it is. If you still have no internet, run: Set-NetFirewallProfile -DefaultOutboundAction Allow' 'WARN'
        }
        Write-Log 'Reset complete.'
        Show-Status
        break
    }

    'Install'   { Install-Task; break }
    'Uninstall' { Uninstall-Task; break }
    'Watch'     { Start-Watcher; break }
}
