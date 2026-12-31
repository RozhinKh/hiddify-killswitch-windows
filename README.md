# Hiddify Kill Switch for Windows

> **Status: stopgap, kept as a reference.** Hiddify 6.x (after 6.0.0) now ships
> its own kill switch with a WFP firewall rule on Windows; this tool covers
> Hiddify 4.x/5.x and 6.0.0, or setups that prefer plain Windows Firewall rules.

**Problem:** Hiddify had no working kill switch on Windows — 4.x/5.x had none,
and 6.0.0's Windows firewall rule never installed
([hiddify-app#2842](https://github.com/hiddify/hiddify-app/issues/2842)), so a
dropped tunnel could silently fall back to the real connection. **Approach:** a
single PowerShell watcher that arms on connect — allow only the tunnel,
Hiddify's executables, DHCP and the LAN; set the default outbound action to
`Block`; disable every other outbound allow rule; stay blocked when the tunnel
disappears on its own and release only after Hiddify's core stops.
**Result:** verified with live probes — the block held at +3/+10/+20 s, a
deliberate disconnect released itself after 10 s, and a reconnect re-armed with
no gap (see [Results](#results)).

A small, auditable, **fail-closed** kill switch for [Hiddify](https://hiddify.com)
on Windows. It arms itself when Hiddify connects, keeps every other connection
blocked if the tunnel dies unexpectedly, and releases automatically when you
turn Hiddify off yourself.

It exists because Hiddify has no working kill switch on Windows in the
versions above: **4.x** has none, and **6.0.0** ships one whose Windows
firewall rule never gets installed. The fix is in the 6.x core.

The tool uses **Windows Firewall**, not a driver. Every rule it creates is
visible in `wf.msc` and can be removed by hand.

> Not affiliated with Hiddify. Use at your own risk; read the
> [recovery](#recovery) section before you need it.

---

## Behaviour

| Event | What the tool does |
|---|---|
| Hiddify connects | **arms**: allows the tunnel adapter and Hiddify's executables, sets the default outbound action to `Block`, disables every other outbound allow rule |
| Tunnel drops, Hiddify's core still running | **stays blocked** until the tunnel returns |
| You click Disconnect / close Hiddify (core stops) | waits `-StopGraceSec` (default 10 s), then **releases by itself** |
| `Release.cmd` | releases immediately, no admin prompt |
| Hiddify reconnects | arms again automatically |

The 10 s wait absorbs a quick core restart (server change, reload). A tunnel
that disappears while the core is **still listening** is treated as an
accident and stays blocked for as long as it lasts.

## What arming changes

1. Allows traffic on the **tunnel adapter**, matched through Hiddify's live
   config (`inbounds[type=tun].inet4_address`), not a hard-coded name.
2. Allows **Hiddify's executables** — the core must reach the server.
3. Allows **DHCP**, and the **local subnet** (the system resolver usually lives
   on the router; see [DNS](#dns-and-the-local-subnet)).
4. Sets the firewall **default outbound action to `Block`** for the Domain,
   Private and Public profiles.
5. Disables **every other enabled outbound allow rule**. Windows ships about
   125 of them (DNS, mDNS, IPv6, Store apps, telemetry …) and they are
   otherwise a bypass.
6. Proves the tunnel still carries traffic while the block is on. If that check
   fails, it **rolls back immediately** instead of leaving you offline.

Disarming reverses all of it in reverse order, removes the tool's own rules and
deletes the state file. Nothing is installed as a service and no driver is
added.

## Requirements

- Windows 10 1809 or newer, or Windows 11
- PowerShell 5.1 (built in)
- Administrator rights for the firewall changes
- Hiddify 4.x or 6.x running in **VPN / TUN mode**. In proxy-only mode there is
  no tunnel, so the tool correctly stays idle.

## Quick start

Open PowerShell **as Administrator** in this folder.

```powershell
# Read-only: show what the detector sees.
.\HiddifyKillSwitch.ps1 -Action Test

# Connect Hiddify, then preview the changes without applying them.
.\HiddifyKillSwitch.ps1 -Action Arm -DryRun

# Arm for real (Hiddify must be connected).
.\HiddifyKillSwitch.ps1 -Action Arm

# State.
.\HiddifyKillSwitch.ps1 -Action Status

# Allow normal internet after you disconnect Hiddify (optional; it happens
# automatically after StopGraceSec anyway).
.\HiddifyKillSwitch.ps1 -Action Release
```

Example `Status` while armed:

```
  Hiddify version     : 6.0.0
  Hiddify process     : PID 496
  Tunnel              : tun0 (ifIndex 59)
  Tunnel address      : 172.19.0.1
  Mixed proxy port    : 12334
  Port owned by Hiddify: True
  Detected state      : CONNECTED
  Kill switch armed   : yes (since 2026-01-01T12:00:00)
  Mode                : Strict (default)
  Our firewall rules  : 5
  Disabled allow rules: 125
  Default outbound    : Domain=Block, Private=Block, Public=Block
```

## Make it automatic

```powershell
.\HiddifyKillSwitch.ps1 -Action Install
```

Registers a scheduled task (`HiddifyKillSwitch`) that starts the watcher at
logon with highest privileges, so there is no UAC prompt on every connection.
The watcher:

- arms when Hiddify's tunnel appears (after 1 s) **and** passes a live
  connectivity check,
- keeps the block while Hiddify's core is still running,
- releases by itself ~10 s after the core stops,
- re-points the tunnel rule if the adapter is re-created with a new name,
- sweeps new outbound allow rules every 30 s while armed, so nothing can add a
  bypass underneath it.

Remove it with:

```powershell
.\HiddifyKillSwitch.ps1 -Action Uninstall
```

## Turning it off

- **Normal:** stop Hiddify. The watcher notices the core is gone and restores
  the firewall after `-StopGraceSec`.
- **Immediate:** double-click **`Release.cmd`** (no admin prompt) or run
  `.\HiddifyKillSwitch.ps1 -Action Release`.
- **`-Mode Auto`** releases 6 s after any tunnel loss, including an unexpected
  one. Faster, but it gives up the leak protection that Strict mode provides.

## Prove that it works

1. Connect Hiddify and wait for `Status` to show **armed**.
2. Click **Disconnect** in Hiddify.
3. For the first 10 s traffic stays blocked — check with
   `curl.exe -s -o NUL -w "%{http_code}" --max-time 5 https://1.1.1.1`.
4. At ~10 s the watcher logs `Hiddify core stopped for 10s` and releases by
   itself: `Status` shows `Kill switch armed: no` and `Default outbound` is
   back to `NotConfigured`.
5. Reconnect: it arms again.

To check the unexpected case, let the server or the network drop while the core
keeps running. The status stays **armed** and the block stays in place until
Hiddify reconnects.

If step 3 returns `301`, the block is not working: run `Reset` and check for
third-party firewall software.

## Results

Measured on Windows 11 with Hiddify 4.1.1 using `Test-KillSwitch.ps1`. The
probe is a URL reachable on the normal connection without the VPN
(`000` = blocked, `200`/`301` = online).

**Deliberate disconnect** — you clicked Disconnect, Hiddify's core stops:

```
t+3s   armed=True  core=False  default=Block  probe=000/000
t+10s  armed=True  core=False  default=Block  probe=000/000
t+20s  armed=True  core=False  default=Block  probe=000/000
t+35s  armed=False                             -> released by itself

watcher: Hiddify core stopped for 10s: treating it as your disconnect
watcher: Re-enabling 125 firewall rule(s)...
watcher: DISARMED - normal connection restored
```

**Momentary drop while the core kept running** — the unexpected case:

```
t+3s   armed=True  core=True   probe=000/000
t+10s  RECONNECTED; armed=True  probe=200/301   (no release, no gap)
```

**Other checks**

| Test | Result |
|---|---|
| Traffic through the tunnel, armed | `301` |
| Direct connection forced via the Wi-Fi adapter, armed | blocked (curl exit 7) |
| Rule added by Windows while armed | swept and disabled within 30 s |
| Default outbound action on release | restored before the rule sweep starts |
| Rule sweep on release | ~15 s for the 125 rules, batched |
| Reconnect after release | `ARMED` again automatically |

The probe URL is configurable: `Test-KillSwitch.ps1 -ProbeUrl https://…`.
Pick a site that is reachable on your normal connection without the VPN,
otherwise the blocked/online comparison is meaningless.

## Recovery

### Normal

```powershell
.\HiddifyKillSwitch.ps1 -Action Reset
```

Restores the default outbound actions saved in the state file, re-enables
exactly the rules the tool disabled, and deletes its own rules. Safe to run
repeatedly.

### If the tool is missing or PowerShell is broken

The state file is at `C:\ProgramData\HiddifyKillSwitch\state.json`; it lists
every rule that was disabled. In an elevated prompt:

```powershell
# 1. Remove the tool's rules.
Get-NetFirewallRule -Group HiddifyKillSwitch | Remove-NetFirewallRule

# 2. Restore the default outbound action.
Set-NetFirewallProfile -DefaultOutboundAction Allow

# 3. Re-enable outbound allow rules (this enables ALL of them, including any
#    you had deliberately disabled before).
Get-NetFirewallRule -Direction Outbound -Action Allow | Enable-NetFirewallRule
```

### Fail-closed behaviour

If the watcher is killed while armed, the block stays. A kill switch that
disappears when its own process dies is not a kill switch. Restart the watcher
or run `Reset`.

If arming itself fails — the tunnel is up but not passing traffic, or the
tunnel allow rule does not take effect — the tool rolls back on the spot and
logs why.

At logon the scheduled task reconciles first: if the state says armed but
Hiddify is not connected, it disarms instead of staying blocked across boots.

## Limitations

**1. Hiddify's direct routing still leaves directly.**
Hiddify can send some destinations out through its `direct` outbound. Those
sockets belong to `Hiddify.exe`, which must be allowed so the tunnel can reach
its server. Traffic routed directly still leaves from your real address.
Hiddify's own kill switch avoids this by forcing strict routing; this tool
cannot separate the two uses of the same process. Disable direct routing in
your routing profile if that matters.

**2. DNS and the local subnet.**
Windows usually resolves through the router's DNS server, which lives on the
local subnet. That is why the local subnet is allowed by default — blocking it
takes DNS down with it. The trade-off is that queries still reach the local
resolver even though no other traffic leaks.

To close that too, point Windows at a resolver that is routed into the tunnel
(for example `1.1.1.1` when your routing sends it through the tunnel) and arm
with `-NoLan`. `-NoLan` also blocks printers and NAS devices while armed.

**3. Disabling outbound allow rules is broad.**
While armed, Windows Update, Store apps, telemetry and anything else with a
built-in outbound allow rule are blocked. That is the point, but it means
`Arm` is not something to leave on when Hiddify is not connected.

**4. Third-party firewalls can interfere.**
If another security product manages the Windows firewall, disabling rules can
fail and it can re-add allows. The tool logs any rule it could not disable and
sweeps for new ones every 30 s.

**5. A core crash looks like a disconnect.**
The tool treats "core stopped" as you turning Hiddify off, so a hard core crash
also releases after `-StopGraceSec`. A tunnel drop while the core is still
running stays blocked for as long as it lasts. A watcher restart (or a logon)
while Hiddify is disconnected counts as a session boundary and disarms.

**6. Windows Firewall is not a WFP sublayer.**
This is a firewall-rule implementation, not kernel-level filtering. It covers
normal application traffic well; it is not equivalent to the firewall built
into WireGuard or commercial VPN clients. For a hardened setup, pair it with a
WFP-based tool such as
[`Morkoshka/stop-internet`](https://github.com/Morkoshka/stop-internet).

**7. Loopback is not filtered.**
Apps can still reach local proxies and services on `127.0.0.1`. That is
required for Hiddify's mixed proxy to work.

## When Hiddify ships the Windows fix

Once Hiddify's built-in kill switch actually installs its firewall rule, prefer
it: it is a WFP rule maintained by the core and knows which outbound is the
tunnel. Use this tool as a stopgap. Upgrading Hiddify does not require changing
anything here: the tool reads the TUN address from the live config and allows
every `.exe` in the install directory.

## Files

| Path | Purpose |
|---|---|
| `HiddifyKillSwitch.ps1` | The tool |
| `Test-KillSwitch.ps1` | Self-running test harness (non-admin) |
| `PSScriptAnalyzerSettings.psd1` | Lint settings (`Invoke-ScriptAnalyzer`) |
| `Release.cmd` | Immediate release, no admin prompt |
| `C:\ProgramData\HiddifyKillSwitch\state.json` | Armed state, disabled rule names, original defaults |
| `C:\ProgramData\HiddifyKillSwitch\killswitch.log` | Transition log (rotated at 2 MB) |
| `%LOCALAPPDATA%\HiddifyKillSwitch\release.request` | Transient release trigger |
| Scheduled task `HiddifyKillSwitch` | Optional logon watcher |

## How detection works

Hiddify is considered connected when all of these hold:

1. A `Hiddify` / `HiddifyCli` process is running.
2. A network adapter is `Up` whose IPv4 address equals the TUN address in
   `%APPDATA%\Hiddify\hiddify\current-config.json`
   (`inbounds[type=tun].inet4_address`, for example `172.19.0.1/28`).
3. Hiddify's own mixed proxy port (from the same config, for example `12334`)
   is listening from one of those processes.

Condition 3 also distinguishes Hiddify from other TUN clients that may use the
same adapter name or subnet. The check is cached briefly to keep the poll loop
cheap.

### The intent signal

When the tunnel disappears, the tool asks whether Hiddify's **core** is still
running, using the same proxy-port check:

- listening → the connection dropped on its own → **stay blocked**;
- closed → you stopped Hiddify → **release after `-StopGraceSec`**.

## Test harness

`Test-KillSwitch.ps1` is a non-admin script that waits for you to disconnect,
samples what the watcher can see, releases as a fallback, and records the
result in `%LOCALAPPDATA%\HiddifyKillSwitch\test-result.log`.

```powershell
.\Test-KillSwitch.ps1 -ProbeUrl https://www.example.com
```

Pass a URL that is reachable on your normal connection **without** the VPN.
`000` means the probe is blocked; anything else means it is online. A URL that
is blocked by your network even without the VPN makes the online/blocked
result meaningless.

## Lint (optional)

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

The settings file excludes only the rules that do not apply to this tool
(console output, best-effort empty catch blocks, parameters used inside
functions, internal helpers). With them, the script has **0 findings**.
Requires the `PSScriptAnalyzer` module (`Install-Module PSScriptAnalyzer`).

## License

MIT. See [LICENSE](LICENSE).
