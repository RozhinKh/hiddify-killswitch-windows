# Design notes

A summary of what this tool does, how it decides, and why it is built this way.

## Goal

Keep the machine from ever falling back to the normal connection while Hiddify
is supposed to be protecting it. Two events must be handled differently:

- **The tunnel drops on its own** (network change, server failure, core retry):
  block everything until it comes back.
- **The user turns Hiddify off**: release the block, because they asked for the
  normal connection.

On Windows, both events look similar from the outside: the tunnel adapter
disappears. The tool needs one extra bit of state to tell them apart.

## Architecture

- One PowerShell script, no driver, no Windows service, no network extension.
- A background **watcher** (started by a scheduled task at logon, elevated)
  polls every 500 ms.
- Blocking uses the **Windows Firewall** so every decision is visible in
  `wf.msc` and removable by hand. There is no kernel filter of its own.
- State lives in `C:\ProgramData\HiddifyKillSwitch\state.json`; the transition
  log is next to it.

## Detection: is Hiddify connected?

All three must hold:

1. A `Hiddify` or `HiddifyCli` process is running.
2. An adapter is `Up` whose IPv4 address equals the TUN address read from
   Hiddify's live config (`inbounds[type=tun].inet4_address`).
3. Hiddify's **mixed proxy port** (also from the live config) is listening and
   owned by one of those processes.

Reading the address and port from Hiddify's own config means no hard-coded
adapter name or subnet. Condition 3 also separates Hiddify from other TUN
clients that might use a similar adapter name. The port check is cached for a
few seconds to keep the poll loop cheap.

The tunnel is matched through the .NET network interface list for speed; the
test harness compares it with `Get-NetAdapter` and the default route so
detection problems are visible.

## Intent: did the user stop it?

When the tunnel disappears, the tool checks whether Hiddify's core is still
listening on its mixed port:

| Core | Interpretation | Action |
|---|---|---|
| listening | the connection dropped; Hiddify is still trying | stay blocked indefinitely |
| closed | the user clicked Disconnect, closed the app, or the core crashed | wait `StopGraceSec`, then release |

The grace period absorbs a quick core restart (server switch, reload), so a
reload does not open a leak window. A core crash is indistinguishable from a
deliberate stop; it is the one case where the tool releases.

## Arming sequence

1. Save the current default outbound action for Domain/Private/Public.
2. Add allow rules for the tunnel adapter and every Hiddify executable.
3. Add a DHCP allow rule (otherwise the Wi-Fi lease dies) and the optional
   local-subnet rule.
4. Set the default outbound action to `Block`.
5. Disable every other enabled outbound allow rule.
6. Test that traffic still flows through the tunnel; if not, roll back.

The block is effective as soon as step 4 completes, before the ~125 remaining
allow rules are disabled. A bypass sweep re-checks every 30 s while armed so a
rule added underneath cannot stay open.

## Disarming

1. Restore the saved default outbound actions.
2. Re-enable exactly the rules that were disabled.
3. Remove the tool's own rules.
4. Delete the state file.

The default action is restored first so the normal connection comes back as
early as possible; the rule sweep then runs. Re-enabling is done by passing
rule objects, not by name per call, which cut a 99-second release to ~15 s
during testing.

## Failure handling

- **Arm fails** (tunnel not passing traffic, rule rejected): roll back
  immediately and log why.
- **Watcher killed while armed**: the block stays. Fail-closed is the point.
- **Reboot/logon with a stale state**: the scheduled task reconciles first; if
  Hiddify is not connected, it disarms instead of staying blocked across boots.
- **`Release.cmd` without admin**: drops a per-user request file; the elevated
  watcher sees it within one poll. This avoids a UAC prompt for the one action
  users need often.

## Why not WFP?

A Windows Filtering Platform sublayer with a higher weight would be stronger
(it can block before other firewall rules and survives policy changes better),
but it needs native code and careful testing. This implementation is auditable
from `wf.msc`, has a clear recovery path, and covers normal application
traffic. For a hardened setup, combine it with a WFP-based tool.

## Known limits

- Hiddify's `direct` outbound traffic leaves through `Hiddify.exe`, which must
  be allowed, so destinations routed directly still use the real address.
- The local subnet is allowed by default so the system resolver keeps working;
  this is a DNS privacy trade-off, documented in the README.
- A core crash looks like a deliberate disconnect and releases after the grace.
- Loopback is not filtered, which Hiddify's mixed proxy needs.
