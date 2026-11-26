# ADR 0011: Refreshing a Cisco AP by Bouncing Its Switch Port

- Status: Accepted
- Date: 2026-11-19 (decision 8 added 2026-11-21, before first release)
- Related: ADR 0005 (guarded lifecycle), ADR 0006 (job and audit lifecycle), ADR 0008 (shared evidence)

## Context

Cisco APs on the site keep dropping off the Cisco WLC. The operator's fix
is manual: ping the AP, log in to the switch it hangs off, check it really
is a Cisco AP, start a continuous ping, shut the port for about ten seconds,
bring it back, save, then watch the ping until the AP has answered steadily
for a few minutes. They wanted that as one command.

Three facts shaped how it was done:

- AP records can be wrong about the switch. On the day this was built, the
  coffee-camp APs' rows carried their two switches' names swapped (the
  addresses were right). A port bounce must never act on a record alone.
- Cisco AP ports on this estate are mostly trunks (FlexConnect: native VLAN
  plus an allowed list), so "refuse trunk ports" would refuse nearly every
  real AP port.
- Switch PoE settings vary: `power inline static` and `perpetual-poe-ha` on
  Catalyst ports, and `power-over-ethernet critical` or
  `no power-over-ethernet` on AOS-S ports.

## Decision

`netrune ap refresh <ap> [--wait] (--dry-run | --confirm | --last)`:

1. **The record picks the switch; the switch picks the port.** The AP's
   recorded switch address (or `--switch`) says where to log in. The port is
   the one the switch's own CDP/LLDP table shows the AP on, matched by name,
   address, or MAC; failing that, the recorded port, but only if the AP's
   MAC is in that port's MAC table. A record that disagrees with the switch
   is noted, and the switch wins.
2. **Refuse anything that is not plainly an AP port.** The refresh stops,
   with nothing touched, when the AP shows up on two ports, when anything
   else is seen on the port, when the neighbour is not a Cisco AP, when the
   port is already administratively down (bouncing it would turn it on), or
   when it is in a port-channel or AOS-S trunk group. Trunk mode alone is no
   reason to refuse.
3. **One login takes the port down and brings it back.** The prompt-aware
   SSH wrapper treats `__NETRUNE_PAUSE__ <seconds>` as a wait inside the
   session. A separate "up" login could fail and leave the port shut. If
   the bounce fails anyway, a restore-only login is tried up to three times.
   If that fails too, the exact commands to run by hand are printed.
   Ctrl+C during the bounce waits for the port to come back.
4. **The AP loses power for the 10 seconds.** On Cisco IOS, `shutdown`
   removes PoE by itself, so no `power inline` line is touched. On Aruba
   AOS-S the operator's own procedure is followed: only PoE is cycled
   (`interface N`, `no power-over-ethernet`, then the port's own PoE line
   back, plain `power-over-ethernet` on a default port), and the link is
   never disabled. So an AOS-S port must be delivering PoE
   (`show power-over-ethernet brief` reads `Delivering`) before the bounce,
   and again in the verify step. A port with `no power-over-ethernet`, or a
   PoE line Netrune does not write back, is refused.
5. **Nothing is saved.** The port ends as it started, so there is nothing
   new to save, and `write memory` would also commit any unrelated change
   left unsaved on the switch. Instead, the changed-only backups before and
   after (ADR 0005) prove the port's configuration block came back
   unchanged. That before-backup is also the only source for the port's
   settings: `show running-config` is deliberately off the read-only
   allowlist.
6. **Done means rejoined, not just pingable.** The ping runs once a second
   from the first check on: 30 s of it before the bounce (the switch checks
   run inside them), then up to 5 minutes for the AP to answer, then
   3 minutes of steady replies (90% or better). A targeted SNMP read of the
   WLC (`netrune-discovery --wlc-ap-state`: one walk of the AP-name column,
   then one GET of that AP's row) must show the AP joined *since* the
   bounce (its join uptime is younger than the bounce). It is asked every
   30 s, from the AP's return, for up to 10 minutes: a Cisco AP can take
   several minutes after it answers ping to download its image or
   configuration and join. Pingable but not rejoined is ATTENTION.
7. **Typed, not free text.** The bounce is a driver operation (`port_cycle`,
   capability on `cisco-ios` and `aruba-aos-switch` only), behind the same
   `device_writes_enabled` gate as `device config`. It is rendered by
   `netrune-control port-cycle`, which refuses direct use without the
   audited-confirmation marker. External driver plugins may not define its
   templates. Every run, refused or not, writes an `ap_refresh_finished`
   audit event.
8. **The terminal is held only while the switch is involved.** Everything
   that needs the switch, and so the vault, happens before the command
   returns: the checks, the bounce, and the second backup, which is taken
   while the AP restarts rather than after it has been watched. The command
   returns once the AP answers again. The steady watch and the controller
   check need only ping and SNMP, so they run at the same time in a
   detached process (`python -m netops_platform.ap_refresh --complete
   <record>`, its own session, so closing the terminal does not stop it).
   It finishes the audit trail (`ap_refresh_watching` at the hand-off, then
   `ap_refresh_finished`), raises a desktop notice, and leaves the result in
   a per-AP record that `--last` reads. A refresh of an AP still being
   watched is refused. `--wait` keeps the whole run in the terminal.

## Consequences

- A refresh holds the operator's terminal for about 2 to 3 minutes when the
  AP comes straight back, most of it the AP restarting; the background half
  takes 3 to 10 more. The ping, the evidence, is still on screen until the
  AP answers; its last stretch is in the result instead.
- Up to seven SSH logins (neighbours with the PoE table, backup, bounce,
  backup, PoE or link check, which is repeated once if it was read before
  the AP was up), all under one vault unlock.
- The background half is a process Netrune does not otherwise supervise. If
  it dies (the machine sleeps, WSL shuts down), the record stays `WATCHING`
  with a pid that no longer runs `ap_refresh`, and `--last` reports it
  `STOPPED` with its log; the audit trail then ends at
  `ap_refresh_watching`.
- Not yet: refreshing several APs at once, or every AP `ap unjoined` lists.
  Each refresh is a deliberate single act until the single one has a track
  record on real switches.
- Whether `shutdown` cuts power on a Catalyst port with `perpetual-poe-ha`
  is not asserted from documentation. Each run reports whether the
  controller saw the AP restart (its uptime is younger than the bounce), so
  a port that kept its power shows up as "rejoined without restarting".
