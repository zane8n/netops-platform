# ADR 0010: Register Workbooks Netrune Keeps a Copy Of

- Status: Accepted
- Date: 2026-11-09
- Related: ADR 0005 (guarded lifecycle), ADR 0007/0008 (identity, shared evidence), ADR 0009 (declared map)
- Amended: 2026-11-21 (a register holds no status; one command updates every workbook; see the end)

## Context

`excel sync` updates the operator's own workbook in place: they hand Netrune
the file, review a preview, confirm, and copy the result back into the master
they keep elsewhere. For most workbooks that is right. Three are different:
an infrastructure workbook's switch register and AP register, and a Wi-Fi
deployment list. Their structure has not changed in years, the operator
synced them repeatedly (copying the master in, syncing, copying back), and
they wanted to stop handing Netrune the file at all.

They also asked for more than `sync` does:

- clean-up of an AP register full of rows for removed, replaced, or damaged
  APs, duplicates, and number placeholders;
- the APs missing from it;
- new deployments marked on the list, with the day each AP was first
  discovered, which Netrune had no durable record of.

## Decision

- `excel infra learn <file>` copies a workbook's register sheets (recognised
  by their header row: switch register, AP register, deployment list) into
  the profile once. From then on that copy is Netrune's state, kept current
  by `excel infra update` and written as a dated copy and a latest copy next
  to the configuration backups. The weekly workflow runs the update after
  realignment. Re-learning replaces the copy (`--confirm`; the old copy is kept
  in history), for when the operator's master has edits Netrune lacks.
- The update writes only Netrune's own files, so it needs no `--confirm`.
  It still follows the lifecycle's shape:
  - preview with `--dry-run`;
  - keep the previous copy;
  - save atomically;
  - read the result back and verify it;
  - audit as `excel-infra-update`.
- Clean-up removes AP-register rows only on positive grounds:
  - another row for the same AP;
  - a placeholder for an AP number in use;
  - a blank row;
  - an AP of a make whose controllers Netrune polls, which no controller or
    switch has reported.

  Every removed row moves to a Removed APs sheet with its reason. Bridges,
  makes Netrune does not track, and rows a remark marks as planned or spare
  are never removed; not seeing them proves nothing.
- AP rows match by name first, then MAC. A row naming an AP on the network is
  the operator's row for it, and a disagreeing MAC is the cell to check. The
  MAC decides only for a row whose name matches nothing (hardware moved and
  renamed). An AP name pattern (location and AP number) carries an old AP's
  row to its replacement. In the switch register the address decides a
  conflict: the register is one row per address.
- When each AP was first discovered is kept in `ap_first_seen` and never
  moves once recorded. APs Netrune already saw on its baseline day (the day
  it had seen half of them) carry no date rather than a wrong one. On the
  deployment list, an AP name pattern counts only for an AP that arrived
  after the baseline: a planned row reuses the location and number of the AP
  it replaces.
- Shading and the Netrune changes sheet accumulate until the operator says
  they have carried the changes over (`update --fresh`).

## Consequences

- The operator's master and Netrune's copy can drift. Netrune never writes
  the master. Carrying changes over is a copy the operator makes, helped by
  the shading and the dated change list, and re-learning brings colleagues'
  edits back in.
- AP clean-up depends on the controllers' lists being complete. If a
  controller poll is missing or filtered too narrowly, its make is not
  "managed" and nothing of it is removed. Otherwise a narrow filter could
  remove live APs. That is why the Removed APs sheet keeps every removed row
  whole.
- First-discovered days before the operator's records settled reflect when
  Netrune's collection improved rather than installation. The baseline rule
  absorbs only the first bulk sighting.

## Amendment 2026-11-21: a register holds no status; one command for every workbook

The first decision let an update write the state remarks `excel sync` writes:
- `Offline` and `Last seen DATE` on matched rows;
- `Not seen on the network` and `In use (answers ping)` on AP rows Netrune
  does not track.

On 2026-11-15 a weekly run from a laptop that could reach no switch wrote
`Offline` on 164 switch rows and 32 AP rows. The operator's verdict: the
infrastructure workbook is not a status file.

- A register is written with `plan_sheet(state_remarks=False)`:
  - no state remark on a matched row;
  - on a row that names a device, nothing about whether it answers or was
    seen lately (only an accepted `Free to use (old entry)`);
  - no note on an unmatched AP row.

  An empty address still says `Free to use` or what holds it: that is
  allocation, which the register is for. Remarks of the removed kinds that
  earlier updates wrote are cleared.
- The answers of the last probe that could tell are kept in the registry
  (`answering`). A run that cannot probe uses them, so where the laptop is
  never changes a register.
- Health-review answers for a register are kept rather than cleared. With no
  `Allocated, offline` remark written, the answer is the record.
- `excel update` updates every workbook Netrune keeps or wrote in one go: the
  register copies, and every status workbook `excel report` wrote (remembered
  in marker `excel_status_workbooks`, and found from the audit trail for
  reports that predate it). The weekly step `infra` became `excel`, running
  `excel update`. Status workbooks keep their status content; only the
  registers lost it.
