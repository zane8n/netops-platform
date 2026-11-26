"""Netrune's own copy of the operator's register workbooks.

An operator keeps an infrastructure workbook -- a switch register (one row per
management address) and an AP register -- and a Wi-Fi deployment list. Their
structure rarely changes, so rather than being handed the file every time,
Netrune learns those sheets once (`excel infra learn`) and keeps its own copy
in the profile. `excel infra update` brings that copy up to date from the
inventory and writes it next to the configuration backups (a dated copy and a
latest one); the weekly workflow runs it, so a current workbook is always
waiting there.

What an update does, by the role a sheet was learned as:

- switch register: what `excel sync --remarks --free-ips --add-missing` does.
  Matched rows are filled and corrected, an empty address is marked Free to
  use (or In use, when a device holds or answers on it), and switches on the
  network but not on the sheet are appended.
- AP register: each row is matched to an AP by MAC, by name, by AP name
  pattern (location and AP number, so OLD-SQ24-AP164 is the access point that
  replaced it as NEWSQ24AP164), or by address when the AP number agrees.
  Matched rows are filled and corrected like the switch register. Clean-up
  moves a second row for the same AP, a placeholder for an AP number already
  in use, a blank row, and an AP of a controller-managed make that no
  controller or switch has reported to a Removed APs sheet, with the reason.
  APs on the network but not on the sheet are appended, located by their
  uplink switch's row in the switch register.
- deployment list: an AP now on the network has its row marked D (deployed),
  dated the day Netrune first discovered it; an AP first discovered after
  Netrune's records began and not on the list is appended as D.

Every written cell is shaded by confidence as `excel sync` does, and a Netrune
changes sheet lists each change with its date. Both cover a period: everything
since the operator last carried the changes into their own copy, which they
mark with `update --fresh` (learning the workbook again also starts one).
Removed rows go to a Removed APs sheet with the reason, for good. When each AP
was first discovered is kept in `ap_first_seen` and never moves once recorded.
"""

from __future__ import annotations

import datetime as dt
import difflib
import json
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from netops_platform import excel
from netops_platform.identity import ap_name_evidence, name_key, normalize_asset_name, normalize_mac


USAGE = "netrune excel infra <status|learn|update|forget>"
LEARN_USAGE = "netrune excel infra learn <workbook.xlsx> [--sheet NAME|N[,...]] [--confirm]"
UPDATE_USAGE = "netrune excel infra update [--fresh] [--no-probe] [--output-dir DIR] [--dry-run]"
FORGET_USAGE = "netrune excel infra forget <name> --confirm"

ROLE_ORDER = ("switches", "aps", "deployments")
ROLE_LABELS = {"switches": "switch register", "aps": "AP register", "deployments": "deployment list"}
REGISTRY_MARKER = "excel_registers"
BASELINE_MARKER = "ap_first_seen_baseline"
CHANGES_SHEET = "Netrune changes"
REMOVED_SHEET = "Removed APs"
HISTORY_KEPT = 20
DEPLOYED = "D"

# Header text (excel.header_key form) of the columns the device fields of
# excel.detect_layout do not cover.
EXTRA_HEADERS: Dict[str, Set[str]] = {
    "location": {"location", "assignedlocation", "site", "area"},
    "counts": {"counts", "count", "qty", "quantity"},
}
DEPLOYMENT_HEADERS: Dict[str, Set[str]] = {
    "date": {"date", "deployed", "deploymentdate", "dateinstalled", "installed", "installdate", "datedeployed"},
    "name": {"apname", "name", "hostname", "accesspoint", "accesspointname"},
    "placement": {"inoutdoor", "indooroutdoor", "inout", "placement"},
    "location": {"assignedlocation", "location"},
    "status": {"status"},
}
AP_FIELDS = ("hostname", "ip", "manufacturer", "model", "mac")

# A remark saying the row is planned, spare, or stock: it stays even when no
# controller knows the AP.
INTENT_WORDS = re.compile(r"to be|spare|stock|free|repurpos|reserv|can be used|not (?:yet )?install|planned|waiting",
                          re.IGNORECASE)
# Point-to-point radios and bridges: no controller reports them, so not
# seeing one proves nothing.
BRIDGE_NAME = re.compile(r"(?:^|[-_ ])BR(?:\b|$)|BRIDGE|\bPTP\b|\bPTMP\b|WGB", re.IGNORECASE)
PLACEHOLDER_NAME = re.compile(r"^\s*AP[-_ ]?0*(\d{1,5})\s*$", re.IGNORECASE)
# Model numbers of the makes whose controllers list every AP they manage.
MODEL_MAKES = (
    (re.compile(r"^(?:CISCO\s+)?(?:C9\d{3}|CW9\d{3}|AIR-|C91\d\d)", re.IGNORECASE), "cisco"),
    (re.compile(r"^(?:RUCKUS\s+)?[RTHE]?\d{3}[A-Z]?$", re.IGNORECASE), "ruckus"),
)
OUTDOOR_MODEL = re.compile(r"9124|IW\d|9163E|156\d|157\d|^T\d{3}|\bT[3-7]\d{2}|E510|P300|Rocket|ISO\s*STATION|IS-5AC|FORCE",
                           re.IGNORECASE)


# --------------------------------------------------------------------------
# Sheet roles


@dataclass
class RoleSheet:
    role: str
    title: str
    header_row: int
    columns: Dict[str, int]
    layout: Optional[excel.SheetLayout]
    first_row: int
    last_row: int

    def describe(self, ws: Any) -> str:
        from openpyxl.utils import get_column_letter
        mapped = ", ".join(f"{get_column_letter(col)} {str(ws.cell(row=self.header_row, column=col).value or '').strip()}={name}"
                           for name, col in sorted(self.columns.items(), key=lambda item: item[1]))
        return f"{max(0, self.last_row - self.first_row + 1)} row(s); {mapped}"


def _match_headers(ws: Any, row: int, wanted: Mapping[str, Set[str]]) -> Dict[str, int]:
    found: Dict[str, int] = {}
    for col in range(1, (ws.max_column or 0) + 1):
        key = excel.header_key(ws.cell(row=row, column=col).value)
        for name, synonyms in wanted.items():
            if key in synonyms and name not in found:
                found[name] = col
    return found


def _last_row(ws: Any, header_row: int, columns: Sequence[int]) -> int:
    last = header_row
    for row in range(header_row + 1, (ws.max_row or header_row) + 1):
        if any(not excel._blank(ws.cell(row=row, column=col).value) for col in columns):
            last = row
    return last


def detect_role(ws: Any) -> Optional[RoleSheet]:
    """Which register a sheet is, read from its header row alone: a
    deployment list names an AP and a status; an AP register has IP and name
    columns plus a count or make but no serial; a switch register has IP and
    name columns plus a serial or model."""
    for row in range(1, min(10, ws.max_row or 0) + 1):
        columns = _match_headers(ws, row, DEPLOYMENT_HEADERS)
        if {"name", "status"} <= set(columns) and {"date", "placement"} & set(columns):
            last = _last_row(ws, row, [columns[name] for name in ("name", "status", "date") if name in columns])
            return RoleSheet("deployments", ws.title, row, columns, None, row + 1, last)
    layout = excel.detect_layout(ws)
    if layout is None or not {"ip", "hostname"} <= set(layout.columns):
        return None
    extra = _match_headers(ws, layout.header_row, EXTRA_HEADERS)
    columns = {**{name: col for name, col in extra.items() if col not in layout.columns.values()}, **layout.columns}
    if "counts" in extra or ("manufacturer" in layout.columns and "serial" not in layout.columns):
        role = "aps"
    elif {"serial", "model", "mac"} & set(layout.columns):
        role = "switches"
    else:
        return None
    return RoleSheet(role, ws.title, layout.header_row, columns, layout, layout.first_row, layout.last_row)


def pick_sheets(wb: Any, wanted: str = "") -> List[RoleSheet]:
    """The register sheets of a workbook: the named ones, or else the leading
    run of sheets that each read as a register of a role not yet taken (an
    infrastructure workbook's first two, a deployment workbook's first)."""
    picked: List[RoleSheet] = []
    for title in (excel.select_sheets(wb.sheetnames, wanted) if wanted else wb.sheetnames):
        found = detect_role(wb[title])
        if found and found.role not in {item.role for item in picked}:
            picked.append(found)
            continue
        if wanted:
            raise excel.ExcelError(f"Sheet '{title}' does not read as a switch register (IP, hostname, serial/model), an AP "
                                   "register (IP, host name, brand/counts), or a deployment list (AP name, status, date)"
                                   + (", or a second sheet of a role already picked." if found else "."))
        break
    if not picked:
        raise excel.ExcelError("No leading sheet reads as a switch register, AP register, or deployment list. "
                               "Name the sheets with --sheet.")
    return picked


# --------------------------------------------------------------------------
# Netrune's side


def _host(value: Any) -> str:
    return str(value or "").strip()


def _real_name(ap: Mapping[str, Any]) -> str:
    """The AP's name, or a real alias when the controller only knows it by a MAC."""
    from netops_platform.excel_reports import placeholder_name
    names = [_host(ap.get("name"))] + [_host(alias) for alias in ap.get("aliases") or []]
    return next((name for name in names if name and not placeholder_name(name)), names[0])


def ap_inventory(app: Any) -> List[Dict[str, Any]]:
    """Every AP Netrune holds, with the controller's model, serial, and make."""
    from netops_platform.core import GlobalOptions
    from netops_platform.devices import ap_model, is_switch_row
    controller = {str(row["mac"]): row for row in app.state.rows("SELECT * FROM ap_controller_state")}
    aps: List[Dict[str, Any]] = []
    for row in app.inventory_rows("", GlobalOptions(limit=1_000_000)):
        if row.get("kind") != "ap" or is_switch_row(row):
            continue
        ap = dict(row)
        macs = [normalize_mac(mac) for mac in [ap.get("mac"), *(ap.get("macs") or [])] if normalize_mac(mac)]
        polled = next((controller[mac] for mac in macs if mac in controller), None)
        ap["controller"] = str((polled or {}).get("controller") or "")
        ap["model"] = str((polled or {}).get("model") or "") or ap_model(ap.get("platform"), ap.get("model"))
        ap["serial"] = str((polled or {}).get("serial") or ap.get("serial") or "")
        if polled and str(polled.get("status") or "") and not str(ap.get("status") or ""):
            ap["status"] = polled["status"]
        ap["hostname"] = _real_name(ap)
        aps.append(ap)
    return aps


def _ap_keys(ap: Mapping[str, Any]) -> Tuple[List[str], List[str]]:
    macs = sorted({normalize_mac(mac) for mac in [ap.get("mac"), *(ap.get("macs") or [])] if normalize_mac(mac)})
    names = sorted({_host(name).lower() for name in [ap.get("name"), ap.get("hostname"), *(ap.get("aliases") or [])] if _host(name)})
    return macs, names


def _end_of_day(epoch: int) -> int:
    day = dt.datetime.fromtimestamp(epoch).date() + dt.timedelta(days=1)
    return int(dt.datetime.combine(day, dt.time()).timestamp())


def remember_first_seen(app: Any, aps: Sequence[Mapping[str, Any]], *, write: bool,
                        now: Optional[float] = None) -> Tuple[Dict[int, Dict[str, Any]], int]:
    """When each AP was first discovered, kept for good in `ap_first_seen`.

    The first time an AP is recorded, the date is the earliest sighting of any
    of its MACs or names in Netrune's memory; from then on it never moves. APs
    already there when Netrune's records began cannot be dated: the baseline
    is the day by which Netrune had seen half the APs it now knows (the day it
    began tracking them), fixed once in a marker, and an AP first seen by then
    is not `witnessed`.
    """
    now = int(time.time() if now is None else now)
    evidence: Dict[Tuple[str, str], int] = {}
    for sql in ("SELECT identity_kind AS kind, identity_value AS value, MIN(first_seen) AS seen FROM inventory_identity_state "
                "WHERE entity_type='ap' AND identity_kind IN ('mac','name') AND first_seen>0 GROUP BY 1,2",
                "SELECT identity_kind AS kind, identity_value AS value, MIN(created_at) AS seen FROM inventory_history "
                "WHERE entity_type='ap' AND identity_kind IN ('mac','name') GROUP BY 1,2"):
        for row in app.state.rows(sql):
            key = (str(row["kind"]), str(row["value"]).strip().lower())
            evidence[key] = min(evidence.get(key, int(row["seen"])), int(row["seen"]))

    def earliest(ap: Mapping[str, Any]) -> Optional[int]:
        macs, names = _ap_keys(ap)
        found = [evidence[("mac", mac)] for mac in macs if ("mac", mac) in evidence]
        found += [evidence[("name", name)] for name in names if ("name", name) in evidence]
        return min(found) if found else None

    baseline = int(app.state.get_marker(BASELINE_MARKER) or 0)
    if not baseline:
        sightings = sorted(seen for seen in (earliest(ap) for ap in aps) if seen)
        baseline = _end_of_day(sightings[(len(sightings) - 1) // 2]) if sightings else now
        if write:
            app.state.set_marker(BASELINE_MARKER, str(baseline))
    stored = {str(row["ap_key"]): row for row in app.state.rows("SELECT * FROM ap_first_seen")}
    result: Dict[int, Dict[str, Any]] = {}
    writes: List[Tuple[Any, ...]] = []
    for position, ap in enumerate(aps):
        macs, names = _ap_keys(ap)
        keys = [f"mac:{mac}" for mac in macs] + [f"name:{name_key(name)}" for name in names if name_key(name)]
        if not keys:
            continue
        record = next((stored[key] for key in keys if key in stored), None)
        first = int(record["first_seen"]) if record else (earliest(ap) or now)
        key = str(record["ap_key"]) if record else keys[0]
        witnessed = first > baseline
        result[position] = {"first_seen": first, "witnessed": witnessed, "recorded": bool(record)}
        writes.append((key, _host(ap.get("hostname")), macs[0] if macs else "", str(ap.get("serial") or ""),
                       str(ap.get("ip") or ""), str(ap.get("model") or ""), first, int(witnessed),
                       int(record["recorded_at"]) if record else now, now))
        stored[key] = {"ap_key": key, "first_seen": first, "recorded_at": int(record["recorded_at"]) if record else now}
    if write and writes:
        app.state.execute_many(
            "INSERT INTO ap_first_seen(ap_key,name,mac,serial,ip,model,first_seen,witnessed,recorded_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ap_key) DO UPDATE SET name=excluded.name,mac=excluded.mac,"
            "serial=excluded.serial,ip=excluded.ip,model=excluded.model,updated_at=excluded.updated_at", writes)
    return result, baseline


def _make(text: Any, model: Any = "") -> str:
    """ruckus/cisco/... from a Brand cell or, failing that, a model number."""
    words = re.sub(r"[^a-z]", " ", str(text or "").lower()).split()
    if words:
        return words[0]
    for pattern, make in MODEL_MAKES:
        if pattern.search(_host(model)):
            return make
    return ""


# --------------------------------------------------------------------------
# AP register


@dataclass
class ApRow:
    row: int
    name: str
    ip: str
    mac: str
    model: str
    brand: str
    remark: Any
    location: Any
    counts: Any

    @property
    def make(self) -> str:
        return _make(self.brand, self.model)

    @property
    def number(self) -> str:
        return ap_name_evidence(self.name)["ap_number"]

    def filled(self) -> int:
        return sum(1 for value in (self.name, self.ip, self.mac, self.model, self.brand, self.remark, self.location)
                   if not excel._blank(value))


def _ap_rows(ws: Any, sheet: RoleSheet) -> List[ApRow]:
    def cell(row: int, name: str) -> Any:
        return ws.cell(row=row, column=sheet.columns[name]).value if name in sheet.columns else None
    rows = []
    for row in range(sheet.first_row, sheet.last_row + 1):
        rows.append(ApRow(row, _host(cell(row, "hostname")), excel.ip_key(cell(row, "ip")), normalize_mac(cell(row, "mac")),
                          _host(cell(row, "model")), _host(cell(row, "manufacturer")), cell(row, "remarks"),
                          cell(row, "location"), cell(row, "counts")))
    return rows


def _near(left: str, right: str) -> bool:
    from netops_platform.ap_merge import near_mac
    return near_mac(left, right)


def _similar(left: str, right: str) -> float:
    a, b = normalize_asset_name(left), normalize_asset_name(right)
    return difflib.SequenceMatcher(None, a, b).ratio() if a and b else 0.0


@dataclass
class ApDecisions:
    matches: Dict[int, Tuple[int, str]]
    removed: Dict[int, str]
    notes: Dict[int, str]
    merges: List[Tuple[int, str, Any, int]]  # (keeper row, field, value, from row)


def match_ap_rows(rows: Sequence[ApRow], aps: Sequence[Mapping[str, Any]], *, managed: Set[str],
                  replies: Optional[Mapping[str, str]], last_seen: Mapping[str, int], records_began: str = "") -> ApDecisions:
    """Decide what every AP register row is, before anything is written.

    Matches are tried in order -- the exact name (the operator's row for that
    AP), the MAC or one a step or two away (for a row whose name matches
    nothing), the AP name pattern (location and AP number), the address when
    the AP number agrees or the names are alike, then the AP number with a
    similar location among APs no row claimed yet. Then clean-up: of several
    rows for one AP the most telling is kept; placeholders, blank rows, and
    APs of a make a polled controller lists (`managed`) that nothing has
    reported are removed. Bridges, unknown makes, and rows a remark marks as
    planned or spare are kept: Netrune does not see those, so it cannot say
    they are gone.
    """
    by_mac: Dict[str, Set[int]] = {}
    by_name: Dict[str, Set[int]] = {}
    by_signature: Dict[str, Set[int]] = {}
    by_ip: Dict[str, Set[int]] = {}
    numbers: Dict[str, Set[int]] = {}
    for position, ap in enumerate(aps):
        macs, names = _ap_keys(ap)
        for mac in macs:
            by_mac.setdefault(mac, set()).add(position)
        for name in names:
            by_name.setdefault(name_key(name), set()).add(position)
            evidence = ap_name_evidence(name)
            if evidence["signature"]:
                by_signature.setdefault(evidence["signature"], set()).add(position)
        for address in [ap.get("ip"), *(ap.get("addresses") or [])]:
            if excel.ip_key(address):
                by_ip.setdefault(excel.ip_key(address), set()).add(position)
        number = ap_name_evidence(ap.get("hostname"))["ap_number"]
        if number:
            numbers.setdefault(number, set()).add(position)

    def one(found: Set[int], claimed: Set[int]) -> Optional[int]:
        if len(found) == 1:
            return next(iter(found))
        fresh = found - claimed
        return next(iter(fresh)) if len(fresh) == 1 else None

    matches: Dict[int, Tuple[int, str]] = {}
    claimed: Set[int] = set()
    # The name first: a row naming an AP on the network is the operator's row
    # for it, and a MAC disagreeing with it is the cell to check (it is
    # rewritten, at weak confidence). The MAC decides only for a row whose
    # name matches nothing -- hardware moved and renamed since.
    for row in rows:
        if row.name and not PLACEHOLDER_NAME.match(row.name):
            hit = one(by_name.get(name_key(row.name), set()), claimed)
            if hit is not None:
                matches[row.row] = (hit, "hostname")
                claimed.add(hit)
    for row in rows:
        if row.row not in matches and row.mac:
            found = by_mac.get(row.mac) or {position for mac, positions in by_mac.items() if _near(row.mac, mac) for position in positions}
            hit = one(found, claimed)
            if hit is not None:
                matches[row.row] = (hit, "mac")
                claimed.add(hit)
    for row in rows:
        signature = ap_name_evidence(row.name)["signature"] if row.name else ""
        if row.row not in matches and signature:
            hit = one(by_signature.get(signature, set()), claimed)
            if hit is not None:
                matches[row.row] = (hit, "AP name pattern")
                claimed.add(hit)
    for row in rows:
        if row.row in matches or not row.ip or not row.name or PLACEHOLDER_NAME.match(row.name):
            continue
        hit = one(by_ip.get(row.ip, set()), claimed)
        if hit is None:
            continue
        ap = aps[hit]
        same_number = row.number and row.number == ap_name_evidence(ap.get("hostname"))["ap_number"]
        if same_number or _similar(row.name, ap.get("hostname")) >= 0.85:
            matches[row.row] = (hit, "ip")
            claimed.add(hit)
    for row in rows:
        if row.row in matches or not row.number or not row.name or PLACEHOLDER_NAME.match(row.name):
            continue
        location = ap_name_evidence(row.name)["location_key"]
        candidates = [position for position in numbers.get(row.number, set()) - claimed
                      if (not row.make or _make(aps[position].get("manufacturer")) in {row.make, ""})
                      and difflib.SequenceMatcher(None, location, ap_name_evidence(aps[position].get("hostname"))["location_key"]).ratio() >= 0.6]
        if len(candidates) == 1:
            matches[row.row] = (candidates[0], "AP name pattern")
            claimed.add(candidates[0])

    removed: Dict[int, str] = {}
    notes: Dict[int, str] = {}
    merges: List[Tuple[int, str, Any, int]] = []
    owners: Dict[int, List[ApRow]] = {}
    for row in rows:
        if row.row in matches:
            owners.setdefault(matches[row.row][0], []).append(row)
    for position, owned in owners.items():
        if len(owned) < 2:
            continue
        ap = aps[position]
        keeper = max(owned, key=lambda item: (matches[item.row][1] == "hostname", matches[item.row][1] == "mac",
                                             item.ip == excel.ip_key(ap.get("ip")), item.filled(), -item.row))
        for row in owned:
            if row is keeper:
                continue
            label = _host(ap.get("hostname"))
            if matches[row.row][1] in {"AP name pattern", "ip"} and matches[keeper.row][1] in {"hostname", "mac"}:
                removed[row.row] = f"Replaced: row {keeper.row}'s {label} has the same location and AP number"
            else:
                removed[row.row] = f"Duplicate of row {keeper.row} (both are {label})"
            matches.pop(row.row)
            for name, value in (("remarks", row.remark), ("location", row.location)):
                if not excel._blank(value):
                    merges.append((keeper.row, name, value, row.row))

    known_numbers = set(numbers)
    kept_rows: Dict[str, int] = {}  # AP number -> first named row kept for it (filled below)

    def owner_of(number: str) -> str:
        positions = numbers.get(number) or set()
        if positions:
            return _host(aps[sorted(positions)[0]].get("hostname"))
        return f"row {kept_rows[number]}" if number in kept_rows else "another row"

    # Named rows nothing matched first, then the placeholders: whether an AP
    # number is taken depends on which named rows stay.
    for row in rows:
        if row.row in matches or row.row in removed:
            continue
        intent = bool(INTENT_WORDS.search(str(row.remark or "")))
        if not row.name and not row.mac:
            removed[row.row] = "Blank row" + (f" (only the address {row.ip})" if row.ip else "")
            continue
        if PLACEHOLDER_NAME.match(row.name or "") and not row.mac:
            continue
        if not row.ip and not row.mac and not row.model and not row.brand:
            if row.number and row.number in known_numbers:
                removed[row.row] = f"Name only, and AP number {row.number} belongs to {owner_of(row.number)}"
            elif not intent:
                notes[row.row] = "Not seen on the network"
            continue
        if intent:
            continue
        answered = bool(row.ip and replies and replies.get(row.ip))
        holder = sorted(by_ip.get(row.ip, set())) if row.ip else []
        if row.make in managed and not BRIDGE_NAME.search(row.name) and not (answered and not holder):
            reason = "No controller or switch has reported it"
            seen = last_seen.get(name_key(row.name)) or (last_seen.get(row.mac) if row.mac else 0)
            if seen:
                reason += f"; last seen {dt.datetime.fromtimestamp(seen).strftime('%Y-%m-%d')}"
            elif records_began:
                reason += f" since Netrune began tracking APs ({records_began})"
            if holder:
                reason += f"; its address is now {_host(aps[holder[0]].get('hostname'))}'s"
            removed[row.row] = reason
            continue
        notes[row.row] = "In use (answers ping)" if answered and not holder else "Not seen on the network"
    for row in rows:
        if row.row not in matches and row.row not in removed and row.number and not PLACEHOLDER_NAME.match(row.name):
            kept_rows.setdefault(row.number, row.row)
    placeholders_kept: Set[str] = set()
    for row in rows:
        placeholder = PLACEHOLDER_NAME.match(row.name or "")
        if row.row in matches or row.row in removed or not placeholder or row.mac:
            continue
        number = str(int(placeholder.group(1)))
        remark = str(row.remark or "")
        planned = bool(INTENT_WORDS.search(remark)) and "free" not in remark.lower()
        if planned:
            placeholders_kept.add(number)  # spoken for by the operator's own remark
        elif number in known_numbers or number in kept_rows:
            removed[row.row] = f"Placeholder for AP number {number}, which {owner_of(number)} uses"
        elif number in placeholders_kept:
            removed[row.row] = f"Placeholder for AP number {number}, listed again above"
        else:
            placeholders_kept.add(number)
            notes[row.row] = "Free to use"
    return ApDecisions(matches, removed, notes, merges)


def _remove_rows(ws: Any, rows: Sequence[int]) -> Dict[int, int]:
    """Delete rows (highest first) and say where every remaining row went."""
    gone = sorted(set(rows))
    for row in reversed(gone):
        ws.delete_rows(row)
    mapping: Dict[int, int] = {}
    shift = 0
    for row in range(1, (ws.max_row or 0) + len(gone) + 1):
        if shift < len(gone) and gone[shift] == row:
            shift += 1
            continue
        mapping[row] = row - shift
    return mapping


def _majority(values: Sequence[str], fallback: str) -> str:
    counts: Dict[str, int] = {}
    for value in values:
        if value:
            counts[value] = counts.get(value, 0) + 1
    return max(counts, key=lambda value: (counts[value], value)) if counts else fallback


@dataclass
class SheetResult:
    role: str
    plan: excel.SheetPlan
    removed: List[Dict[str, Any]]
    summary: Dict[str, Any]


def _scope(ws: Any, column: int, first: int, last: int) -> Set[str]:
    """The /16 networks a sheet's addresses live in: devices elsewhere (another
    site the controllers also see) are not added to it."""
    found = set()
    for row in range(first, last + 1):
        ip = excel.ip_key(ws.cell(row=row, column=column).value)
        if ip:
            found.add(".".join(ip.split(".")[:2]))
    return found


def _in_scope(ip: Any, scope: Set[str]) -> bool:
    ip = excel.ip_key(ip)
    return bool(ip) and (not scope or ".".join(ip.split(".")[:2]) in scope)


def plan_aps(ws: Any, sheet: RoleSheet, aps: List[Dict[str, Any]], *, managed: Set[str], replies: Optional[Mapping[str, str]],
             last_seen: Mapping[str, int], switch_locations: Mapping[str, str], now: float,
             records_began: str = "") -> SheetResult:
    rows = _ap_rows(ws, sheet)
    decisions = match_ap_rows(rows, aps, managed=managed, replies=replies, last_seen=last_seen, records_began=records_began)
    # An AP whose make Netrune does not know (a radio seen only by LLDP)
    # takes its row's Brand, so its MAC is written the way that make's are.
    by_row = {row.row: row for row in rows}
    for number, (position, _) in decisions.matches.items():
        if not _make(aps[position].get("manufacturer")) and by_row[number].brand:
            aps[position]["manufacturer"] = by_row[number].brand
    headers = {col: _host(ws.cell(row=sheet.header_row, column=col).value) for col in range(1, (ws.max_column or 0) + 1)}
    width = max([col for col, text in headers.items() if text] or [len(sheet.columns)])
    # The sheet's own spelling of each make, and MAC notation per make.
    by_make: Dict[str, List[str]] = {}
    macs_by_make: Dict[str, List[Any]] = {}
    for row in rows:
        if row.brand:
            by_make.setdefault(row.make, []).append(row.brand)
        if row.mac and "mac" in sheet.columns:
            macs_by_make.setdefault(row.make, []).append(ws.cell(row=row.row, column=sheet.columns["mac"]).value)
    for ap in aps:
        make = _make(ap.get("manufacturer"))
        if make in by_make:
            ap["manufacturer"] = _majority(by_make[make], ap.get("manufacturer") or "")
    styles = {make: excel.mac_style(samples) for make, samples in macs_by_make.items()}

    def mac_format_for(device: Mapping[str, Any]) -> Optional[Tuple[str, bool]]:
        return styles.get(_make(device.get("manufacturer")))

    # Clean-up first: carry a removed duplicate's remark and location onto
    # the row kept, then take the removed rows out.
    pre_changes: List[excel.CellChange] = []
    for keeper, name, value, source in decisions.merges:
        column = sheet.columns.get(name)
        if not column:
            continue
        cell = ws.cell(row=keeper, column=column)
        parts = [part for part in excel._remark_parts(cell.value)]
        if any(_host(value).lower() == part.lower() for part in parts) or _host(value).lower() == _host(cell.value).lower():
            continue
        new = "; ".join(parts + [_host(value)]) if parts else _host(value)
        pre_changes.append(excel.CellChange(sheet.title, keeper, column, headers.get(column, name), name, cell.value, new,
                                            "", "", "fill" if excel._blank(cell.value) else "update", "fair",
                                            f"kept from duplicate row {source}"))
        cell.value = new
    removed_rows = []
    for row in rows:
        if row.row in decisions.removed:
            removed_rows.append({"row": row.row, "name": row.name, "ip": row.ip, "reason": decisions.removed[row.row],
                                 "values": [ws.cell(row=row.row, column=col).value for col in range(1, width + 1)]})
    mapping = _remove_rows(ws, [item["row"] for item in removed_rows]) if removed_rows else {}
    move = (lambda row: mapping.get(row, row)) if mapping else (lambda row: row)
    for change in pre_changes:
        change.row = move(change.row)

    layout = excel.detect_layout(ws)
    if layout is None:
        raise excel.ExcelError(f"Sheet '{sheet.title}' lost its header row during clean-up.")
    row_match = {move(row): match for row, match in decisions.matches.items()}
    # A register says nothing about reachability: only a free AP number is
    # noted, and an earlier Not seen / In use (answers ping) is cleared.
    extra_notes = {move(row): [(note, "certain", "AP register clean-up") if note == "Free to use"
                               else ("", "certain", "a register holds no status")]
                   for row, note in decisions.notes.items()}
    index = excel.DeviceIndex.build(aps)
    scope = _scope(ws, layout.columns["ip"], layout.first_row, layout.last_row) if "ip" in layout.columns else set()

    def addable(device: Mapping[str, Any]) -> bool:
        from netops_platform.excel_reports import placeholder_name
        return (str(device.get("status") or "").upper() == "ONLINE" and _in_scope(device.get("ip"), scope)
                and not placeholder_name(device.get("hostname")))

    plan = excel.plan_sheet(ws, layout, index, fields=AP_FIELDS, refresh=("ip", "mac"), add_missing=True,
                            add_filter=addable, mac_format_for=mac_format_for, remarks=True, row_match=row_match,
                            extra_notes=extra_notes, remark_changes=False, state_remarks=False, now=now)
    # Changes to the same cell fold into one, keeping the sheet's original value.
    planned = {(change.row, change.column): change for change in plan.changes}
    for change in pre_changes:
        later = planned.get((change.row, change.column))
        if later is not None:
            later.old = change.old
        else:
            plan.changes.append(change)
    # Counts: one per device row; new rows located by their uplink switch.
    written = {(change.row, change.column) for change in plan.changes}
    counts_column = layout.columns.get("counts") or sheet.columns.get("counts")
    location_column = sheet.columns.get("location")
    counted = {row for row in row_match} | {move(row) for row, note in decisions.notes.items() if note != "Free to use"}
    if counts_column:
        for row in sorted(counted):
            cell = ws.cell(row=row, column=counts_column)
            if excel._blank(cell.value) and (row, counts_column) not in written:
                plan.changes.append(excel.CellChange(sheet.title, row, counts_column, headers.get(counts_column, "Counts"),
                                                     "counts", None, 1, "", "", "fill", "certain", "one AP per row"))
    for addition in plan.additions:
        device = aps[addition["position"]]
        if counts_column:
            plan.changes.append(excel.CellChange(sheet.title, addition["row"], counts_column, headers.get(counts_column, "Counts"),
                                                 "counts", None, 1, "not in sheet", addition["device"], "add", "strong",
                                                 "new row from inventory"))
        place = switch_locations.get(excel.ip_key(device.get("switch_ip"))) or switch_locations.get(name_key(device.get("switch_name")))
        if location_column and place:
            plan.changes.append(excel.CellChange(sheet.title, addition["row"], location_column,
                                                 headers.get(location_column, "Location"), "location", None, place,
                                                 "not in sheet", addition["device"], "add", "fair",
                                                 f"location of its switch {_host(device.get('switch_name'))}"))
    summary = {
        "rows": len(rows), "matched": len(decisions.matches), "removed": len(removed_rows), "added": len(plan.additions),
        "not_seen": sum(1 for note in decisions.notes.values() if note == "Not seen on the network"),
        "free_numbers": sum(1 for note in decisions.notes.values() if note == "Free to use"),
        "matched_by": {how: sum(1 for _, by in decisions.matches.values() if by == how)
                       for how in ("mac", "hostname", "AP name pattern", "ip")},
    }
    # Every AP row's location, for the deployment list.
    locations: Dict[int, str] = {}
    if location_column:
        for row, (position, _) in row_match.items():
            value = _host(ws.cell(row=row, column=location_column).value)
            if value:
                locations[position] = value
        for change in plan.changes:
            if change.kind == "add" and change.field == "location":
                position = next((item["position"] for item in plan.additions if item["row"] == change.row), None)
                if position is not None:
                    locations[position] = change.new
    summary["_locations"] = locations
    return SheetResult("aps", plan, removed_rows, summary)


# --------------------------------------------------------------------------
# Switch register


def plan_switches(app: Any, ws: Any, sheet: RoleSheet, index: excel.DeviceIndex, opts: Any, *,
                  replies: Optional[Dict[str, str]], answers: Mapping[str, Any], now: float) -> SheetResult:
    from netops_platform import excel_cli
    layout = sheet.layout
    assert layout is not None
    findings, _ = excel_cli._free_ip_findings(app, [(ws, layout)], index, opts, {}, answers=dict(answers), replies=replies)
    scope = _scope(ws, layout.columns["ip"], layout.first_row, layout.last_row)
    # The register is one row per management address, so where a row's keys
    # disagree the address says which switch the row is; what it then
    # rewrites is shaded doubtful, to be checked.
    plan = excel.plan_sheet(
        ws, layout, index, fields=excel.DEFAULT_FIELDS, add_missing=True, remarks=True, prefer="ip",
        add_filter=lambda device: str(device.get("status") or "").upper() == "ONLINE" and _in_scope(device.get("ip"), scope),
        ip_findings=findings.get(layout.title, {}), remark_changes=False, state_remarks=False, now=now,
        row_prefer={int(row): choice for row, choice in ((answers.get(layout.title) or {}).get("prefer") or {}).items()})
    states: Dict[str, int] = {}
    for check in plan.ip_checks:
        states[check["state"]] = states.get(check["state"], 0) + 1
    summary = {"rows": layout.last_row - layout.first_row + 1, "matched": plan.matched_rows, "added": len(plan.additions),
               "removed": 0, "addresses": states, "conflicts": len(plan.conflicts)}
    return SheetResult("switches", plan, [], summary)


def switch_locations(ws: Any, sheet: RoleSheet) -> Dict[str, str]:
    """Each switch's Location, by address and by name, for locating its APs."""
    places: Dict[str, str] = {}
    column = sheet.columns.get("location")
    if not column:
        return places
    for row in range(sheet.first_row, sheet.last_row + 1):
        place = _host(ws.cell(row=row, column=column).value)
        if not place or "unused" in place.lower():
            continue
        for key in (excel.ip_key(ws.cell(row=row, column=sheet.columns["ip"]).value),
                    name_key(ws.cell(row=row, column=sheet.columns["hostname"]).value)):
            if key:
                places.setdefault(key, place)
    return places


# --------------------------------------------------------------------------
# Deployment list


def placement(model: Any, indoor: str = "Indoor", outdoor: str = "Outdoor") -> str:
    text = _host(model)
    if not text:
        return ""
    return outdoor if OUTDOOR_MODEL.search(text) else indoor


def plan_deployments(ws: Any, sheet: RoleSheet, aps: Sequence[Mapping[str, Any]], first_seen: Mapping[int, Mapping[str, Any]], *,
                     ap_locations: Mapping[int, str], switch_places: Mapping[str, str], now: float) -> SheetResult:
    """Mark the list's APs that are on the network D, dated the day Netrune
    first discovered them, and append new APs that are not on it.

    A row is an AP by its exact name, else by AP name pattern. Only an AP that
    is online counts as deployed; a date is written only where the cell is
    empty and Netrune saw the AP arrive (not one already there when its
    records began). An AP is new when it was first discovered after that.
    """
    from netops_platform.excel_reports import placeholder_name
    columns = sheet.columns
    headers = {col: _host(ws.cell(row=sheet.header_row, column=col).value) for col in columns.values()}
    layout = excel.SheetLayout(sheet.title, sheet.header_row, dict(columns), headers, sheet.first_row, sheet.last_row)
    plan = excel.SheetPlan(layout)
    by_name: Dict[str, Set[int]] = {}
    by_signature: Dict[str, Set[int]] = {}
    for position, ap in enumerate(aps):
        for name in _ap_keys(ap)[1]:
            by_name.setdefault(name_key(name), set()).add(position)
            signature = ap_name_evidence(name)["signature"]
            if signature:
                by_signature.setdefault(signature, set()).add(position)
    status_values = [_host(ws.cell(row=row, column=columns["status"]).value) for row in range(sheet.first_row, sheet.last_row + 1)]
    deployed_word = _majority([value for value in status_values if value.upper() == DEPLOYED], DEPLOYED)
    places = [_host(ws.cell(row=row, column=columns["placement"]).value) for row in range(sheet.first_row, sheet.last_row + 1)] \
        if "placement" in columns else []
    indoor = _majority([value for value in places if value.lower() == "indoor"], "Indoor")
    outdoor = _majority([value for value in places if value.lower() == "outdoor"], "Outdoor")

    def online(ap: Mapping[str, Any]) -> bool:
        return str(ap.get("status") or "").upper() == "ONLINE"

    def day(position: int) -> Optional[dt.datetime]:
        seen = first_seen.get(position) or {}
        if not seen.get("witnessed"):
            return None
        return dt.datetime.combine(dt.datetime.fromtimestamp(int(seen["first_seen"])).date(), dt.time())

    def change(row: int, name: str, old: Any, new: Any, by: str, device: str, kind: str, confidence: str, why: str) -> None:
        column = columns[name]
        plan.changes.append(excel.CellChange(sheet.title, row, column, headers.get(column, name), name, old, new, by, device,
                                             kind, confidence, why))

    # Rows per AP. A planned row usually reuses the location and AP number
    # of the AP it replaces, so the name pattern only counts for an AP that
    # arrived since Netrune's records began: the old AP still being online
    # says nothing about its replacement.
    rows_of: Dict[int, List[Tuple[int, str]]] = {}
    for row in range(sheet.first_row, sheet.last_row + 1):
        name = _host(ws.cell(row=row, column=columns["name"]).value)
        if not name:
            continue
        found = by_name.get(name_key(name), set())
        by = "hostname"
        if len(found) != 1:
            signature = ap_name_evidence(name)["signature"]
            found = {position for position in (by_signature.get(signature, set()) if signature else set())
                     if (first_seen.get(position) or {}).get("witnessed")}
            by = "AP name pattern"
        if len(found) == 1:
            rows_of.setdefault(next(iter(found)), []).append((row, by))
    listed: Set[int] = set(rows_of)
    marked = dated = 0
    also: List[Dict[str, Any]] = []
    for position, found_rows in sorted(rows_of.items(), key=lambda item: item[1][0][0]):
        ap = aps[position]
        label = _host(ap.get("hostname"))
        also += [{"row": row, "name": label} for row, _ in found_rows[1:]]
        if not online(ap):
            continue
        done = [(row, by) for row, by in found_rows if _host(ws.cell(row=row, column=columns["status"]).value).upper() == DEPLOYED]
        row, by = done[0] if done else found_rows[0]
        status = ws.cell(row=row, column=columns["status"])
        if not done:
            change(row, "status", status.value, deployed_word, by, label, "update" if _host(status.value) else "fill",
                   "strong" if by == "hostname" else "fair", f"{label} is on the network")
            marked += 1
        # Only a row this update marks deployed is dated: a row the operator
        # already marked D keeps the date they gave it, or none.
        when = day(position)
        if not done and "date" in columns and when and excel._blank(ws.cell(row=row, column=columns["date"]).value):
            change(row, "date", None, when, by, label, "fill", "fair", "first discovered by Netrune")
            dated += 1
    new = [position for position, ap in enumerate(aps)
           if position not in listed and online(ap) and (first_seen.get(position) or {}).get("witnessed")
           and not placeholder_name(ap.get("hostname"))]
    new.sort(key=lambda position: (int(first_seen[position]["first_seen"]), _host(aps[position].get("hostname"))))
    next_row = sheet.last_row + 1
    for position in new:
        ap = aps[position]
        label = _host(ap.get("hostname"))
        plan.additions.append({"row": next_row, "device": label, "position": position})
        values = {
            "date": day(position), "name": label,
            "placement": placement(ap.get("model"), indoor, outdoor),
            "location": ap_locations.get(position) or switch_places.get(excel.ip_key(ap.get("switch_ip")))
            or switch_places.get(name_key(ap.get("switch_name"))) or "",
            "status": deployed_word,
        }
        for name, value in values.items():
            if name in columns and value not in (None, ""):
                why = {"date": "first discovered by Netrune", "placement": f"from its model {ap.get('model')}",
                       "location": "from the AP register or its switch"}.get(name, "new deployment found on the network")
                change(next_row, name, None, value, "not in sheet", label, "add",
                       "fair" if name in {"placement", "location"} else "strong", why)
        next_row += 1
    summary = {"rows": sheet.last_row - sheet.first_row + 1, "marked_deployed": marked, "dated": dated,
               "added": len(new), "listed_twice": also,
               "not_new": sum(1 for position, ap in enumerate(aps) if position not in listed and online(ap)
                              and not (first_seen.get(position) or {}).get("witnessed"))}
    return SheetResult("deployments", plan, [], summary)


def _extend_validation(ws: Any, sheet: RoleSheet, rows: Sequence[int]) -> None:
    """New list rows get the status dropdown the rows above them have."""
    from openpyxl.utils import get_column_letter
    if not rows or "status" not in sheet.columns:
        return
    letter = get_column_letter(sheet.columns["status"])
    best = None
    for validation in ws.data_validations.dataValidation:
        reach = [cell_range.max_row for cell_range in validation.sqref.ranges
                 if cell_range.min_col <= sheet.columns["status"] <= cell_range.max_col]
        if reach and (best is None or max(reach) > best[0]):
            best = (max(reach), validation)
    if best:
        best[1].sqref.add(f"{letter}{min(rows)}:{letter}{max(rows)}")


# --------------------------------------------------------------------------
# Workbook mechanics


def _date_format(ws: Any, sheet: RoleSheet, plan: excel.SheetPlan) -> None:
    """Dates Netrune writes look like the dates already in the column."""
    column = sheet.columns.get("date")
    if not column:
        return
    formats = [ws.cell(row=row, column=column).number_format for row in range(sheet.first_row, sheet.last_row + 1)
               if isinstance(ws.cell(row=row, column=column).value, (dt.datetime, dt.date))
               and (row, column) not in {(change.row, change.column) for change in plan.changes}]
    chosen = _majority(formats, "yyyy-mm-dd")
    for change in plan.changes:
        if change.column == column and isinstance(change.new, (dt.datetime, dt.date)):
            ws.cell(row=change.row, column=column).number_format = chosen



def clear_shading(ws: Any, first_row: int, last_row: int) -> int:
    """Take the previous update's confidence shading off the data rows."""
    from openpyxl.styles import PatternFill
    palette = {color.upper() for color in excel.CONFIDENCE_FILLS.values()}
    cleared = 0
    for row in ws.iter_rows(min_row=first_row, max_row=max(first_row, last_row)):
        for cell in row:
            fill = cell.fill
            rgb = getattr(getattr(fill, "fgColor", None), "rgb", None)
            if getattr(fill, "fill_type", None) == "solid" and isinstance(rgb, str) and rgb[-6:].upper() in palette:
                cell.fill = PatternFill(fill_type=None)
                cleared += 1
    return cleared


def _plain(value: Any) -> Any:
    from openpyxl.cell.rich_text import CellRichText
    return str(value) if isinstance(value, CellRichText) else value


def _write_changes_sheet(wb: Any, results: Sequence[SheetResult], sheets: Mapping[str, RoleSheet], stamp: str,
                         since: str, *, fresh: bool) -> int:
    """List this update's changes under the earlier ones of the period, so
    the sheet (like the shading) covers everything since the operator last
    carried the changes into their own copy."""
    from openpyxl.styles import Font, PatternFill
    if fresh and CHANGES_SHEET in wb.sheetnames:
        del wb[CHANGES_SHEET]
    if CHANGES_SHEET not in wb.sheetnames:
        ws = wb.create_sheet(CHANGES_SHEET)
        ws.append([])
        ws.append([])
        ws.append(["Date", "Sheet", "Cell", "Device", "Column", "Was", "Now", "Confidence", "Why"])
        for cell in ws[3]:
            cell.font = Font(bold=True)
        ws.freeze_panes = "A4"
        for letter, width in zip("ABCDEFGHI", (11, 26, 10, 34, 16, 40, 34, 11, 46)):
            ws.column_dimensions[letter].width = width
    ws = wb[CHANGES_SHEET]
    ws["A1"] = (f"Every cell Netrune wrote since {since}, shaded on its sheet the same way (rows taken out are on "
                f"'{REMOVED_SHEET}'). Find each device in your own copy by its name or address. Once carried over, "
                "start afresh with: netrune excel infra update --fresh")
    ws["A1"].font = Font(italic=True)
    fills = {level: PatternFill(start_color=color, end_color=color, fill_type="solid") for level, color in excel.CONFIDENCE_FILLS.items()}
    count = 0
    for result in results:
        sheet = sheets[result.role]
        name_column = sheet.columns.get("hostname") or sheet.columns.get("name")
        ip_column = sheet.columns.get("ip")
        for item in result.removed:
            ws.append([stamp, result.plan.layout.title, f"row {item['row']}", item["name"] or item["ip"], "(row taken out)",
                       " | ".join(excel._display(_plain(value)) for value in item["values"] if not excel._blank(value)), "", "",
                       item["reason"]])
            count += 1
        for change in sorted(result.plan.changes, key=lambda change: (change.row, change.column)):
            if change.kind == "header":
                continue
            data = change.as_dict()
            device = data["device"] or next((excel._display(_plain(wb[sheet.title].cell(row=change.row, column=column).value))
                                             for column in (name_column, ip_column) if column
                                             and not excel._blank(wb[sheet.title].cell(row=change.row, column=column).value)), "")
            ws.append([stamp, data["sheet"], data["cell"], device, data["column"], data["old"], data["new"], data["confidence"],
                       data["why"]])
            ws.cell(row=ws.max_row, column=7).fill = fills[change.confidence]
            count += 1
    ws.auto_filter.ref = f"A3:I{max(3, ws.max_row)}"
    return count


def _append_removed(wb: Any, title: str, removed: Sequence[Mapping[str, Any]], headers: Sequence[str], stamp: str) -> None:
    from openpyxl.styles import Font
    if not removed:
        return
    if REMOVED_SHEET not in wb.sheetnames:
        ws = wb.create_sheet(REMOVED_SHEET)
        ws.append(["Removed on", "From sheet", "Reason", *headers])
        for cell in ws[1]:
            cell.font = Font(bold=True)
        ws.freeze_panes = "A2"
        for letter, width in zip("ABCDEFGHIJK", (12, 26, 50, 30, 16, 16, 18, 10, 8, 40, 20)):
            ws.column_dimensions[letter].width = width
    ws = wb[REMOVED_SHEET]
    for item in removed:
        ws.append([stamp, title, item["reason"], *[_plain(value) for value in item["values"]]])


def _atomic_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".netrune-", suffix=destination.suffix, dir=str(destination.parent))
    os.close(handle)
    try:
        shutil.copyfile(source, temporary)
        os.chmod(temporary, source.stat().st_mode & 0o777)
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# --------------------------------------------------------------------------
# Netrune's registry of learned workbooks


def _registry(app: Any) -> Dict[str, Any]:
    try:
        value = json.loads(app.state.get_marker(REGISTRY_MARKER) or "{}")
    except (TypeError, ValueError):
        value = {}
    if not isinstance(value, dict):
        value = {}
    value.setdefault("registers", {})
    return value


def _save_registry(app: Any, registry: Mapping[str, Any]) -> None:
    app.state.set_marker(REGISTRY_MARKER, json.dumps(registry, sort_keys=True))


def registers_dir(app: Any) -> Path:
    return app.paths.data_dir / "registers"


def is_register(app: Any, workbook: Any) -> bool:
    """Is this one of the workbooks Netrune keeps (rather than the operator's file)?"""
    path = str(Path(str(workbook)).resolve())
    return any(str(Path(entry.get("file", "")).resolve()) == path for entry in _registry(app)["registers"].values())


def output_root(app: Any, override: str = "") -> Path:
    """Where updated copies go: next to the configuration backups."""
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return app.effective_backup_dir()


def _keep_history(app: Any, name: str, master: Path) -> Optional[Path]:
    if not master.exists():
        return None
    folder = registers_dir(app) / "history"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{name}-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}{master.suffix}"
    shutil.copy2(master, target)
    older = sorted(folder.glob(f"{glob_escape(name)}-*{master.suffix}"))
    for stale in older[:-HISTORY_KEPT]:
        stale.unlink(missing_ok=True)
    return target


def glob_escape(text: str) -> str:
    return re.sub(r"([\[\]*?])", r"[\1]", text)


def _safe_name(stem: str) -> str:
    # "Name (1)" is a browser's second download of "Name", not another workbook.
    name = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", re.sub(r"\s*\(\d+\)$", "", stem)).strip(" .")
    return name or "register"


# --------------------------------------------------------------------------
# Commands


def _parse(rest: Sequence[str], values: Set[str] = frozenset(), flags: Set[str] = frozenset()) -> Tuple[List[str], Dict[str, Any]]:
    positional: List[str] = []
    options: Dict[str, Any] = {}
    index = 0
    while index < len(rest):
        item = rest[index]
        key, has_value, inline = item.partition("=") if item.startswith("--") else (item, "", "")
        if key in values:
            if not has_value and index + 1 >= len(rest):
                raise excel.ExcelError(f"{key} needs a value.")
            options[key] = inline if has_value else rest[index + 1]
            index += 1 if has_value else 2
            continue
        if item in flags:
            options[item] = True
        elif item.startswith("--"):
            raise excel.ExcelError(f"Unknown option: {item}")
        else:
            positional.append(item)
        index += 1
    return positional, options


def _when(epoch: Any) -> str:
    try:
        seconds = int(epoch or 0)
    except (TypeError, ValueError):
        return ""
    return dt.datetime.fromtimestamp(seconds).strftime("%Y-%m-%d %H:%M") if seconds > 0 else ""


def _began(baseline: int) -> str:
    """The day Netrune's AP records began (the baseline is that day's end)."""
    return dt.datetime.fromtimestamp(baseline - 1).strftime("%Y-%m-%d") if baseline > 0 else ""


def _status(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import SUCCESS
    _parse(rest)
    registry = _registry(app)
    rows = []
    for name, entry in sorted(registry["registers"].items()):
        rows.append({"name": name, "sheets": ", ".join(f"{item['title']} ({ROLE_LABELS[item['role']]})" for item in entry["sheets"]),
                     "learned": _when(entry.get("learned_at")), "updated": _when(entry.get("updated_at")) or "never",
                     "latest_copy": (entry.get("outputs") or [""])[-1], "file": entry.get("file", ""), "source": entry.get("source", "")})
    remembered = (app.state.one("SELECT COUNT(*) AS n, SUM(witnessed) AS w FROM ap_first_seen") or {})
    baseline = int(app.state.get_marker(BASELINE_MARKER) or 0)
    payload = {"ok": True, "registers": rows, "directory": str(registers_dir(app)), "output_root": str(output_root(app)),
               "first_seen": {"aps": int(remembered.get("n") or 0), "witnessed": int(remembered.get("w") or 0),
                              "records_began": _began(baseline)}}
    if not rows:
        text = ("Netrune keeps no register workbooks yet. Learn yours once, e.g.\n"
                "  netrune excel infra learn ~/infrastructure.xlsx\n"
                "  netrune excel infra learn ~/wifi-deployment.xlsx\n"
                "then `netrune excel infra update` keeps Netrune's copy current and writes it to "
                f"{output_root(app)}.")
    else:
        text = "\n".join([f"Register workbooks Netrune keeps (in {registers_dir(app)}):",
                          app.render_table(rows, ["name", "sheets", "learned", "updated", "latest_copy"]),
                          f"Updated copies go to {output_root(app)} (a dated folder and a latest copy)."])
    if payload["first_seen"]["aps"]:
        text += (f"\nFirst-discovered dates remembered for {payload['first_seen']['aps']} AP(s); "
                 f"{payload['first_seen']['witnessed']} arrived after Netrune's records began on "
                 f"{payload['first_seen']['records_began']} (those earlier carry no date).")
    app.emit(payload, opts, text)
    return SUCCESS


def _learn(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import CONFIRM_REQUIRED, SUCCESS
    positional, options = _parse(rest, values={"--sheet"})
    if len(positional) != 1:
        raise excel.ExcelError("Give exactly one workbook to learn (learn each workbook on its own).")
    source = Path(os.path.expanduser(positional[0])).resolve()
    wb = excel.load_workbook(source)
    picked = pick_sheets(wb, str(options.get("--sheet") or ""))
    name = _safe_name(source.stem)
    registry = _registry(app)
    held = {item["role"]: other for other, entry in registry["registers"].items() if other != name for item in entry["sheets"]}
    clash = [f"{ROLE_LABELS[sheet.role]} (from '{held[sheet.role]}')" for sheet in picked if sheet.role in held]
    if clash:
        raise excel.ExcelError(f"Netrune already keeps a {', '.join(clash)}. Forget that one first: "
                               f"netrune excel infra forget '{next(held[s.role] for s in picked if s.role in held)}' --confirm")
    master = registers_dir(app) / f"{name}{source.suffix.lower()}"
    lines = [f"{source.name}:"] + [f"  '{sheet.title}' -> {ROLE_LABELS[sheet.role]}: {sheet.describe(wb[sheet.title])}" for sheet in picked]
    left_out = [title for title in wb.sheetnames if title not in {sheet.title for sheet in picked}]
    replacing = name in registry["registers"]
    payload = {"ok": True, "name": name, "source": str(source), "file": str(master), "replacing": replacing,
               "sheets": [{"title": sheet.title, "role": sheet.role, "rows": sheet.last_row - sheet.first_row + 1,
                           "columns": sheet.columns} for sheet in picked], "left_out": left_out}
    if replacing and not opts.confirm:
        app.emit({**payload, "ok": False, "requires_confirm": True}, opts, "\n".join(lines + [
            f"Netrune already keeps '{name}' (learned {_when(registry['registers'][name].get('learned_at'))}). Re-learning replaces "
            "its copy, and every update Netrune made to it, with this file. Re-run with --confirm to do that (the current "
            "copy is kept in its history)."]))
        return CONFIRM_REQUIRED
    if opts.dry_run:
        app.emit({**payload, "dry_run": True}, opts, "\n".join(lines + [f"Would keep these sheets as {master}; nothing written."]))
        return SUCCESS
    previous = _keep_history(app, name, master) if master.exists() else None
    for title in left_out:
        del wb[title]
    # The copy starts a period of its own: shading an earlier `excel sync`
    # left is not this period's.
    cleared = sum(clear_shading(wb[sheet.title], sheet.first_row, sheet.last_row) for sheet in picked)
    wb.active = 0
    from netops_platform.excel_cli import _atomic_save
    _atomic_save(wb, master)
    excel.load_workbook(master)
    registry["registers"][name] = {
        "file": str(master), "source": str(source), "learned_at": int(time.time()), "updated_at": 0, "outputs": [],
        "period_start": int(time.time()),
        "sheets": [{"title": sheet.title, "role": sheet.role} for sheet in picked],
    }
    _save_registry(app, registry)
    app.state.record_audit_event("excel", "excel-infra-learn", target=str(master), result="success",
                                 detail={**payload, "previous": str(previous or "")})
    lines.append(f"Netrune keeps its own copy of {'this sheet' if len(picked) == 1 else 'these sheets'} at {master}"
                 + (f"; the other {len(left_out)} sheet(s) were left out." if left_out else "."))
    if cleared:
        lines.append(f"The confidence shading of an earlier sync was taken off {cleared} cell(s), so updates start clean.")
    if previous:
        lines.append(f"The copy it replaced is kept at {previous}.")
    lines.append("You no longer need to hand Netrune the file: `netrune excel infra update` brings its copy up to date "
                 f"and writes it to {output_root(app)}. Preview first with --dry-run.")
    app.emit(payload, opts, "\n".join(lines))
    return SUCCESS


def _forget(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import CONFIRM_REQUIRED, SUCCESS
    positional, _ = _parse(rest)
    if len(positional) != 1:
        raise excel.ExcelError(f"Name the workbook to forget: {FORGET_USAGE}")
    registry = _registry(app)
    name = positional[0]
    if name not in registry["registers"]:
        raise excel.ExcelError(f"Netrune keeps no workbook called '{name}'. Kept: {', '.join(sorted(registry['registers'])) or 'none'}.")
    master = Path(registry["registers"][name]["file"])
    if not opts.confirm:
        app.emit({"ok": False, "requires_confirm": True, "name": name}, opts,
                 f"Forgetting '{name}' stops Netrune updating it; its copy moves to the history folder. Re-run with --confirm.")
        return CONFIRM_REQUIRED
    kept = _keep_history(app, name, master)
    master.unlink(missing_ok=True)
    registry["registers"].pop(name)
    _save_registry(app, registry)
    app.state.record_audit_event("excel", "excel-infra-forget", target=str(master), result="success", detail={"kept": str(kept or "")})
    app.emit({"ok": True, "name": name, "kept": str(kept or "")}, opts,
             f"Forgot '{name}'." + (f" Its last copy is kept at {kept}." if kept else ""))
    return SUCCESS


def _probe(app: Any, addresses: Sequence[str], opts: Any, enabled: bool) -> Tuple[Optional[Dict[str, str]], str]:
    """What answers on each address, or None when the probe cannot tell
    (--no-probe, a path that fakes replies, or nothing answering at all, as
    off the site network): then the last check that could tell is used."""
    from netops_platform import excel_cli
    if not enabled:
        return None, "Addresses were not pinged (--no-probe): free addresses are judged from Netrune's records alone."
    try:
        replies, note = excel_cli.probe_addresses(addresses, opts)
    except excel.ExcelError as exc:
        return None, f"Addresses were not pinged: {exc}"
    if len(replies) >= 5 and not any(replies.values()):
        return None, f"None of the {len(replies)} addresses checked answered (off the site network?)."
    return replies, note


UPDATE_VALUES = {"--output-dir"}
UPDATE_FLAGS = {"--no-probe", "--fresh"}


def _update(app: Any, rest: List[str], opts: Any) -> int:
    _, options = _parse(rest, values=UPDATE_VALUES, flags=UPDATE_FLAGS)
    payload, text, code = update_registers(app, options, opts)
    app.emit(payload, opts, text)
    return code


def update_registers(app: Any, options: Mapping[str, Any], opts: Any) -> Tuple[Dict[str, Any], str, int]:
    """Bring every register copy up to date; (payload, text, exit code),
    nothing emitted, so `excel update` can report it beside the rest."""
    from netops_platform import excel_cli
    from netops_platform.core import INTERNAL, SUCCESS
    fresh = bool(options.get("--fresh"))
    registry = _registry(app)
    if not registry["registers"]:
        return ({"ok": True, "updated": [], "learned": 0},
                "Netrune keeps no register workbooks yet, so there is nothing to update. "
                "Learn yours once with: netrune excel infra learn <workbook.xlsx>", SUCCESS)
    now = time.time()
    stamp = dt.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
    loaded = []
    for name, entry in sorted(registry["registers"].items()):
        master = Path(entry["file"])
        wb = excel.load_workbook(master)
        sheets: Dict[str, RoleSheet] = {}
        for item in entry["sheets"]:
            if item["title"] not in wb.sheetnames:
                raise excel.ExcelError(f"Netrune's copy of '{name}' has lost its sheet '{item['title']}'. Learn the workbook again.")
            found = detect_role(wb[item["title"]])
            if not found or found.role != item["role"]:
                raise excel.ExcelError(f"Sheet '{item['title']}' of '{name}' no longer reads as a {ROLE_LABELS[item['role']]}. "
                                       "Learn the workbook again.")
            sheets[item["role"]] = found
        loaded.append((name, entry, master, wb, sheets))
    # Shading marks everything since the operator last carried the changes
    # over; --fresh (said once they have) starts a new period.
    cleared = 0
    if fresh:
        for _, _, _, wb, sheets in loaded:
            for sheet in sheets.values():
                cleared += clear_shading(wb[sheet.title], sheet.first_row, sheet.last_row)
    switch_index = excel.DeviceIndex.build(excel_cli._devices(app))
    aps = ap_inventory(app)
    first_seen, baseline = remember_first_seen(app, aps, write=not opts.dry_run, now=now)
    managed = {_make(ap.get("manufacturer")) for ap in aps if ap.get("controller")} - {""}
    last_seen = {}
    for row in app.state.rows("SELECT identity_kind AS kind, identity_value AS value, MAX(last_seen) AS seen "
                              "FROM inventory_identity_state WHERE entity_type='ap' AND identity_kind IN ('name','mac') GROUP BY 1,2"):
        key = name_key(row["value"]) if row["kind"] == "name" else normalize_mac(row["value"])
        if key and row["seen"]:
            last_seen[key] = max(last_seen.get(key, 0), int(row["seen"]))
    # One probe of every address whose use the sheets cannot settle.
    addresses: List[str] = []
    ap_held = {excel.ip_key(address) for ap in aps for address in [ap.get("ip"), *(ap.get("addresses") or [])] if excel.ip_key(address)}
    for _, _, _, wb, sheets in loaded:
        if "switches" in sheets:
            sheet = sheets["switches"]
            addresses += excel_cli.free_ip_candidates(app, [(wb[sheet.title], sheet.layout)], switch_index)
        if "aps" in sheets:
            sheet = sheets["aps"]
            addresses += [row.ip for row in _ap_rows(wb[sheet.title], sheet) if row.ip and row.ip not in ap_held]
    replies, probe_note = _probe(app, addresses, opts, not options.get("--no-probe"))
    # Where the laptop is must not change the registers: when this run could
    # not tell, the last check that could stands in for it.
    if replies is None and registry.get("answering") is not None:
        replies = dict(registry["answering"])
        probe_note = (probe_note + " " if probe_note else "") + (
            f"The answers of the last check that could tell ({_when(registry.get('answered_at'))}) were used.")
    elif replies is None:
        probe_note = (probe_note + " " if probe_note else "") + "Free addresses were judged from Netrune's records alone."
    else:
        registry["answering"] = {ip: reply for ip, reply in sorted(replies.items()) if reply}
        registry["answered_at"] = int(now)
    places: Dict[str, str] = {}
    for _, _, _, wb, sheets in loaded:
        if "switches" in sheets:
            places.update(switch_locations(wb[sheets["switches"].title], sheets["switches"]))
    results: Dict[str, List[SheetResult]] = {}
    ap_locations: Dict[int, str] = {}
    for role in ROLE_ORDER:
        for name, _, master, wb, sheets in loaded:
            if role not in sheets:
                continue
            sheet = sheets[role]
            ws = wb[sheet.title]
            if role == "switches":
                answers = excel_cli.review_answers(app, master)
                result = plan_switches(app, ws, sheet, switch_index, opts, replies=replies or {}, answers=answers, now=now)
            elif role == "aps":
                result = plan_aps(ws, sheet, aps, managed=managed, replies=replies, last_seen=last_seen,
                                  switch_locations=places, now=now, records_began=_began(baseline))
                ap_locations.update(result.summary.pop("_locations", {}))
            else:
                result = plan_deployments(ws, sheet, aps, first_seen, ap_locations=ap_locations, switch_places=places, now=now)
            results.setdefault(name, []).append(result)
    payload, text = _report(app, loaded, results, opts, cleared=cleared, probe_note=probe_note, baseline=baseline)
    if opts.dry_run:
        return {**payload, "dry_run": True}, text + "\n\nNothing written (--dry-run).", SUCCESS
    root = output_root(app, str(options.get("--output-dir") or ""))
    outputs: List[Dict[str, Any]] = []
    problems: List[str] = []
    for name, entry, master, wb, sheets in loaded:
        own = results.get(name, [])
        lock = excel.excel_lock_file(master)
        for result in own:
            if result.removed:
                ws = wb[sheets[result.role].title]
                width = max(len(item["values"]) for item in result.removed)
                headers = [_host(ws.cell(row=sheets[result.role].header_row, column=col).value) for col in range(1, width + 1)]
                _append_removed(wb, ws.title, result.removed, headers, stamp)
        excel.apply_plans(wb, [result.plan for result in own], shade=True)
        for result in own:
            sheet = sheets[result.role]
            ws = wb[sheet.title]
            if result.role == "deployments":
                _extend_validation(ws, sheet, [item["row"] for item in result.plan.additions])
                _date_format(ws, sheet, result.plan)
            last = max([result.plan.layout.last_row] + [item["row"] for item in result.plan.additions])
            if ws.auto_filter.ref and re.match(rf"^[A-Z]+{sheet.header_row}:", ws.auto_filter.ref):
                ws.auto_filter.ref = re.sub(r"\d+$", str(last), ws.auto_filter.ref)
        if fresh or not entry.get("period_start"):
            entry["period_start"] = int(now)
        _write_changes_sheet(wb, own, sheets, stamp, dt.datetime.fromtimestamp(entry["period_start"]).strftime("%Y-%m-%d"),
                             fresh=fresh)
        previous = _keep_history(app, name, master)
        excel_cli._atomic_save(wb, master)
        problems += excel.verify_saved(master, [result.plan for result in own])
        written = []
        for destination in (root / stamp / master.name, root / master.name):
            try:
                _atomic_copy(master, destination)
                written.append(str(destination))
            except OSError as exc:
                problems.append(f"Could not write {destination}: {exc} (is it open in Excel?)")
        if any(result.role == "switches" for result in own):
            # The answers stay: a register writes no "Allocated, offline", so
            # the answer itself is what remembers the decision.
            excel_cli._record_pending(app, master, [result.plan for result in own if result.role == "switches"])
        entry["updated_at"] = int(now)
        entry["outputs"] = written
        outputs.append({"name": name, "file": str(master), "previous": str(previous or ""), "copies": written,
                        "lock_file": str(lock or "")})
    _save_registry(app, registry)
    app.state.record_audit_event("excel", "excel-infra-update", target=str(root), result="success" if not problems else "verify-failed",
                                 detail={"outputs": outputs, "summary": payload["summary"], "verify_problems": problems[:20]})
    lines = [text, ""]
    for item in outputs:
        lines.append(f"Wrote {item['copies'][0] if item['copies'] else item['file']}"
                     + (f" (latest copy: {item['copies'][1]})" if len(item["copies"]) > 1 else ""))
    lines.append("To carry it into your own copy: replace those sheets with these (right-click the tab > Move or Copy), "
                 f"or copy the shaded cells; '{CHANGES_SHEET}' lists every change and '{REMOVED_SHEET}' every row taken out.")
    lines.append("Read back and verified." if not problems else "Problems:\n  " + "\n  ".join(problems[:20]))
    return ({**payload, "ok": not problems, "outputs": outputs, "verify_problems": problems[:20]}, "\n".join(lines),
            SUCCESS if not problems else INTERNAL)


def _report(app: Any, loaded: Sequence[Any], results: Mapping[str, Sequence[SheetResult]], opts: Any, *,
            cleared: int, probe_note: str, baseline: int) -> Tuple[Dict[str, Any], str]:
    limit = max(1, int(getattr(opts, "limit", 100) or 100))
    summary = []
    details: Dict[str, Any] = {}
    parts: List[str] = []
    for name, _, _, _, _ in loaded:
        for result in results.get(name, []):
            changes = [change for change in result.plan.changes if change.kind != "header"]
            summary.append({"workbook": name, "sheet": result.plan.layout.title, "role": ROLE_LABELS[result.role],
                            "changed_cells": len([change for change in changes if change.kind != "add"]),
                            "new_rows": len(result.plan.additions), "removed_rows": len(result.removed),
                            **{level: len([change for change in changes if change.confidence == level])
                               for level in reversed(excel.CONFIDENCE_LEVELS)}})
            details.setdefault(name, {})[result.plan.layout.title] = {
                "role": result.role, "summary": {key: value for key, value in result.summary.items() if not key.startswith("_")},
                "changes": [change.as_dict() for change in changes], "removed": [
                    {key: value for key, value in item.items() if key != "values"} for item in result.removed],
                "additions": result.plan.additions, "unmatched": result.plan.unmatched, "ip_checks": result.plan.ip_checks,
                "conflicts": result.plan.conflicts,
            }
    parts.append("Netrune's register workbooks against the inventory:")
    parts.append(app.render_table(summary, ["workbook", "sheet", "role", "changed_cells", "new_rows", "removed_rows"]))
    for name, sheets in details.items():
        for title, item in sheets.items():
            info = item["summary"]
            if item["role"] == "switches":
                states = info.get("addresses") or {}
                free = [check for check in item["ip_checks"] if check["state"] == "free"]
                parts.append(f"\n'{title}': {info['matched']} row(s) matched a switch, {info['added']} switch(es) added. "
                             f"Addresses: {states.get('free', 0)} free to use, {states.get('in_use', 0)} in use by something "
                             f"not on the sheet, {states.get('unconfirmed', 0)} named but silent (asked in `health review`), "
                             f"{states.get('reserved', 0)} reserved by a remark.")
                if free:
                    parts.append("  Free to use: " + ", ".join(check["ip"] for check in sorted(
                        free, key=lambda check: tuple(int(part) for part in check["ip"].split("."))))[:600])
            elif item["role"] == "aps":
                matched = info["matched_by"]
                parts.append(f"\n'{title}': {info['matched']} row(s) matched an AP (by MAC {matched['mac']}, name {matched['hostname']}, "
                             f"AP name pattern {matched['AP name pattern']}, address {matched['ip']}); {info['added']} AP(s) on the "
                             f"network added; {info['removed']} row(s) taken out; {info['not_seen']} kept but not seen on the "
                             f"network (bridges, other makes, planned); {info['free_numbers']} AP number(s) free to use.")
                if item["removed"]:
                    parts.append(app.render_table(item["removed"][:limit], ["row", "name", "ip", "reason"]))
            else:
                parts.append(f"\n'{title}': {info['marked_deployed']} row(s) marked {DEPLOYED}, {info['dated']} dated, "
                             f"{info['added']} new deployment(s) added. {info['not_new']} AP(s) on the network are not on the "
                             f"list but were there before Netrune's records began ({_began(baseline)}), so they are not "
                             "new deployments and were not added.")
                if item["additions"]:
                    parts.append("  Added: " + ", ".join(addition["device"] for addition in item["additions"])[:600])
    changes = [change for sheets in details.values() for item in sheets.values() for change in item["changes"]]
    if changes:
        ordered = sorted(changes, key=lambda change: excel.CONFIDENCE_LEVELS.index(change["confidence"]))
        parts += ["", f"Cell changes ({len(changes)}, least certain first" + (f"; first {limit} shown" if len(changes) > limit else "") + ")",
                  app.render_table(ordered[:limit], ["sheet", "cell", "column", "old", "new", "kind", "confidence", "why"])]
    if cleared:
        parts.append(f"\n--fresh: the shading of earlier updates was cleared from {cleared} cell(s); the copy shows only these changes.")
    else:
        parts.append("\nShading and the 'Netrune changes' sheet keep every change since the period began; once you have carried "
                     "them into your own copy, start a new period with: netrune excel infra update --fresh")
    if probe_note:
        parts.append(probe_note)
    payload = {"ok": True, "summary": summary, "details": details, "cleared_shading": cleared, "probe_note": probe_note,
               "records_began": _began(baseline)}
    return payload, "\n".join(parts)


def dispatch(app: Any, args: List[str], opts: Any) -> int:
    from netops_platform.core import VALIDATION
    verb = args[0] if args else "status"
    rest = args[1:]
    handlers: Dict[str, Tuple[Callable[[Any, List[str], Any], int], str]] = {
        "status": (_status, USAGE), "learn": (_learn, LEARN_USAGE), "update": (_update, UPDATE_USAGE),
        "forget": (_forget, FORGET_USAGE),
    }
    if verb not in handlers:
        return app.usage_error("excel", "infra", opts, f"Unknown excel infra action: {verb}", USAGE, VALIDATION)
    handler, usage = handlers[verb]
    try:
        return handler(app, rest, opts)
    except excel.ExcelError as exc:
        return app.usage_error("excel", "infra", opts, str(exc), usage, VALIDATION)
