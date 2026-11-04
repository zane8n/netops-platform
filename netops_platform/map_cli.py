"""The declared half of the topology domain: the operator's network map.

`topology` is one picture of the network from two sources. Discovery
(`topology scan`, `topology stp`) says what the switches report; the map
(this module, over netmap.py) says what the operator declares. The verbs
here (`show`, `check`, `update`, `import`, `init`, `edit`, `export`, `file`)
are reached through `topology` (topology_cli.cmd_topology); `netrune map
...` is a kept alias for them.

netmap.py holds the format, importers, correlation, and edit planning, with
no database access. This module gathers the evidence from SQLite (inventory,
LLDP/CDP, spanning tree, the identity engine's replacement candidates) and
owns the guarded preview/backup/apply/verify/audit lifecycle (ADR 0005)
around every write to the map file.
"""

from __future__ import annotations

import datetime as dt
import difflib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from netops_platform import netmap

USAGE = "netrune topology <show|check|update|import|init|edit|export|file|scan|stp|changes|links|timeline|tree>"
SHOW_USAGE = "netrune topology show [device] [--file PATH]"
CHECK_USAGE = "netrune topology check [device] [--file PATH] [--retire-after DAYS] [--all]"
UPDATE_USAGE = ("netrune topology update [--add-new] [--attachments] [--overwrite] [--no-retire] [--retire-after DAYS] "
                "(--dry-run | --confirm)")
IMPORT_USAGE = ("netrune topology import <file.txt|.csv|.xlsx|.drawio|.vsdx> [--sheet NAME] [--overwrite] [--replace] "
                "(--dry-run | --confirm)")
INIT_USAGE = "netrune topology init [--from-network] [--attachments] [--confirm]"
EXPORT_USAGE = "netrune topology export <file.csv|.txt|.drawio> [--confirm]"

VALUE_OPTIONS = {"--file", "--sheet", "--format", "--retire-after"}
FLAG_OPTIONS = {"--add-new", "--attachments", "--overwrite", "--replace", "--from-network", "--no-retire"}
STALE_STP_SECONDS = 30 * 86400
# `netrune map <verb>` (the domain's first name) -> `netrune topology <verb>`.
MAP_ALIAS = {"path": "file", "map": "show"}


def map_path(app: Any) -> Path:
    return Path(app.paths.config_dir) / "network-map.txt"


def _parse(rest: Sequence[str]) -> Tuple[List[str], Dict[str, Any]]:
    positional: List[str] = []
    options: Dict[str, Any] = {}
    index = 0
    while index < len(rest):
        item = rest[index]
        key, has_value, inline = item.partition("=") if item.startswith("--") else (item, "", "")
        if key in VALUE_OPTIONS:
            if has_value:
                options[key] = inline
                index += 1
                continue
            if index + 1 >= len(rest):
                raise netmap.MapError(f"{key} needs a value.")
            options[key] = rest[index + 1]
            index += 2
            continue
        if item in FLAG_OPTIONS:
            options[item] = True
            index += 1
            continue
        if item.startswith("--"):
            raise netmap.MapError(f"Unknown topology option: {item}")
        positional.append(item)
        index += 1
    return positional, options


def _load(app: Any, options: Dict[str, Any]) -> Tuple[Optional[netmap.NetMap], Path]:
    path = Path(os.path.expanduser(options["--file"])).resolve() if options.get("--file") else map_path(app)
    if not path.is_file():
        if options.get("--file"):
            raise netmap.MapError(f"{path} does not exist.")
        return None, path
    return netmap.read_any(path, sheet=str(options.get("--sheet") or "")), path


def _no_map_text(path: Path) -> str:
    return (f"No network map yet ({path}).\n"
            "Start one of these ways:\n"
            "  netrune topology init --from-network --dry-run   draft it from what Netrune already discovered\n"
            "  netrune topology import ~/my-map.vsdx --dry-run  bring in a Visio, draw.io, Excel/CSV, or text map\n"
            "  netrune topology init                            an empty template to type into (netrune topology edit)")


def _retire_after(app: Any, options: Dict[str, Any]) -> int:
    raw = options.get("--retire-after") or app.config.public.get("topology_retire_after_days") or netmap.RETIRE_AFTER_DAYS
    try:
        days = int(str(raw).rstrip("d"))
    except (TypeError, ValueError):
        raise netmap.MapError(f"--retire-after takes a number of days, not {raw!r}.")
    if not 1 <= days <= 3650:
        raise netmap.MapError("--retire-after takes 1 to 3650 days.")
    return days


# --------------------------------------------------------------------------
# Evidence


def evidence(app: Any) -> Tuple[netmap.Inventory, List[netmap.Seen], Dict[str, Any]]:
    from netops_platform.core import GlobalOptions
    inventory = netmap.Inventory(app.inventory_rows("", GlobalOptions(limit=1_000_000)))
    current = app.state.rows("SELECT local_ip,local_name,local_port,remote_name,remote_port,remote_ip FROM neighbors")
    history: List[Dict[str, Any]] = []
    stp: List[Dict[str, Any]] = []
    latest = 0
    for row in app.state.rows("SELECT rel_type,switch_ip,switch_name,switch_port,object_id,status,last_seen,attrs_json "
                              "FROM relationships_current WHERE rel_type IN ('neighbor_link','stp_link')"):
        try:
            attrs = json.loads(row.get("attrs_json") or "{}")
        except json.JSONDecodeError:
            attrs = {}
        item = {"local_ip": row.get("switch_ip"), "local_name": row.get("switch_name"), "local_port": row.get("switch_port"),
                "remote_name": attrs.get("remote_name") or "", "remote_ip": attrs.get("remote_ip") or row.get("object_id") or "",
                "remote_port": attrs.get("remote_port") or "", "last_seen": int(row.get("last_seen") or 0)}
        if row["rel_type"] == "neighbor_link":
            history.append(item)
            if row.get("status") == "active":
                latest = max(latest, item["last_seen"])
        elif row.get("status") == "active" and item["last_seen"] >= time.time() - STALE_STP_SECONDS:
            stp.append(item)
    seen = netmap.build_seen(inventory, current, history, stp)
    about = {"current_links": len(current), "topology_as_of": latest,
             "switches_with_current_data": len({item.a for item in seen if item.current})}
    return inventory, seen, about


def replacements(app: Any) -> List[Dict[str, Any]]:
    """The identity engine's pending replacement candidates (ADR 0007/0008),
    at or above the confidence floor the attention queue uses."""
    try:
        floor = int(app._continuity_config()["confidence_floor"])
    except Exception:
        floor = 55
    rows = app.state.rows("SELECT subject_id,object_id,confidence FROM relationships_current "
                          "WHERE rel_type='identity_swap_candidate' AND status='active' AND confidence>=?", (floor,))
    return [{"old": row["subject_id"], "new": row["object_id"], "confidence": row["confidence"]} for row in rows]


def last_up(app: Any) -> Dict[str, int]:
    """When each device or AP last answered, from the health state: its last
    ONLINE sighting, which a run from off the site network cannot move."""
    return {str(row["entity_id"]): int(row.get("last_seen") or row.get("outage_started_at") or 0)
            for row in app.state.rows("SELECT entity_id,last_seen,outage_started_at FROM health_state WHERE entity_type IN ('device','ap')")
            if row.get("last_seen") or row.get("outage_started_at")}


def run_check(app: Any, current: netmap.NetMap, options: Dict[str, Any],
              context: Optional[Tuple[netmap.Inventory, List[netmap.Seen], Dict[str, Any]]] = None
              ) -> Tuple[netmap.CheckResult, Dict[str, Any], int, Tuple[Any, Any, Any]]:
    context = context or evidence(app)
    inventory, seen, about = context
    days = _retire_after(app, options)
    result = netmap.check(current, inventory, seen, replacements=replacements(app), retire_after_days=days, last_up=last_up(app))
    return result, about, days, context


def _as_of(about: Dict[str, Any]) -> str:
    when = about.get("topology_as_of")
    stamp = dt.datetime.fromtimestamp(when).strftime("%Y-%m-%d %H:%M") if when else "never"
    note = (f"topology: {about['current_links']} LLDP/CDP link(s) from {about['switches_with_current_data']} switch(es), last scan {stamp}")
    if not about.get("current_links"):
        note += " -- run 'netrune topology scan' on the site network for current evidence"
    return note


# --------------------------------------------------------------------------
# Guarded writes


def _write(app: Any, path: Path, text: str, action: str, detail: Dict[str, Any]) -> Dict[str, Any]:
    """Back up, write atomically, read back, audit."""
    backup = ""
    if path.exists():
        folder = Path(app.paths.data_dir) / "map-backups"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / f"{path.stem}-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}{path.suffix}"
        shutil.copy2(path, target)
        backup = str(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".netrune-", suffix=path.suffix, dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        # The map names the organisation's devices and rooms: private, like
        # the rest of the profile.
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    written = path.read_text(encoding="utf-8")
    problems = [] if written == text else ["the file read back differs from what was written"]
    if path.suffix.lower() in {".txt", ".map", ""} and not problems:
        problems = [problem for problem in netmap.parse_map(written).problems if "already described" not in problem][:5]
    app.state.record_audit_event("topology", action, target=str(path), result="success" if not problems else "verify-failed",
                                 detail={**detail, "backup": backup, "verify_problems": problems})
    return {"backup": backup, "verify_problems": problems}


def _diff(before: str, after: str, path: Path) -> str:
    lines = list(difflib.unified_diff(before.splitlines(), after.splitlines(), f"{path.name} (now)", f"{path.name} (after)", lineterm="", n=1))
    return "\n".join(lines)


def _preview_or_apply(app: Any, opts: Any, path: Path, before: str, after: str, action: str,
                      changes: List[Dict[str, str]], summary: str) -> int:
    from netops_platform.core import CONFIRM_REQUIRED, INTERNAL, SUCCESS
    payload: Dict[str, Any] = {"ok": True, "path": str(path), "changes": changes, "summary": summary}
    if before == after:
        app.emit({**payload, "applied": 0}, opts, f"{summary}\nThe map already has all of it; nothing to change.")
        return SUCCESS
    if not opts.confirm:
        diff = _diff(before, after, path)
        payload.update({"requires_confirm": True, "diff": diff})
        typed = sys.argv[1:]
        command = (shlex.join(["netrune", *typed]) if typed[:1] in (["topology"], ["map"])
                   else f"netrune topology {action.removeprefix('topology-')}").replace(" --dry-run", "")
        app.emit(payload, opts, "\n".join([summary, "", diff, "",
                                           f"Nothing written. Re-run with --confirm to apply {len(changes)} change(s) to {path}"
                                           + ("; the current map is backed up first." if before else ".")
                                           + f"\n  {command} --confirm"]))
        return SUCCESS if opts.dry_run else CONFIRM_REQUIRED
    result = _write(app, path, after, action, {"changes": changes[:200], "summary": summary})
    payload.update({"applied": len(changes), **result, "ok": not result["verify_problems"]})
    lines = [summary, f"Wrote {len(changes)} change(s) to {path}."]
    if result["backup"]:
        lines.append(f"Previous map backed up to {result['backup']}.")
    lines.append("Read back and verified." if not result["verify_problems"] else "Verification found: " + "; ".join(result["verify_problems"]))
    app.emit(payload, opts, "\n".join(lines))
    return SUCCESS if not result["verify_problems"] else INTERNAL


# --------------------------------------------------------------------------
# Verbs


HEADINGS = {
    "RETIRE": "RETIRE  offline past the limit: the update takes these off the map",
    "REPLACED": "REPLACED  another device took its place",
    "RENAMED": "RENAMED  the same device under a new name",
    "MOVED": "MOVED  the network shows it somewhere else: the update moves it on the map",
    "OFFLINE": "OFFLINE",
    "INFO": "INFO  on the network next to mapped devices, not on the map",
    "NOT ON MAP": "NOT ON MAP  links between two mapped devices that the map lacks",
}


def _check(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import PARTIAL, SUCCESS
    positional, options = _parse(rest)
    current, path = _load(app, options)
    if current is None:
        app.emit({"ok": True, "path": str(path), "configured": False, "summary": "no network map yet"}, opts, _no_map_text(path))
        return SUCCESS
    result, about, days, _ = run_check(app, current, options)
    findings = result.findings
    if positional:
        wanted = netmap.name_key(positional[0])
        findings = [item for item in findings if netmap.name_key(item["switch"]) == wanted
                    or wanted in netmap.name_key(item["subject"]).split()]
    counts = {status: sum(1 for item in findings if item["status"] == status) for status in netmap.STATUS_ORDER}
    counts = {status: count for status, count in counts.items() if count}
    attention = sum(counts.get(status, 0) for status in netmap.ATTENTION_STATUSES)
    headline = (f"Topology check: {attention} item(s) need a decision or disagree with the network | "
                + " | ".join(f"{status} {count}" for status, count in counts.items()))
    summary = (headline + f"\n{len(current.nodes)} device(s), {len(current.links)} link(s), {len(current.attachments)} attachment(s) "
               f"on the map ({path}); offline devices come off it after {days} days\n{_as_of(about)}")
    payload = {"ok": True, "path": str(path), "status": "ATTENTION" if attention else "SUCCESS", "summary": headline,
               "counts": counts, "attention": attention, "findings": findings, "about": about, "retire_after_days": days,
               "map": current.counts(), "parse_problems": current.problems}
    if not positional and path == map_path(app):
        app.state.set_marker("map_check_last", json.dumps({
            "at": int(time.time()), "counts": counts, "attention": attention,
            "items": [item for item in findings if item["status"] in netmap.ATTENTION_STATUSES][:20]}))
    shown = findings if opts.all else [item for item in findings if item["status"] != "OK"]
    lines = [summary]
    if current.problems:
        lines += ["", "Map file problems (fix with: netrune topology edit):"] + [f"  {problem}" for problem in current.problems[:20]]
    status = ""
    for item in shown:
        if item["status"] != status:
            status = item["status"]
            heading = HEADINGS.get(status, status)
            lines += ["", app.paint(status, status) + heading[len(status):]]
        if status == "INFO" and not item["line"]:
            lines.append(f"  {item['network'] if item['kind'] == 'device' else item['subject']}  ({item['hint']})")
            continue
        where = f"line {item['line']}" if item["line"] else "network"
        lines.append(f"  {where:<9} {item['subject']}")
        if item["network"] and item["network"] != item["subject"]:
            network = item["network"].replace("OFFLINE", app.paint("OFFLINE", "OFFLINE"))
            lines.append(f"            network: {network}")
        if item["hint"]:
            lines.append(f"            {item['hint']}")
    hidden = len(findings) - len(shown)
    if hidden:
        lines += ["", f"{hidden} item(s) agree (--all lists them)."]
    pending = [item for item in findings if item.get("fix")]
    if pending or result.discovered_links or result.endpoints or result.unmapped_neighbors:
        lines += ["", "To write it into the map: netrune topology update --dry-run"
                  + (" --add-new" if result.unmapped_neighbors else "") + (" --attachments" if result.endpoints else "")]
    app.emit(payload, opts, "\n".join(lines))
    return PARTIAL if attention else SUCCESS


def _update(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import SUCCESS
    positional, options = _parse(rest)
    if positional:
        raise netmap.MapError("topology update takes no device; it updates the whole map.")
    path = map_path(app)
    if not path.is_file():
        app.emit({"ok": False, "path": str(path), "configured": False}, opts, _no_map_text(path))
        return SUCCESS
    before = path.read_text(encoding="utf-8")
    current = netmap.parse_map(before)
    result, about, days, context = run_check(app, current, options)
    flags = dict(add_new=bool(options.get("--add-new")), attachments=bool(options.get("--attachments")),
                 overwrite=bool(options.get("--overwrite")), retire=not options.get("--no-retire"))
    edits = netmap.plan_update(current, result, **flags)
    section = f"# --- Added by netrune topology update, {netmap.today()}: seen on the network ---"
    after = netmap.apply_edits(current, edits, section=section)
    changes = netmap.describe_edits(edits, current)
    if options.get("--add-new") and edits:
        # The switches just added get the same treatment as the rest (their
        # links to each other, their APs and phones with --attachments) in
        # this run, without reaching another hop further out.
        grown = netmap.parse_map(after)
        second_result, _, _, _ = run_check(app, grown, options, context)
        second = netmap.plan_update(grown, second_result, **{**flags, "add_new": False, "retire": False})
        if second:
            after = netmap.apply_edits(grown, second, section=section)
            changes += netmap.describe_edits(second, grown)
    summary = f"Topology update from the network ({_as_of(about)}; offline devices retire after {days} days)"
    if changes:
        summary += "\n" + app.render_table(changes, ["device", "change", "detail"])
    skipped = []
    if result.unmapped_neighbors and not options.get("--add-new"):
        skipped.append(f"{len(result.unmapped_neighbors)} neighbouring switch(es) not on the map (--add-new adds them)")
    if result.endpoints and not options.get("--attachments"):
        skipped.append(f"{len(result.endpoints)} AP/phone port(s) not on the map (--attachments adds them)")
    unconfirmed = [item for item in result.findings if item["status"] == "REPLACED" and not item.get("fix")]
    if unconfirmed:
        skipped.append(f"{len(unconfirmed)} probable replacement(s) waiting for you in netrune health review")
    if options.get("--no-retire"):
        retiring = sum(1 for item in result.findings if item["status"] == "RETIRE")
        if retiring:
            skipped.append(f"{retiring} item(s) offline past {days} days, kept (--no-retire)")
    if skipped:
        summary += "\nNot included: " + "; ".join(skipped) + "."
    return _preview_or_apply(app, opts, path, before, after, "topology-update", changes, summary)


def _import(app: Any, rest: List[str], opts: Any) -> int:
    positional, options = _parse(rest)
    if len(positional) != 1:
        raise netmap.MapError("Give exactly one file to import.")
    source = Path(os.path.expanduser(positional[0])).resolve()
    incoming = netmap.read_any(source, sheet=str(options.get("--sheet") or ""))
    if not incoming.nodes:
        raise netmap.MapError(f"Found no devices in {source.name}." + (f" ({'; '.join(incoming.problems[:3])})" if incoming.problems else ""))
    path = map_path(app)
    before = path.read_text(encoding="utf-8") if path.is_file() else ""
    if not before or options.get("--replace"):
        after = netmap.render_map(incoming, header=netmap.TEMPLATE + f"#\n# Imported from {source.name} on {netmap.today()}.\n")
        changes = [{"device": node.name, "change": "new device", "detail": netmap.render_header(node), "why": f"from {source.name}"}
                   for node in incoming.nodes.values()]
    else:
        current = netmap.parse_map(before)
        edits = netmap.plan_merge(current, incoming, overwrite=bool(options.get("--overwrite")), stamp=f"netrune import {netmap.today()}")
        after = netmap.apply_edits(current, edits, section=f"# --- Imported from {source.name}, {netmap.today()} ---")
        changes = netmap.describe_edits(edits, current)
    counts = incoming.counts()
    summary = (f"Read {source.name}: {counts['devices']} device(s), {counts['links']} link(s), {counts['attachments']} attachment(s)"
               + ("" if before and not options.get("--replace") else " -> a new map")
               + ("" if not incoming.problems else "\n  " + "\n  ".join(incoming.problems[:10])))
    if changes and before and not options.get("--replace"):
        summary += "\n" + app.render_table(changes, ["device", "change", "detail"])
    return _preview_or_apply(app, opts, path, before, after, "topology-import", changes, summary)


def _seed_from_network(app: Any, attachments: bool) -> Tuple[netmap.NetMap, Dict[str, Any]]:
    inventory, seen, about = evidence(app)
    draft = netmap.NetMap()
    switches = [row for row in inventory.rows if row.get("kind") == "device"]
    for row in sorted(switches, key=lambda row: str(row.get("name") or row.get("ip") or "").lower()):
        name = str(row.get("name") or row.get("ip") or "").strip()
        if not name or not netmap._real_name(name) and not netmap.is_ip(name):
            name = str(row.get("ip") or "").strip()
        if not name:
            continue
        node = draft.ensure_node(name)
        node.ip = str(row.get("ip") or "")
        for key in ("model", "serial"):
            value = str(row.get(key) or "").strip()
            if value and value.upper() not in {"N/A", "UNKNOWN"}:
                node.fields[key] = value
    # LLDP/CDP first; a spanning-tree link only where LLDP/CDP shows none
    # between the same two switches (it knows no far-end port).
    cables: set = set()
    pairs: set = set()
    for item in sorted((item for item in seen if item.current and item.b and item.a != item.b),
                       key=lambda item: item.source == "spanning-tree"):
        a_row, b_row = inventory.by_ident.get(item.a), inventory.by_ident.get(item.b)
        if not a_row or not b_row or a_row.get("kind") != "device" or b_row.get("kind") != "device":
            continue
        cable = tuple(sorted(((item.a, netmap.port_key(item.a_port)), (item.b, netmap.port_key(item.b_port)))))
        pair = tuple(sorted((item.a, item.b)))
        if cable in cables or (item.source == "spanning-tree" and pair in pairs):
            continue
        cables.add(cable)
        pairs.add(pair)
        a_name = next((node.name for node in draft.nodes.values() if node.ip == a_row.get("ip")), str(a_row.get("name") or a_row.get("ip")).strip())
        b_name = next((node.name for node in draft.nodes.values() if node.ip == b_row.get("ip")), str(b_row.get("name") or b_row.get("ip")).strip())
        draft.links.append(netmap.Link(a_name, item.a_port, b_name, item.b_port))
    if attachments:
        result = netmap.check(draft, inventory, seen)
        for entry in result.endpoints:
            draft.attachments.append(netmap.Attachment(entry["switch"], entry["port"], entry["kind"], entry["label"]))
    # Each cable once, under the switch nearer the core (more links).
    degree: Dict[str, int] = {}
    for link in draft.links:
        for name in (link.a, link.b):
            degree[netmap.name_key(name)] = degree.get(netmap.name_key(name), 0) + 1
    unique: Dict[Tuple[str, str], netmap.Link] = {}
    for link in draft.links:
        a, b = netmap.name_key(link.a), netmap.name_key(link.b)
        if (degree.get(b, 0), b) > (degree.get(a, 0), a):
            link = netmap.Link(link.b, link.b_port, link.a, link.a_port)
        key = (netmap.name_key(link.a) + "|" + netmap.port_key(link.a_port), netmap.name_key(link.b) + "|" + netmap.port_key(link.b_port))
        unique.setdefault(key, link)
    draft.links = list(unique.values())
    return draft, about


def _init(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import CONFIRM_REQUIRED, SUCCESS
    positional, options = _parse(rest)
    if positional:
        raise netmap.MapError("topology init takes no arguments besides its options.")
    path = map_path(app)
    if options.get("--from-network"):
        draft, about = _seed_from_network(app, bool(options.get("--attachments")))
        counts = draft.counts()
        text = netmap.render_map(draft, header=netmap.TEMPLATE + f"#\n# Drafted from Netrune's discovery on {netmap.today()}: "
                                 "add @locations, fix names, delete what is not yours.\n")
        summary = (f"Draft from the network: {counts['devices']} switch(es), {counts['links']} link(s), "
                   f"{counts['attachments']} attachment(s); {_as_of(about)}")
    else:
        text = netmap.TEMPLATE + "\n# Your devices start here.\n"
        summary = "An empty map with the format guide at the top."
    if path.exists() and not opts.confirm:
        app.emit({"ok": False, "requires_confirm": True, "path": str(path)}, opts,
                 f"{path} already exists. 'netrune topology edit' opens it; 'netrune topology import FILE' adds to it.\n"
                 "Re-run with --confirm to replace it (it is backed up first).")
        return CONFIRM_REQUIRED
    if opts.dry_run:
        app.emit({"ok": True, "dry_run": True, "path": str(path), "text": text, "summary": summary}, opts,
                 f"{summary}\nWould write {path}:\n\n{text}")
        return SUCCESS
    result = _write(app, path, text, "topology-init", {"summary": summary})
    lines = [summary, f"Wrote {path}."]
    if result["backup"]:
        lines.append(f"Previous map backed up to {result['backup']}.")
    lines.append("Next: netrune topology edit   (then: netrune topology check)")
    app.emit({"ok": True, "path": str(path), **result, "summary": summary}, opts, "\n".join(lines))
    return SUCCESS


def _edit(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import SUCCESS, VALIDATION
    path = map_path(app)
    if not path.exists():
        _write(app, path, netmap.TEMPLATE + "\n# Your devices start here.\n", "topology-init", {"summary": "template for topology edit"})
    before = path.read_text(encoding="utf-8")
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or next(
        (name for name in ("nano", "vim", "vi") if shutil.which(name)), "")
    if opts.json or not sys.stdin.isatty() or not editor:
        app.emit({"ok": True, "path": str(path)}, opts, f"Edit {path} in any editor, then run: netrune topology check")
        return SUCCESS
    subprocess.run([*shlex.split(editor), str(path)], check=False)
    after = path.read_text(encoding="utf-8")
    parsed = netmap.parse_map(after)
    if after != before:
        app.state.record_audit_event("topology", "topology-edit", target=str(path), result="success",
                                     detail={"map": parsed.counts(), "problems": parsed.problems[:20]})
    counts = parsed.counts()
    lines = [f"{path}: {counts['devices']} device(s), {counts['links']} link(s), {counts['attachments']} attachment(s)."]
    if parsed.problems:
        lines += ["Problems:"] + [f"  {problem}" for problem in parsed.problems[:20]] + ["Run 'netrune topology edit' again to fix them."]
    else:
        lines.append("Next: netrune topology check")
    app.emit({"ok": not parsed.problems, "path": str(path), "map": counts, "problems": parsed.problems}, opts, "\n".join(lines))
    return SUCCESS if not parsed.problems else VALIDATION


# show ---------------------------------------------------------------------


def _neighbor_rows(app: Any, row: Optional[Dict[str, Any]], opts: Any) -> List[Dict[str, Any]]:
    """The raw LLDP/CDP rows `topology show --json` has always returned:
    every row, or (now) only the named switch's."""
    if row is None:
        return app.state.rows("SELECT * FROM neighbors ORDER BY local_name,local_port LIMIT ?", (opts.limit,))
    names = {netmap.name_key(row.get("name")), *(netmap.name_key(alias) for alias in row.get("aliases") or [])}
    return [item for item in app.state.rows("SELECT * FROM neighbors ORDER BY local_port")
            if item.get("local_ip") in {row.get("ip"), *(row.get("addresses") or [])} or netmap.name_key(item.get("local_name")) in names]


def _status_word(row: Optional[Dict[str, Any]]) -> str:
    return str((row or {}).get("status") or "").upper() or "UNKNOWN"


def _short(name: Any) -> str:
    """A device name without its DNS domain, for narrow columns."""
    text = str(name or "").strip()
    return text if netmap.is_ip(text) else text.split(".")[0]


def _display_name(row: Optional[Dict[str, Any]], fallback: str = "") -> str:
    """The best name a record has: an AP stored under its MAC is shown by the
    real name among its aliases."""
    if not row:
        return _short(fallback)
    for candidate in [row.get("name"), *(row.get("aliases") or [])]:
        if netmap._real_name(candidate):
            return _short(candidate)
    return _short(row.get("name") or fallback)


def _show(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import SUCCESS, VALIDATION
    positional, options = _parse(rest)
    current, path = _load(app, options)
    inventory, seen, about = evidence(app)
    result = run_check(app, current, options, (inventory, seen, about))[0] if current is not None else None
    if not positional:
        return _overview(app, opts, current, path, inventory, seen, about, result)
    target = positional[0]
    node = current.node(target) if current is not None else None
    row, _, _ = inventory.resolve(node.name if node else target, node.ip if node else (target if netmap.is_ip(target) else ""), prefer_kind="device")
    if row is None and node is None:
        names = list(inventory.by_name) + (list(current.nodes) if current else [])
        close = difflib.get_close_matches(netmap.name_key(target), names, n=3, cutoff=0.6)
        hint = f" Did you mean: {', '.join(close)}?" if close else ""
        app.emit({"ok": False, "error": f"{target} is not on the map or in the inventory."}, opts,
                 f"{target} is not on the map or in the inventory.{hint}")
        return VALIDATION
    ident = netmap.Inventory.ident(row) if row else ""
    ports: Dict[str, Dict[str, Any]] = {}

    def slot(port: str) -> Dict[str, Any]:
        key = netmap.port_key(port) or f"~{len(ports)}"
        return ports.setdefault(key, {"port": port or "?", "map": "", "network": "", "status": "", "line": None})

    by_line = {item["line"]: item for item in (result.findings if result else []) if item.get("line")}
    if node is not None:
        for link in current.links:
            if netmap.name_key(link.a) == node.key:
                entry = slot(link.a_port)
                entry["map"] = f"-> {_short(link.b)} {link.b_port}".rstrip()
            elif netmap.name_key(link.b) == node.key:
                entry = slot(link.b_port)
                entry["map"] = f"-> {_short(link.a)} {link.a_port}".rstrip()
            else:
                continue
            finding = by_line.get(link.line + 1 if link.line >= 0 else None)
            entry["status"] = (finding or {}).get("status", entry["status"])
        for item in current.attachments:
            if netmap.name_key(item.switch) == node.key:
                entry = slot(item.port)
                entry["map"] = f"{item.kind} {item.label}".strip()
                finding = by_line.get(item.line + 1 if item.line >= 0 else None)
                entry["status"] = (finding or {}).get("status", entry["status"])
    listed: set = set()
    for item in sorted((item for item in seen if item.current), key=lambda item: (item.source == "spanning-tree", not (item.a_port and item.b_port))):
        if not ident:
            break
        if item.a == ident:
            near, far_name, far_port, far = item.a_port, item.b_name, item.b_port, item.b
        elif item.b == ident:
            near, far_name, far_port, far = item.b_port, item.a_name, item.a_port, item.a
        else:
            continue
        if not near and far and far in listed:
            continue  # spanning tree's view of a cable LLDP already placed on its port
        entry = slot(near)
        if entry["network"] and item.source == "spanning-tree":
            continue
        listed.add(far)
        far_row = inventory.by_ident.get(far) if far else None
        state = _status_word(far_row) if far_row else ""
        entry["network"] = f"-> {_display_name(far_row, far_name)} {far_port}".rstrip()
        if not entry["status"]:
            entry["status"] = "OFFLINE" if state == "OFFLINE" else "NOT ON MAP" if current is not None and node is not None else ""
    for ap in inventory.aps_on.get(str((row or {}).get("ip") or ""), []):
        entry = slot(netmap.short_port(ap.get("switch_port")))
        if not entry["network"]:
            entry["network"] = f"ap {_display_name(ap)}"
            if not entry["status"]:
                entry["status"] = "OFFLINE" if _status_word(ap) == "OFFLINE" else "NOT ON MAP" if current is not None and node is not None else ""
    for entry in ports.values():
        if entry["map"] and entry["network"] and not entry["status"]:
            entry["status"] = "OK"
    rows = sorted(ports.values(), key=lambda entry: netmap._port_sort(entry["port"]))
    name = node.name if node else str(row.get("name") or target).strip()
    device_finding = next((item for item in (result.findings if result else []) if item["kind"] == "device"
                           and netmap.name_key(item["subject"]) == netmap.name_key(name)), None)
    status = (device_finding or {}).get("status") or _status_word(row)
    header = [f"{name}  {app.paint(status, status)}"]
    if row:
        header.append(" ".join(part for part in (str(row.get("ip") or ""), str(row.get("model") or ""), str(row.get("serial") or "")) if part))
        if _status_word(row) == "OFFLINE":
            up = last_up(app).get(netmap.Inventory.ident(row)) or int(row.get("last_seen") or 0)
            header.append(f"{app.paint('OFFLINE', 'OFFLINE')}, last up {dt.datetime.fromtimestamp(up):%Y-%m-%d}")
    if node and node.location:
        header.append(f"@{node.location}")
    if device_finding and device_finding.get("hint") and device_finding["status"] != "OK":
        header.append(device_finding["hint"])
    lines = [" | ".join(header[:1] + [part for part in header[1:] if part])]
    lines.append(app.render_table(rows, ["port", "map", "network", "status"]) if rows else "No ports known.")
    if current is None:
        lines.append("No network map yet: the MAP column fills in once you have one (netrune topology init --from-network).")
    elif node is None:
        lines.append(f"{name} is not on the map; 'netrune topology update --add-new' adds the switches next to mapped ones.")
    else:
        lines.append(f"(map line {node.line + 1} of {path})" if node.line >= 0 else "(named on the map only by links)")
    app.emit({"ok": True, "rows": _neighbor_rows(app, row, opts), "view": {"device": name, "status": status, "ports": rows,
                                                                            "inventory": row, "map_line": (node.line + 1) if node and node.line >= 0 else None}},
             opts, "\n".join(lines))
    return SUCCESS


def _overview(app: Any, opts: Any, current: Optional[netmap.NetMap], path: Path, inventory: netmap.Inventory,
              seen: List[netmap.Seen], about: Dict[str, Any], result: Optional[netmap.CheckResult]) -> int:
    from netops_platform.core import SUCCESS
    switches = [row for row in inventory.rows if row.get("kind") == "device"]
    offline = [row for row in switches if _status_word(row) == "OFFLINE"]
    lines = [f"Topology: {len(switches)} switch(es) discovered ({len(switches) - len(offline)} online, "
             + app.paint(f"{len(offline)} OFFLINE", "OFFLINE" if offline else "") + f"); {_as_of(about)}"]
    view: Dict[str, Any] = {"switches": len(switches), "offline": len(offline), "about": about}
    if current is None:
        lines.append(_no_map_text(path))
    else:
        device_status = {netmap.name_key(item["subject"]): item["status"] for item in result.findings if item["kind"] == "device" and item["map"]}
        groups: Dict[str, Dict[str, int]] = {}
        for node in current.nodes.values():
            group = groups.setdefault(node.location or "(no location)", {"devices": 0, "ok": 0, "offline": 0, "attention": 0})
            group["devices"] += 1
            state = device_status.get(node.key, "")
            group["ok"] += state == "OK"
            group["offline"] += state in {"OFFLINE", "RETIRE"}
            group["attention"] += state in netmap.ATTENTION_STATUSES and state != "RETIRE"
        rows = [{"location": location, **values, "offline": f"{values['offline']} OFFLINE" if values["offline"] else "0"}
                for location, values in sorted(groups.items())]
        counts = {status: count for status, count in result.counts.items() if count}
        attention = sum(counts.get(status, 0) for status in netmap.ATTENTION_STATUSES)
        lines.append(f"Map {path}: {len(current.nodes)} device(s), {len(current.links)} link(s), {len(current.attachments)} attachment(s); "
                     f"{attention} item(s) need a decision (" + ", ".join(f"{status} {count}" for status, count in counts.items() if status != "OK") + ")")
        lines.append(app.render_table(rows, ["location", "devices", "ok", "offline", "attention"]))
        if current.problems:
            lines += ["Map file problems:"] + [f"  {problem}" for problem in current.problems[:10]]
        view.update({"map": current.counts(), "locations": rows, "counts": counts, "attention": attention})
    lines.append("netrune topology show <device> merges the map and the network port by port; netrune topology check lists every difference.")
    app.emit({"ok": True, "rows": _neighbor_rows(app, None, opts), "view": view}, opts, "\n".join(lines))
    return SUCCESS


def _export(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import CONFIRM_REQUIRED, SUCCESS
    positional, options = _parse(rest)
    if len(positional) != 1:
        raise netmap.MapError("Give the file to write: .csv (spreadsheet), .txt (the map), or .drawio (a diagram).")
    destination = Path(os.path.expanduser(positional[0])).resolve()
    fmt = str(options.get("--format") or destination.suffix.lstrip(".") or "txt").lower()
    if fmt not in {"csv", "txt", "drawio", "xml"}:
        raise netmap.MapError(f"Cannot export as {fmt}: use .csv, .txt, or .drawio.")
    current, path = _load(app, {})
    if current is None:
        if fmt != "drawio":
            app.emit({"ok": False, "path": str(path)}, opts, _no_map_text(path))
            return SUCCESS
        # No map yet: draw what discovery knows.
        current, _ = _seed_from_network(app, False)
    if fmt == "csv":
        text = netmap.to_csv(current)
    elif fmt == "txt":
        text = path.read_text(encoding="utf-8")
    else:
        text = netmap.to_drawio(current, run_check(app, current, options)[0])
    if destination.exists() and not opts.confirm:
        app.emit({"ok": False, "requires_confirm": True, "destination": str(destination)}, opts,
                 f"{destination} already exists. Re-run with --confirm to replace it (it is backed up first).")
        return CONFIRM_REQUIRED
    if opts.dry_run:
        app.emit({"ok": True, "dry_run": True, "destination": str(destination), "bytes": len(text)}, opts,
                 f"Would write {destination} ({len(text)} bytes, {fmt}).")
        return SUCCESS
    result = _write(app, destination, text, "topology-export", {"format": fmt, "source": str(path)})
    note = {"csv": "Edit it in Excel and bring changes back with: netrune topology import FILE --dry-run",
            "drawio": "Open it in draw.io (diagrams.net): green agrees with the network, red is offline or not seen, orange moved or "
                      "differs, purple replaced, dashed blue is on the network but not the map, grey has no evidence yet.",
            "txt": "A copy of the map file.", "xml": ""}[fmt]
    app.emit({"ok": True, "destination": str(destination), "format": fmt, **result}, opts,
             f"Wrote {destination}." + (f" Previous file backed up to {result['backup']}." if result["backup"] else "") + f"\n{note}")
    return SUCCESS


def _file(app: Any, rest: List[str], opts: Any) -> int:
    from netops_platform.core import SUCCESS
    path = map_path(app)
    app.emit({"ok": True, "path": str(path), "exists": path.is_file()}, opts, str(path))
    return SUCCESS


HANDLERS = {"show": (_show, SHOW_USAGE), "check": (_check, CHECK_USAGE), "update": (_update, UPDATE_USAGE),
            "import": (_import, IMPORT_USAGE), "init": (_init, INIT_USAGE), "edit": (_edit, "netrune topology edit"),
            "export": (_export, EXPORT_USAGE), "file": (_file, "netrune topology file")}


def attention_item(app: Any) -> Optional[Dict[str, Any]]:
    """The attention queue's line for the last check of the map, when it found something."""
    last = json.loads(app.state.get_marker("map_check_last") or "{}")
    if not last.get("attention"):
        return None
    counts = ", ".join(f"{status} {count}" for status, count in (last.get("counts") or {}).items()
                       if status in netmap.ATTENTION_STATUSES)
    when = dt.datetime.fromtimestamp(last["at"]).strftime("%Y-%m-%d")
    return {"kind": "topology", "level": "warning", "title": "topology map",
            "text": f"{last['attention']} item(s) need a decision ({counts}) as of {when}; run: netrune topology check, then topology update",
            "row": last}


def dispatch(app: Any, verb: str, rest: List[str], opts: Any) -> int:
    """One of topology's map verbs (topology_cli routes them here)."""
    from netops_platform.core import VALIDATION
    verb = MAP_ALIAS.get(verb, verb)
    handler, usage = HANDLERS[verb]
    try:
        return handler(app, rest, opts)
    except netmap.MapError as exc:
        return app.usage_error("topology", verb, opts, str(exc), usage, VALIDATION)
