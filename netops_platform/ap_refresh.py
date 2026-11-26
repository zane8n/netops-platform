"""Refresh a Cisco AP that has dropped off its controller by bouncing its switch port.

`netrune ap refresh <ap> --confirm` does what an operator would otherwise do
by hand:

1. ping the AP, then keep pinging it every second;
2. log in to its switch and make sure, from the switch's own CDP/LLDP and MAC
   tables, that the port is this Cisco AP's and nothing else's;
3. back up the switch, which is also the evidence of how the port was set;
4. once the ping has run 30 seconds (the checks above count towards them),
   cut the AP's power for 10 seconds and bring it back, all in one login
   (Cisco: shut the port; Aruba AOS-S: turn the port's PoE off and on, the
   operator's own procedure);
5. back up again while the AP restarts, and compare the port's configuration
   with what it was;
6. wait up to 5 minutes for the AP to answer again. The command ends there;
7. in the background, watch the AP for 3 more minutes and ask the Cisco WLC,
   for up to 10, whether it has rejoined since the bounce. A desktop notice
   gives the result and `--last` shows it; `--wait` keeps it all in the
   terminal.

The decisions behind it are in ADR 0011:

- The record says which switch to log in to. Only the switch says which port
  to bounce: the record has carried swapped switch names before.
- One login takes the port down and brings it back (the SSH wrapper's pause
  line), so a failed second login can never leave a port shut. A bounce that
  fails anyway is followed by a restore-only login.
- Nothing is saved. The port ends as it started, and `write memory` would also
  commit whatever else was left unsaved on the switch.
- Cisco IOS: `shutdown` removes PoE by itself. Aruba AOS-S: only PoE is
  cycled (`no power-over-ethernet`, then the port's own PoE line back); the
  link is never disabled, so the port must be delivering PoE to begin with.
- Everything that needs the switch (and so the vault) happens before the
  command returns. The background half only pings and asks the controller
  over SNMP.

A free-function module with one caller boundary (`App.cmd_ap`), plus its own
entry point for the background half (`python -m netops_platform.ap_refresh
--complete <record>`).
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from netops_platform import wlc
from netops_platform.ap_neighbors import PORT_MAC_COMMANDS, classify, known_switch_keys, port_macs, read_switch, short_port
from netops_platform.devices import POE_RESTORE_LINE, PORT_NAME, ap_model
from netops_platform.identity import _host_label, name_key, normalize_mac
from netops_platform.network import normalize_interface

USAGE = "netrune ap refresh <ap> [--switch <switch>] [--even-if-unreachable] [--wait] (--dry-run | --confirm | --last)"
CONTROLLER_LABELS = {"cisco-wlc", "ruckus-vsz", "wlc"}
# How the link reads afterwards on Cisco (best effort; the ping is the real
# evidence). On AOS-S the link never goes down; its PoE table is read instead.
LINK_COMMANDS = {"cisco-ios": "show interfaces {interface} status"}
_LINK_UP = re.compile(r"\bconnected\b|\bUp\b")
POE_BRIEF = "show power-over-ethernet brief"
_POE_STATUS = re.compile(r"\b(Delivering|Searching|Disabled|Denied|Fault|Overload|Off)\b", re.I)


@dataclass(frozen=True)
class Timings:
    baseline: float = 30.0          # pings before the port goes down (the switch checks run meanwhile)
    down: int = 10                  # seconds the port stays down
    return_window: float = 300.0    # how long the AP has to answer again
    steady: float = 180.0           # replies watched once it does (in the background)
    controller_wait: float = 600.0  # how long, from its return, the controller is asked (in the background)
    controller_poll: float = 30.0
    interval: float = 1.0           # one ping a second
    initial_pings: int = 4
    progress_every: float = 15.0
    restore_attempts: int = 3
    restore_pause: float = 5.0


TIMINGS = Timings()


def ping_once(address: str) -> bool:
    try:
        return subprocess.run(["ping", "-c", "1", "-W", "1", address], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=4).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class PingMonitor:
    """A continuous ping in the background: one (monotonic time, replied) per probe."""

    def __init__(self, address: str, interval: float) -> None:
        self.address = address
        self.interval = interval
        self.samples: List[Tuple[float, bool]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="ap-refresh-ping", daemon=True)

    def start(self) -> "PingMonitor":
        self._thread.start()
        return self

    def _run(self) -> None:
        next_at = time.monotonic()
        while not self._stop.is_set():
            replied = ping_once(self.address)
            with self._lock:
                self.samples.append((time.monotonic(), replied))
            next_at += self.interval
            self._stop.wait(max(0.0, next_at - time.monotonic()))

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def snapshot(self) -> List[Tuple[float, bool]]:
        with self._lock:
            return list(self.samples)

    def first_reply_after(self, moment: float) -> Optional[float]:
        return next((at for at, replied in self.snapshot() if replied and at > moment), None)

    def last_reply(self) -> Optional[float]:
        return next((at for at, replied in reversed(self.snapshot()) if replied), None)

    def counts(self, start: float, end: float) -> Tuple[int, int]:
        window = [replied for at, replied in self.snapshot() if start <= at <= end]
        return len(window), sum(window)

    def went_dark(self, start: float, end: float) -> bool:
        return any(not replied for at, replied in self.snapshot() if start <= at <= end)


# --------------------------------------------------------------------------
# What the switch's own configuration says about the port.

def interface_block(config: str, port: str) -> Optional[List[str]]:
    """The lines under `interface <port>` in a running-config, or None when
    the port has no block. Cisco and AOS-S spellings both match
    (GigabitEthernet1/0/5 is Gi1/0/5)."""
    key = normalize_interface(port)
    lines = str(config or "").splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^interface\s+(\S+)\s*$", line)
        if not match or normalize_interface(match.group(1)) != key:
            continue
        block: List[str] = []
        for body in lines[index + 1:]:
            stripped = body.strip()
            if not body[:1].isspace() or stripped in {"!", "exit"}:
                break
            if stripped:
                block.append(stripped)
        return block
    return None


def expand_ports(spec: str) -> List[str]:
    """An AOS-S port list (`1-4,A1-A2,25`) as single ports."""
    ports: List[str] = []
    for part in str(spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            first, last = part.split("-", 1)
            left, right = re.match(r"^(.*?)(\d+)$", first), re.match(r"^(.*?)(\d+)$", last)
            if left and right and left.group(1) == right.group(1) and 0 <= int(right.group(2)) - int(left.group(2)) <= 512:
                ports.extend(f"{left.group(1)}{n}" for n in range(int(left.group(2)), int(right.group(2)) + 1))
                continue
            ports.extend([first, last])
        else:
            ports.append(part)
    return ports


def aos_trunk_ports(config: str) -> Dict[str, str]:
    """Ports AOS-S has in a link aggregation (`trunk 25-26 trk1 lacp`), to their group."""
    members: Dict[str, str] = {}
    for line in str(config or "").splitlines():
        match = re.match(r"^trunk\s+(\S+)\s+(trk\d+)\b", line.strip(), re.I)
        if match:
            for port in expand_ports(match.group(1)):
                members[normalize_interface(port)] = match.group(2)
    return members


def port_settings(family: str, config: str, port: str) -> Dict[str, Any]:
    """How the port is configured, and so how it may be bounced.

    `poe` is the PoE line to restore after an AOS-S power cycle, or `none`
    when PoE is not to be touched (every Cisco port, and any port with PoE
    off or set in a way Netrune does not write back)."""
    block = interface_block(config, port)
    result: Dict[str, Any] = {"found": block is not None, "lines": block or [], "admin_down": False, "lag": "",
                              "poe": "none", "notes": []}
    if family == "cisco-ios":
        lines = block or []
        result["admin_down"] = "shutdown" in lines
        result["lag"] = next((line for line in lines if line.startswith("channel-group")), "")
        if "power inline never" in lines:
            result["notes"].append("PoE is off on this port (power inline never), so the AP has another power source: "
                                   "the bounce drops its link but may not restart it")
        return result
    # AOS-S lists only ports with non-default settings; no block is a default port.
    lines = block or []
    result["found"] = True
    result["admin_down"] = "disable" in lines
    result["lag"] = aos_trunk_ports(config).get(normalize_interface(port), "")
    # The AP is restarted by its power alone, so a port whose PoE Netrune
    # cannot turn off and put back exactly is refused.
    poe_lines = [line for line in lines if re.match(r"^(?:no )?power-over-ethernet\b", line)]
    if "no power-over-ethernet" in poe_lines:
        result["refuse"] = (f"PoE is off on port {port} (no power-over-ethernet): the AP has another power source, "
                            "so cycling PoE would not restart it")
    elif any(not POE_RESTORE_LINE.fullmatch(line) for line in poe_lines):
        result["refuse"] = f"port {port} sets PoE in a way Netrune does not write back ({'; '.join(poe_lines)})"
    else:
        result["poe"] = poe_lines[0] if poe_lines else "power-over-ethernet"
    return result


def poe_port_state(output: str, port: str) -> Optional[Dict[str, Any]]:
    """One port's row of AOS-S `show power-over-ethernet brief`: enabled,
    status (Delivering, Searching, ...), and the AP's draw."""
    key = normalize_interface(port)
    for line in str(output or "").splitlines():
        tokens = line.split()
        if len(tokens) < 3 or normalize_interface(tokens[0]) != key or tokens[1].lower() not in {"yes", "no"}:
            continue
        watts = list(re.finditer(r"([\d.]+)\s*W\b", line))
        # The status column follows the two power columns; "Pre-std Detect"
        # earlier in the row also reads "off".
        status = _POE_STATUS.search(line[watts[-1].end():] if watts else line)
        return {"enabled": tokens[1].lower() == "yes", "status": status.group(1).capitalize() if status else "",
                "draw": f"{watts[1].group(1)} W" if len(watts) > 1 else ""}
    return None


def is_cisco_ap(platform: Any) -> bool:
    """A Cisco AP by its CDP platform (`cisco C9124AXE-ROW`) or LLDP system
    description (`Cisco AP Software, ...`)."""
    text = str(platform or "")
    model = ap_model(text)
    if model and re.match(r"(?:C9\d{3}|CW9\d{3}|AIR-)", model, re.I):
        return True
    return "cisco" in text.lower() and bool(model or re.search(r"\bAP Software\b|Aironet|Access Point", text, re.I))


# --------------------------------------------------------------------------
# Finding the AP on the switch.

def locate(read: Mapping[str, Any], ap: Mapping[str, Any], address: str, switch_keys: Mapping[str, str]) -> Dict[str, Any]:
    """Which port the switch itself shows this AP on, from its CDP/LLDP records."""
    wanted_name = name_key(ap.get("name"))
    wanted_mac = normalize_mac(ap.get("mac"))

    def ours(record: Mapping[str, Any]) -> bool:
        return bool((wanted_name and name_key(record.get("remote_name")) == wanted_name)
                    or (address and str(record.get("remote_ip") or "") == address)
                    or (wanted_mac and normalize_mac(record.get("remote_mac")) == wanted_mac))

    records = [record for record in read.get("records") or [] if record.get("local_port")]
    mine = [record for record in records if ours(record)]
    ports: Dict[str, str] = {}
    for record in mine:
        ports.setdefault(normalize_interface(record["local_port"]), short_port(record["local_port"]))
    return {"ports": ports, "records": mine,
            "others": lambda key: [record for record in records if normalize_interface(record["local_port"]) == key and not ours(record)],
            "describe": lambda record: f"{_host_label(record.get('remote_name') or '') or record.get('remote_ip') or record.get('remote_mac') or 'a neighbour'}"
                                       f" ({classify(record, switch_keys)[1]})"}


# --------------------------------------------------------------------------
# Running the helpers.

def run_protected(app: Any, command: List[str], timeout: int, opts: Any) -> Tuple[int, str, str, bool]:
    """Run the port bounce so that Ctrl+C cannot cut it short with the port
    down: the helper runs in its own session (the terminal's interrupt never
    reaches it), and an interrupt here waits for it to finish."""
    from netops_platform.core import TIMEOUT, UNSUPPORTED, normalized_exit_code
    interrupted = False
    try:
        process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True, env=app.child_env(opts))
    except FileNotFoundError as exc:
        return UNSUPPORTED, "", str(exc), False
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, err = process.communicate(timeout=max(1.0, deadline - time.monotonic()))
            return normalized_exit_code(process.returncode), out or "", err or "", interrupted
        except KeyboardInterrupt:
            interrupted = True
            app.live_log("refresh", "Interrupted: letting the switch bring the port back up first.")
        except subprocess.TimeoutExpired:
            with_group = getattr(app, "_terminate_process_group", None)
            if with_group:
                with_group(process, signal.SIGTERM, 2)
                with_group(process, signal.SIGKILL, 1)
            else:
                process.kill()
            return TIMEOUT, "", "timeout", interrupted


def backup(app: Any, switch_ip: str, opts: Any) -> Dict[str, Any]:
    """A changed-only backup of the switch and the configuration it holds now."""
    before = (app.state.one("SELECT COALESCE(MAX(id),0) AS id FROM backup_history") or {"id": 0})["id"]
    rc, out, err = app.capture(app.legacy_cmd("netrune-control", "backup", switch_ip, "--online-only", "--changed-only", "--summary"),
                               int(getattr(opts, "timeout", 0) or 300), opts)
    row = app.state.one("SELECT path,status FROM backup_history WHERE device_ip=? AND id>? ORDER BY id DESC LIMIT 1", (switch_ip, before))
    text = ""
    if rc == 0 and row and row.get("path"):
        try:
            text = Path(str(row["path"])).read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
    detail = (row or {}).get("status") or ""
    return {"ok": rc == 0 and bool(text), "rc": rc, "path": (row or {}).get("path") or "", "status": detail, "config": text,
            "error": "" if rc == 0 and text else (_last_line(err or out) or f"backup exited {rc}" if rc else "the backup recorded no configuration file")}


def controller_state(app: Any, ap: Mapping[str, Any], opts: Any) -> Dict[str, Any]:
    """What the Cisco WLC says about this AP right now."""
    rc, out, err = app.capture(app.legacy_cmd("netrune-discovery", "--wlc-ap-state", str(ap.get("name") or "")), 120, opts)
    if rc != 0:
        message = _last_line(err) or f"exit {rc}"
        return {"available": "No Cisco WLC is configured" not in (err or ""), "error": message}
    state = wlc.cisco_ap_state(out, str(ap.get("name") or ""), str(ap.get("mac") or ""))
    if not state:
        return {"available": True, "joined": False, "detail": "not listed by the controller"}
    return {"available": True, "joined": not state.detail, "detail": state.detail, "ip": state.ip,
            "uptime_s": state.uptime_s, "join_uptime_s": state.join_uptime_s}


def _last_line(text: str) -> str:
    lines = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in str(text or "").splitlines() if line.strip()]
    return lines[-1][:240] if lines else ""


def _wait(deadline: float, timings: Timings, done: Callable[[], bool] = lambda: False,
          tick: Optional[Callable[[], None]] = None) -> bool:
    last = time.monotonic()
    while time.monotonic() < deadline:
        if done():
            return True
        if tick and time.monotonic() - last >= timings.progress_every:
            tick()
            last = time.monotonic()
        time.sleep(max(0.01, min(0.25, timings.interval / 2, deadline - time.monotonic())))
    return done()


def _ago(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    seconds = int(round(seconds))
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


def _address(app: Any, ap: Mapping[str, Any]) -> str:
    from netops_platform.core import is_ipv4_literal
    for value in [ap.get("ip"), *(ap.get("addresses") or [])]:
        if is_ipv4_literal(value):
            return str(value)
    mac = normalize_mac(ap.get("mac"))
    if mac:
        for row in app.state.rows("SELECT mac,ip,detail FROM ap_controller_state"):
            if normalize_mac(row.get("mac")) == mac:
                match = re.search(r"last IP (\S+)", str(row.get("detail") or ""))
                for value in (row.get("ip"), match.group(1) if match else ""):
                    if is_ipv4_literal(value):
                        return str(value)
    return ""


# --------------------------------------------------------------------------
# The record of the last refresh of each AP, which the background half
# finishes and `--last` reads.

RECORD_DIR = "ap-refresh"


def record_path(app: Any, ap_name: str) -> Path:
    key = re.sub(r"[^a-z0-9._-]+", "-", name_key(ap_name) or str(ap_name or "").lower()).strip("-.") or "ap"
    return Path(app.paths.state_dir) / RECORD_DIR / f"{key}.json"


def read_record(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_record(path: Path, data: Mapping[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True, default=str), encoding="utf-8")
    os.replace(temp, path)


def _watch_alive(pid: Any) -> bool:
    """Whether the background half that owns a record is still running."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if Path("/proc/self").exists():
        try:
            # A recycled pid belongs to some other program.
            return b"ap_refresh" in Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def watching(record: Mapping[str, Any]) -> bool:
    return record.get("status") == "WATCHING" and _watch_alive(record.get("pid"))


def spawn_watch(app: Any, path: Path) -> int:
    """Start the background half: a process of its own session, so closing the
    terminal or pressing Ctrl+C there does not stop it."""
    root = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ)
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # The background half only reads; it never carries the write marker.
    env.pop("NETOPS_CORE_WRITE_REQUEST", None)
    with open(Path(path).with_suffix(".log"), "w", encoding="utf-8") as log:
        process = subprocess.Popen([sys.executable, "-m", "netops_platform.ap_refresh", "--complete", str(path)],
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, cwd=root, env=env,
                                   start_new_session=True, close_fds=True)
    return process.pid


def notify_result(title: str, body: str) -> bool:
    """A desktop notice when the background half finishes. NETRUNE_NOTIFY=0 turns it off."""
    from netops_platform.profiles import environment_value
    if environment_value("NETRUNE_NOTIFY", "NETOPS_NOTIFY", "").strip().lower() in {"0", "false", "no", "off"}:
        return False
    from netops_platform.desktop_notify import notify
    return notify(title, body)


def _clock(stamp: Any) -> str:
    try:
        return datetime.fromtimestamp(int(stamp)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return "-"


def _render(app: Any, payload: Mapping[str, Any]) -> str:
    port = payload.get("port") or ""
    text = (f"AP refresh {payload.get('status')}: {payload.get('ap')} ({payload.get('address')}) on {payload.get('switch')}"
            + (f" port {port}" if port else ""))
    text += "\n" + app.render_table(list(payload.get("phases") or []), ["phase", "status", "detail"])
    for note in payload.get("notes") or []:
        text += f"\nNote: {note}"
    if payload.get("manual"):
        text += "\n" + str(payload["manual"])
    return text


def show_status(app: Any, ap_name: str, opts: Any) -> int:
    from netops_platform.core import PARTIAL, SUCCESS, VALIDATION
    path = record_path(app, ap_name)
    record = read_record(path)
    if not record:
        return app.usage_error("ap", "refresh", opts, f"No refresh of {ap_name} is on record.",
                               f"netrune ap refresh {ap_name} --dry-run", VALIDATION)
    shown = dict(record)
    shown.pop("watch", None)
    alive = watching(record)
    if record.get("status") == "WATCHING" and not alive:
        shown["status"] = "STOPPED"
    text = _render(app, shown)
    if shown["status"] == "WATCHING":
        until = (record.get("watch") or {}).get("until")
        text += (f"\nStill being watched in the background (pid {record.get('pid')}), until about {_clock(until)} at the latest."
                 f"\nStarted {_clock(record.get('started_at'))}.")
    elif shown["status"] == "STOPPED":
        text += (f"\nThe background watch ended before it finished (pid {record.get('pid') or '-'}); "
                 f"its output is in {path.with_suffix('.log')}.\nStarted {_clock(record.get('started_at'))}.")
    else:
        text += f"\nStarted {_clock(record.get('started_at'))}, finished {_clock(record.get('finished_at'))}."
    app.emit({**shown, "ok": shown["status"] in {"SUCCESS", "WATCHING"}, "record": str(path), "watching": alive}, opts, text)
    return SUCCESS if shown["status"] in {"SUCCESS", "WATCHING"} else PARTIAL


# --------------------------------------------------------------------------

def run(app: Any, args: List[str], opts: Any, timings: Optional[Timings] = None) -> int:
    from netops_platform.core import (CONFIRM_REQUIRED, GlobalOptions, PARTIAL, SUCCESS, UNREACHABLE, UNSUPPORTED, USAGE,
                                      VALIDATION, now)
    timings = timings or TIMINGS
    words: List[str] = []
    switch_hint = ""
    even_if_unreachable = wait = status_only = False
    index = 0
    while index < len(args):
        item = args[index]
        if item == "--even-if-unreachable":
            even_if_unreachable = True
        elif item == "--wait":
            wait = True
        elif item == "--last":
            status_only = True
        elif item == "--switch" and index + 1 < len(args):
            switch_hint = args[index + 1]
            index += 1
        elif item.startswith("--"):
            return app.usage_error("ap", "refresh", opts, f"Unknown option: {item}", USAGE, VALIDATION)
        else:
            words.append(item)
        index += 1
    target = " ".join(words).strip()
    if not target:
        return app.usage_error("ap", "refresh", opts, "Name the AP to refresh.", USAGE, USAGE)
    if status_only:
        ap, _ = app.resolve_ap_record(target)
        return show_status(app, str((ap or {}).get("name") or target), opts)
    if not (opts.dry_run or opts.confirm):
        return app.usage_error("ap", "refresh", opts,
                               "An AP refresh takes a switch port down; preview it with --dry-run, then run it with --confirm.",
                               f"netrune ap refresh {target} --dry-run", CONFIRM_REQUIRED)

    ap, choices = app.resolve_ap_record(target)
    if not ap:
        names = ", ".join(str(row.get("name") or row.get("ip")) for row in choices[:8])
        message = f"No single AP matches '{target}'" + (f" ({names})." if names else ".")
        return app.usage_error("ap", "refresh", opts, message, "netrune ap list <pattern>", VALIDATION)
    ap_name = str(ap.get("name") or target)
    address = _address(app, ap)
    if not address:
        return app.usage_error("ap", "refresh", opts, f"Netrune knows no address for {ap_name}, so it cannot watch it come back.",
                               f"netrune ap controller {ap_name}", VALIDATION)
    if not (str(ap.get("manufacturer") or "").lower() == "cisco" or is_cisco_ap(ap.get("platform"))):
        return app.usage_error("ap", "refresh", opts,
                               f"{ap_name} is recorded as {ap.get('manufacturer') or ap.get('platform') or 'an unknown maker'}'s AP; "
                               "ap refresh is for Cisco APs.", "", UNSUPPORTED)

    switch_ref = switch_hint or str(ap.get("switch_ip") or "")
    controller_ips = {str(app.config.public.get(key) or "") for key in ("cisco_wlc_ip", "ruckus_vsz_ip")} - {""}
    if not switch_hint and (not switch_ref or str(ap.get("switch_name") or "").strip().lower() in CONTROLLER_LABELS
                            or switch_ref in controller_ips):
        return app.usage_error("ap", "refresh", opts,
                               f"Netrune knows {ap_name} only from the controller, not which switch it is on. "
                               "Name the switch with --switch, or let Netrune learn it first.",
                               f"netrune ap neighbors <switch>", VALIDATION)
    device, device_choices = app.resolve_device_record(switch_ref)
    if not device:
        return app.usage_error("ap", "refresh", opts, f"No single inventory switch matches '{switch_ref}'.", USAGE, VALIDATION)
    switch_ip = str(device.get("ip") or "")
    switch_name = _host_label(device.get("hostname") or device.get("name") or switch_ip)
    gate = app._device_config_gate(switch_ip, opts)
    family = str(gate.get("driver_family") or "")
    driver = app.driver_for(family=family) if family else None
    if not gate.get("approved") or not driver or driver.capability("port_cycle") != "supported":
        reason = gate.get("reason") or (f"ap refresh bounces ports on Cisco IOS and Aruba AOS-S switches; "
                                        f"{switch_name} uses the {family or 'unknown'} driver.")
        app.emit({"ok": False, "status": "UNSUPPORTED", "ap": ap_name, "switch": switch_name, "switch_ip": switch_ip,
                  "driver_family": family, "error": reason}, opts, f"AP refresh refused: {reason}")
        return UNSUPPORTED
    # The recorded port only means something on the recorded switch.
    recorded_port = str(ap.get("switch_port") or "") if switch_ip == str(ap.get("switch_ip") or "") else ""
    path = record_path(app, ap_name)
    busy = watching(read_record(path))

    later = "in the background" if not wait else "in this terminal (--wait)"
    steps = [
        f"ping {address}; stop if it does not answer" + (" (or carry on: --even-if-unreachable)" if even_if_unreachable else "")
        + f"; then keep pinging it every {timings.interval:g}s",
        f"log in to {switch_name} ({switch_ip}) and find {ap_name} in its own CDP/LLDP and MAC tables"
        + (f" (recorded on port {recorded_port})" if recorded_port else "")
        + ("" if family == "cisco-ios" else ", reading its PoE table in the same login"),
        "refuse unless the port is this Cisco AP's alone: no other neighbour, not shut, not in a port-channel"
        + ("" if family == "cisco-ios" else ", PoE on and delivering"),
        "back up the switch (the port's configuration before the bounce)",
        f"once the ping has run {_ago(timings.baseline)}, "
        + (f"shut the port for {timings.down}s (which also cuts its PoE) and bring it back" if family == "cisco-ios"
           else f"turn the port's PoE off for {timings.down}s (no power-over-ethernet) and back on (its own PoE line)")
        + " in the same login; nothing is saved",
        "while the AP restarts, back up again and check the port's configuration came back unchanged"
        + (" and its PoE is delivering again" if family != "cisco-ios" else ""),
        f"wait up to {_ago(timings.return_window)} for the AP to answer again"
        + ("; the command ends there" if not wait else ""),
        f"{later}: watch it for {_ago(timings.steady)}, and ask the Cisco WLC for up to {_ago(timings.controller_wait)} "
        f"whether {ap_name} rejoined after the bounce"
        + (f" (a desktop notice gives the result; so does: netrune ap refresh {ap_name} --last)" if not wait else ""),
    ]
    if opts.dry_run:
        payload = {"ok": True, "dry_run": True, "ap": ap_name, "address": address, "switch": switch_name, "switch_ip": switch_ip,
                   "recorded_port": recorded_port, "driver_family": family, "steps": steps, "busy": busy,
                   "command": f"netrune ap refresh {ap_name} --confirm" + (" --wait" if wait else "")}
        lines = [f"AP refresh preview: {ap_name} ({address}) on {switch_name} ({switch_ip})"
                 + (f", recorded on port {recorded_port}" if recorded_port else ""),
                 "Nothing is touched by this preview. Run with --confirm to:"]
        lines += [f"  {number}. {text}" for number, text in enumerate(steps, 1)]
        here = max(timings.baseline, 20) + timings.down + 90
        lines.append(f"About {_ago(here)} in this terminal when the AP comes straight back (most of it is the AP restarting)"
                     + (f", then up to {_ago(max(timings.steady, timings.controller_wait))} in the background." if not wait
                        else f", plus up to {_ago(max(timings.steady, timings.controller_wait))} for the watch.")
                     + " The port it bounces is the one the switch shows the AP on, which can differ from the record.")
        if busy:
            lines.append(f"Note: the last refresh of {ap_name} is still being watched in the background; --confirm waits for it to finish.")
        app.emit(payload, opts, "\n".join(lines))
        return SUCCESS
    if busy:
        message = (f"The last refresh of {ap_name} is still being watched in the background; "
                   "nothing was touched. Let it finish first.")
        app.emit({"ok": False, "status": "BLOCKED", "ap": ap_name, "error": message, "record": str(path)}, opts,
                 f"AP refresh BLOCKED: {message}\nSee: netrune ap refresh {ap_name} --last")
        return PARTIAL

    started = now()
    phases: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {"ap": ap_name, "address": address, "switch": switch_name, "switch_ip": switch_ip,
                             "recorded_port": recorded_port, "driver_family": family}
    timeout = min(int(getattr(opts, "timeout", 0) or 120), 180)
    actor = os.environ.get("SUDO_USER") or os.environ.get("USER") or str(os.getuid())

    def phase(name: str, status: str, detail: str) -> None:
        phases.append({"phase": name, "status": status, "detail": detail})
        app.live_log("refresh", f"{name}: {status} - {detail}")

    def finish(status: str, code: int, *, port: str = "", extra: Optional[Mapping[str, Any]] = None) -> int:
        payload = {"ok": status == "SUCCESS", "status": status, **facts, "port": port, "phases": phases, **(extra or {}),
                   "started_at": started, "finished_at": now()}
        app.state.record_audit_event("ap_refresh_finished", "ap-refresh", actor=actor, actor_uid=os.getuid(),
                                     target=f"{switch_ip}:{port or recorded_port}", result=status.lower(),
                                     detail={key: value for key, value in payload.items() if key != "ok"})
        write_record(path, {key: value for key, value in payload.items() if key != "ok"})
        app.emit(payload, opts, _render(app, payload))
        return code

    # 1. Is it there to watch?
    answered = False
    for _ in range(max(1, timings.initial_pings)):
        if ping_once(address):
            answered = True
            break
    if answered:
        phase("reachability", "PASS", f"{address} answers")
    elif even_if_unreachable:
        phase("reachability", "ATTENTION", f"{address} does not answer; carrying on (--even-if-unreachable)")
    else:
        phase("reachability", "BLOCKED", f"{address} does not answer; nothing was touched (add --even-if-unreachable to bounce it anyway)")
        return finish("BLOCKED", UNREACHABLE)

    notes: List[str] = []
    # The continuous ping starts now: the switch checks below run inside its
    # first 30 seconds rather than before them.
    monitor = PingMonitor(address, timings.interval).start()
    began = time.monotonic()
    try:
        with app.vault_session_scope(opts, minutes=30):
            # 2. Where the switch itself sees it (and, on AOS-S, how it powers it).
            switch_rows = [row for row in app.inventory_rows("", GlobalOptions(limit=1_000_000)) if row.get("kind") == "device"]
            switch_keys = known_switch_keys(switch_rows)
            ap_mac = normalize_mac(ap.get("mac"))
            read = read_switch(app, device, timeout, switch_keys, {key: address for key in (name_key(ap_name), ap_mac) if key},
                               extra_commands=[POE_BRIEF] if family == "aruba-aos-switch" else [])
            if read.get("error"):
                phase("find", "BLOCKED", f"could not read {switch_name}: {read['error']}; nothing was touched")
                return finish("BLOCKED", PARTIAL)
            found = locate(read, ap, address, switch_keys)
            ports: Dict[str, str] = found["ports"]
            evidence = ""
            if len(ports) > 1:
                phase("find", "BLOCKED", f"{switch_name} shows {ap_name} on {len(ports)} ports ({', '.join(ports.values())}); nothing was touched")
                return finish("BLOCKED", PARTIAL)
            if ports:
                port_key, port = next(iter(ports.items()))
                evidence = "CDP/LLDP"
            else:
                port_key, port = normalize_interface(recorded_port), recorded_port
                command = PORT_MAC_COMMANDS.get(family, "")
                macs: List[str] = []
                if recorded_port and command and ap_mac:
                    outputs = app.capture_batch(switch_ip, [command.format(interface=recorded_port)], timeout)
                    macs = port_macs(outputs[0][1] if outputs else "")
                if ap_mac and ap_mac in macs:
                    evidence = "MAC table"
                else:
                    phase("find", "BLOCKED", f"{switch_name} does not show {ap_name} on any port (no CDP/LLDP record"
                          + (f", and its MAC is not on port {recorded_port}" if recorded_port else "") + "); nothing was touched")
                    return finish("BLOCKED", PARTIAL)
            if not PORT_NAME.fullmatch(port or ""):
                phase("find", "BLOCKED", f"port name {port!r} is not one Netrune will configure; nothing was touched")
                return finish("BLOCKED", PARTIAL)
            others = found["others"](port_key)
            if others:
                phase("find", "BLOCKED", f"port {port} also has " + ", ".join(found["describe"](record) for record in others[:3])
                      + "; it looks like more than an AP port, so nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            platforms = [str(record.get("platform") or "") for record in found["records"]]
            if found["records"] and not any(is_cisco_ap(text) for text in platforms):
                phase("find", "BLOCKED", f"the neighbour on port {port} reports '{platforms[0] or 'no platform'}', not a Cisco AP; nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            moved = recorded_port and normalize_interface(recorded_port) != port_key
            phase("find", "PASS", f"{ap_name} on port {port} ({evidence}"
                  + (f", platform {next((text for text in platforms if text), '')}" if found["records"] else ", Cisco by Netrune's records")
                  + ")" + (f"; the record said port {recorded_port}" if moved else ""))
            if moved:
                notes.append(f"{ap_name} was recorded on port {recorded_port} but {switch_name} shows it on {port}; the switch was followed.")

            # 3. The port as it is, from a backup taken now.
            before = backup(app, switch_ip, opts)
            if not before["ok"]:
                phase("backup", "BLOCKED", f"backup failed ({before['error']}); nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            settings = port_settings(family, before["config"], port)
            if not settings["found"]:
                phase("backup", "BLOCKED", f"the backup has no 'interface {port}' block; nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            if settings["admin_down"]:
                phase("backup", "BLOCKED", f"port {port} is administratively down already; bouncing it would turn it on, so nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            if settings["lag"]:
                phase("backup", "BLOCKED", f"port {port} is in a link aggregation ({settings['lag']}); nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            if settings.get("refuse"):
                phase("backup", "BLOCKED", settings["refuse"] + "; nothing was touched")
                return finish("BLOCKED", PARTIAL, port=port)
            notes.extend(settings["notes"])
            phase("backup", "PASS", f"{before['status'] or 'captured'} {before['path']}; port {port}: "
                  + ("; ".join(settings["lines"][:6]) or "default settings"))
            facts["poe"] = settings["poe"]
            if settings["poe"] != "none":
                # The bounce is a power cycle here: PoE must be what powers the AP.
                table = (read.get("extra") or {}).get(POE_BRIEF, "")
                if not table:
                    outputs = app.capture_batch(switch_ip, [POE_BRIEF], timeout)
                    table = outputs[0][1] if outputs else ""
                power = poe_port_state(table, port)
                if not power or not power["enabled"] or power["status"] != "Delivering":
                    seen = "no row for it" if not power else f"enabled {'yes' if power['enabled'] else 'no'}, {power['status'] or 'status unread'}"
                    phase("power", "BLOCKED", f"port {port} is not delivering PoE ({seen}), so cycling PoE would not restart the AP; nothing was touched")
                    return finish("BLOCKED", PARTIAL, port=port)
                phase("power", "PASS", f"port {port} delivering PoE" + (f" ({power['draw']})" if power["draw"] else ""))

            # 4. The bounce, 30 seconds into the ping.
            _wait(began + timings.baseline, timings,
                  tick=lambda: app.live_log("refresh", f"pinging {address}: {monitor.counts(began, time.monotonic())[1]} of "
                                                       f"{monitor.counts(began, time.monotonic())[0]} answered; the port goes down at {_ago(timings.baseline)}"))
            sent, replies = monitor.counts(began, time.monotonic())
            phase("baseline", "PASS" if replies else "ATTENTION", f"{replies} of {sent} pings answered before the bounce")
            cycle = app.legacy_cmd("netrune-control", "port-cycle", switch_ip, port, str(timings.down), settings["poe"])
            down_at = time.monotonic()
            app.live_log("refresh", f"turning port {port}'s PoE off for {timings.down}s" if settings["poe"] != "none"
                         else f"shutting port {port} for {timings.down}s")
            rc, out, err, interrupted = run_protected(app, cycle, timeout + timings.down, opts)
            up_at = time.monotonic()
            facts["port_down_seconds"] = round(up_at - down_at, 1)
            if rc != 0:
                phase("bounce", "FAILED", _last_line(err or out) or f"exit {rc}")
                restored = False
                for attempt in range(max(1, timings.restore_attempts)):
                    restore_rc, r_out, r_err, _ = run_protected(app, cycle + ["--restore-only"], timeout, opts)
                    if restore_rc == 0:
                        restored = True
                        break
                    time.sleep(timings.restore_pause)
                after_up = monitor.first_reply_after(down_at)
                if restored:
                    phase("restore", "PASS", f"port {port} " + ("PoE turned back on" if settings["poe"] != "none" else "brought back up") + " in a separate login")
                    return finish("FAILED", PARTIAL, port=port, extra={"notes": notes})
                manual = (f"Port {port} on {switch_name} ({switch_ip}) may still be " + ("without PoE" if settings["poe"] != "none" else "down") + ". Bring it back by hand:\n  "
                          + "\n  ".join(_manual_restore(family, port, settings["poe"])))
                phase("restore", "FAILED", f"could not log in again to bring port {port} back"
                      + ("; the AP answers, so it is probably up" if after_up else ""))
                return finish("FAILED", PARTIAL, port=port, extra={"notes": notes, "manual": manual})
            phase("bounce", "PASS", (f"port {port} PoE off and back on" if settings["poe"] != "none" else f"port {port} shut and back up")
                  + f" in {facts['port_down_seconds']:g}s (one login, nothing saved)")
            if interrupted:
                phase("return", "SKIPPED", "interrupted after the port came back; the AP was not watched")
                return finish("ATTENTION", PARTIAL, port=port, extra={"notes": notes})

            # 5. The port as it is now, read while the AP restarts.
            def port_now() -> Tuple[str, bool]:
                """How the port reads after the bounce: its PoE on AOS-S, its link on Cisco."""
                if settings["poe"] != "none":
                    outputs = app.capture_batch(switch_ip, [POE_BRIEF], timeout)
                    power = poe_port_state(outputs[0][1] if outputs else "", port)
                    if power and power["enabled"] and power["status"] == "Delivering":
                        return "PoE delivering again" + (f" ({power['draw']})" if power["draw"] else ""), True
                    if not power:
                        return "PoE state unread", False
                    return f"PoE {'enabled' if power['enabled'] else 'DISABLED'}, {power['status'] or 'status unread'}", False
                command = LINK_COMMANDS.get(family, "")
                if not command:
                    return "", True
                outputs = app.capture_batch(switch_ip, [command.format(interface=port)], timeout)
                text = outputs[0][1] if outputs else ""
                if _LINK_UP.search(text or ""):
                    return "link up", True
                return ("link state unread" if not text.strip() else "link not up"), False

            app.live_log("refresh", f"backing up {switch_name} again while {ap_name} restarts")
            after = backup(app, switch_ip, opts)
            changes: List[str] = []
            reading, reads_well = "", False
            if after["ok"]:
                now_settings = port_settings(family, after["config"], port)
                changes = ([f"-{line}" for line in settings["lines"] if line not in now_settings["lines"]]
                           + [f"+{line}" for line in now_settings["lines"] if line not in settings["lines"]])
                if not changes:
                    reading, reads_well = port_now()

            # 6. Back?
            def waiting() -> None:
                last = monitor.last_reply()
                app.live_log("refresh", f"waiting for {address}: port up {_ago(time.monotonic() - up_at)} ago, "
                                        f"last reply {_ago(time.monotonic() - last) + ' ago' if last else 'none'}")
            back = _wait(up_at + timings.return_window, timings, done=lambda: monitor.first_reply_after(up_at) is not None, tick=waiting)
            returned_at = monitor.first_reply_after(up_at)
            went_dark = monitor.went_dark(down_at, returned_at or time.monotonic())
            if not back or returned_at is None:
                phase("return", "FAILED", f"{address} did not answer within {_ago(timings.return_window)} of the port coming back")
                status = "FAILED"
            else:
                phase("return", "PASS" if went_dark else "ATTENTION",
                      f"answering again {_ago(returned_at - up_at)} after the port came back"
                      + ("" if went_dark else "; it never stopped answering, so the bounce may not have reached it"))
                status = "SUCCESS" if went_dark else "ATTENTION"
                if after["ok"] and not changes and not reads_well:
                    # Read too early (a Cisco AP brings its link up part-way
                    # through booting); it answers now, so read once more.
                    reading, reads_well = port_now()
            if not after["ok"]:
                phase("verify", "ATTENTION", f"could not back up again to check the port ({after['error']})")
                status = "FAILED" if status == "FAILED" else "ATTENTION"
            elif changes:
                phase("verify", "ATTENTION", f"port {port} changed: " + "; ".join(changes) + " (not saved, so a reload reverts it)")
                status = "FAILED" if status == "FAILED" else "ATTENTION"
            else:
                phase("verify", "PASS" if reads_well else "ATTENTION",
                      f"port {port} configuration unchanged" + (f"; {reading}" if reading else ""))
                if not reads_well:
                    status = "FAILED" if status == "FAILED" else "ATTENTION"
            facts["ping"] = {"sent": len(monitor.snapshot()), "answered": sum(ok for _, ok in monitor.snapshot()),
                             "returned_after_s": None if returned_at is None else round(returned_at - up_at, 1)}
    finally:
        monitor.stop()

    if returned_at is None:
        phase("controller", "SKIPPED", "the AP did not come back; the controller was not asked")
        return finish(status, PARTIAL, port=port, extra={"notes": notes})

    # 7. The rest needs no switch: hand it to the background, or keep it here.
    wall = time.time() - time.monotonic()
    record = {key: value for key, value in facts.items()}
    record.update({"status": "WATCHING", "port": port, "phases": phases, "notes": notes, "started_at": started,
                   "profile": str(getattr(app.paths, "profile", "") or ""), "pid": None,
                   "watch": {"ap": {"name": ap_name, "mac": str(ap.get("mac") or "")}, "address": address,
                             "status": status, "actor": actor, "target": f"{switch_ip}:{port}",
                             "down_at": down_at + wall, "up_at": up_at + wall, "returned_at": returned_at + wall,
                             "until": returned_at + wall + max(timings.steady, timings.controller_wait),
                             "timings": asdict(timings)}})
    write_record(path, record)
    if wait:
        return complete(app, path, opts=opts, background=False)
    background = {"record": str(path), "log": str(path.with_suffix(".log")), "status_command": f"netrune ap refresh {ap_name} --last"}
    payload = {**{key: value for key, value in record.items() if key not in {"watch", "pid"}}, "ok": status == "SUCCESS"}
    # The bounce is on the audit trail before the background half can finish it.
    app.state.record_audit_event("ap_refresh_watching", "ap-refresh", actor=actor, actor_uid=os.getuid(),
                                 target=f"{switch_ip}:{port}", result="watching",
                                 detail={**{key: value for key, value in payload.items() if key != "ok"}, "background": background})
    payload["background"] = {"pid": spawn_watch(app, path), **background}
    text = _render(app, payload)
    text += (f"\n{ap_name} answers again, so this terminal is free. In the background Netrune watches it for "
             f"{_ago(timings.steady)} and asks the Cisco WLC, for up to {_ago(timings.controller_wait)}, whether it rejoined. "
             f"A desktop notice gives the result; so does: netrune ap refresh {ap_name} --last")
    app.emit(payload, opts, text)
    return SUCCESS if status == "SUCCESS" else PARTIAL


def complete(app: Any, path: Path, timings: Optional[Timings] = None, opts: Any = None, background: bool = True) -> int:
    """The second half of a refresh: a steady ping and the controller's word.

    Runs in the background process `spawn_watch` starts, or inline under
    `--wait`. Needs no switch and no vault: pings, and SNMP to the WLC."""
    from netops_platform.core import GlobalOptions, PARTIAL, SUCCESS, VALIDATION, now
    path = Path(path)
    record = read_record(path)
    watch = record.get("watch") if record.get("status") == "WATCHING" else None
    if not isinstance(watch, dict):
        print(f"ap refresh: nothing to watch in {path}", file=sys.stderr)
        return VALIDATION
    opts = opts or GlobalOptions(profile=str(record.get("profile") or ""))
    if timings is None:
        known = set(asdict(TIMINGS))
        timings = Timings(**{key: value for key, value in (watch.get("timings") or {}).items() if key in known})
    if background:
        record["pid"] = os.getpid()
        write_record(path, record)
    phases: List[Dict[str, Any]] = list(record.get("phases") or [])
    notes: List[str] = list(record.get("notes") or [])
    ap = watch.get("ap") or {}
    ap_name = str(ap.get("name") or record.get("ap") or "")
    address = str(watch.get("address") or record.get("address") or "")

    def phase(name: str, status: str, detail: str) -> None:
        phases.append({"phase": name, "status": status, "detail": detail})
        app.live_log("refresh", f"{name}: {status} - {detail}")

    monitor = PingMonitor(address, timings.interval).start()
    began = time.monotonic()
    wall = time.time() - began
    returned_at = float(watch.get("returned_at") or time.time()) - wall
    # At least a few probes, even if this half started late.
    steady_end = max(returned_at + timings.steady, began + 3 * timings.interval)
    deadline = returned_at + timings.controller_wait
    state: Dict[str, Any] = {}
    asked = steady_over = False
    next_ask = last_tick = began
    try:
        while True:
            moment = time.monotonic()
            if not asked or (not state.get("rejoined") and state.get("available", True) and moment < deadline and moment >= next_ask):
                state = controller_state(app, ap, opts)
                age = time.time() - float(watch.get("down_at") or time.time())
                state["rejoined"] = bool(state.get("joined") and state.get("join_uptime_s") is not None and state["join_uptime_s"] <= age + 5)
                state["rebooted"] = bool(state.get("uptime_s") is not None and state["uptime_s"] <= age + 5)
                asked = True
                next_ask = time.monotonic() + timings.controller_poll
                if not state["rejoined"] and state.get("available", True) and next_ask < deadline:
                    app.live_log("refresh", f"the controller does not list {ap_name} as rejoined yet "
                                            f"({state.get('error') or state.get('detail') or 'joined before the bounce'}); "
                                            f"asking again in {_ago(timings.controller_poll)}")
            if not steady_over and time.monotonic() >= steady_end:
                monitor.stop()
                steady_over = True
            if steady_over and (state.get("rejoined") or not state.get("available", True) or time.monotonic() >= deadline):
                break
            if time.monotonic() - last_tick >= timings.progress_every:
                last_tick = time.monotonic()
                sent, replies = monitor.counts(began, last_tick)
                app.live_log("refresh", f"watching {address}: {replies} of {sent} answered since it came back")
            wake = min(next_ask if not state.get("rejoined") else deadline, steady_end if not steady_over else deadline)
            time.sleep(max(0.01, min(0.25, timings.interval / 2, wake - time.monotonic())))
    finally:
        monitor.stop()

    status = str(watch.get("status") or "ATTENTION")
    sent, replies = monitor.counts(began, steady_end)
    steady = bool(sent) and replies / sent >= 0.9
    phase("steady", "PASS" if steady else "ATTENTION", f"{replies} of {sent} pings answered over {_ago(timings.steady)}")
    if not steady:
        status = "FAILED" if status == "FAILED" else "ATTENTION"
    if not state.get("available", True):
        phase("controller", "SKIPPED", f"not asked: {state.get('error')}")
        status = "FAILED" if status == "FAILED" else "ATTENTION"
    elif state.get("rejoined"):
        phase("controller", "PASS", f"joined {_ago(state['join_uptime_s'])} ago"
              + ("; it restarted with the bounce" if state["rebooted"] else "; it rejoined without restarting"))
    else:
        reason = state.get("error") or ("listed, but joined before the bounce" if state.get("joined")
                                        else state.get("detail") or "not joined")
        phase("controller", "ATTENTION", f"not rejoined {_ago(timings.controller_wait)} after it came back: {reason}")
        status = "FAILED" if status == "FAILED" else "ATTENTION"
    if status == "SUCCESS" and state.get("rejoined") and not state.get("rebooted"):
        notes.append("The controller shows the AP rejoined but not restarted: the port's PoE may have stayed on.")

    ping = dict(record.get("ping") or {})
    ping["steady"] = {"sent": sent, "answered": replies}
    payload = {key: value for key, value in record.items() if key not in {"watch", "pid"}}
    payload.update({"ok": status == "SUCCESS", "status": status, "phases": phases, "notes": notes, "ping": ping,
                    "controller": state, "finished_at": now(), "background": background})
    app.state.record_audit_event("ap_refresh_finished", "ap-refresh", actor=str(watch.get("actor") or ""), actor_uid=os.getuid(),
                                 target=str(watch.get("target") or ""), result=status.lower(),
                                 detail={key: value for key, value in payload.items() if key != "ok"})
    write_record(path, {key: value for key, value in payload.items() if key != "ok"})
    text = _render(app, payload)
    if background:
        print(text, flush=True)
        verdict = {"steady": phases[-2]["detail"], "controller": phases[-1]["detail"]}
        notify_result(f"AP refresh {status}: {ap_name}",
                      f"Pings: {verdict['steady']}. Controller: {verdict['controller']}."[:220])
    else:
        app.emit(payload, opts, text)
    return SUCCESS if status == "SUCCESS" else PARTIAL


def _manual_restore(family: str, port: str, poe: str) -> List[str]:
    if family == "cisco-ios":
        return ["configure terminal", f"interface {port}", "no shutdown", "end"]
    return ["configure", f"interface {port}", poe if poe != "none" else "power-over-ethernet", "end",
            f"show power-over-ethernet brief   (port {port} should read Delivering)"]


def main(argv: Optional[List[str]] = None) -> int:
    """`python -m netops_platform.ap_refresh --complete <record>`: the background half."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2 or args[0] != "--complete":
        print("usage: python -m netops_platform.ap_refresh --complete <record.json>", file=sys.stderr)
        return 2
    # Under -m this file runs as __main__; work through the package's own copy.
    from netops_platform import ap_refresh as module
    from netops_platform.core import App, GlobalOptions, installation_root, synchronize_environment_aliases
    synchronize_environment_aliases()
    path = Path(args[1])
    profile = str(module.read_record(path).get("profile") or "")
    app = App(installation_root(), profile=profile)
    return module.complete(app, path, opts=GlobalOptions(profile=profile))


if __name__ == "__main__":
    raise SystemExit(main())
