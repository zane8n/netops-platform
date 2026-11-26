"""`netrune ap refresh`: bounce a Cisco AP's switch port under a continuous ping.

Nothing here reaches a network, a vault, or a real switch: the switch, the
ping, the backups, and the controller are fakes driven by one small model of
a port and the AP behind it.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import netops_core as netops

from netops_platform import ap_refresh, devices, wlc


ROOT = Path(__file__).resolve().parents[1]
FAST = ap_refresh.Timings(baseline=0.15, down=10, return_window=1.5, steady=0.25, controller_wait=0.3,
                          controller_poll=0.05, interval=0.01, initial_pings=2, progress_every=100,
                          restore_attempts=2, restore_pause=0.01)
RADIO = "120.17.157.233.236.64"

ARUBA_CONFIG = """; J9985A Configuration Editor; Created on release #WC.16.11.0012
hostname "SITE-A-BLDG2-SW01"
trunk 9-10 trk1 lacp
interface 1
   name "SITE-A-AP40"
   power-over-ethernet critical
   untagged vlan 112
   exit
interface 2
   disable
   exit
interface 9
   exit
"""

# AOS-S `show power-over-ethernet brief`, as a 2930F prints it.
POE_BRIEF = """
 Status and Configuration Information

  Available: 136 W  Used: 34 W  Remaining: 102 W

 PoE    Pwr  Pwr      Pre-std Alloc Alloc  PSE Pwr PD Pwr  PoE Port     PLC PLC
 Port   Enab Priority Detect  Cfg   Actual Rsrvd   Draw    Status       Cls Type
 ------ ---- -------- ------- ----- ------ ------- ------- ------------ --- ----
 1      Yes  low      off     usage lldp   5.7 W   5.5 W   Delivering   4    2
 2      Yes  low      off     usage lldp   14.3 W  12.7 W  Delivering   4    2
 3      Yes  low      off     usage lldp   14.0 W  12.4 W  Delivering   4    2
 4      Yes  low      off     usage usage  0.0 W   0.0 W   Searching    0    -
 5      No   low      off     usage usage  0.0 W   0.0 W   Disabled     0    -


 Refer to command's help option for field definitions
"""

CISCO_CONFIG = """!
! Last configuration change at {stamp}
hostname SITE-A-CORE-SW01
!
interface GigabitEthernet1/0/6
 switchport trunk native vlan 112
 switchport trunk allowed vlan 104,108,112
 switchport mode trunk
 power inline port priority high
 power inline static
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/7
 channel-group 1 mode active
!
end
"""


def record(port, name="SITE-A-AP40", ip="192.0.2.40", platform="cisco C9124AXE-ROW", mac=""):
    return {"local_port": port, "remote_name": name, "remote_ip": ip, "remote_mac": mac, "platform": platform,
            "capabilities": "Trans-Bridge", "protocol": "cdp"}


class FakeNetwork:
    """One switch port and the AP behind it, as the refresh sees them."""

    def __init__(self, test, *, family="aruba", config=ARUBA_CONFIG, boot=0.05, comes_back=True, joined_after=True,
                 cycle_rc=0, restore_rc=0, after_config=None, records=None, reachable=True, poe_brief=POE_BRIEF,
                 links=None):
        self.test, self.family, self.config, self.after_config = test, family, config, after_config
        self.boot, self.comes_back, self.joined_after = boot, comes_back, joined_after
        self.cycle_rc, self.restore_rc, self.reachable, self.poe_brief = cycle_rc, restore_rc, reachable, poe_brief
        self.records = records if records is not None else [record("1")]
        self.down_since = None
        self.up_at = None
        self.cycles, self.restores, self.backups, self.reads = [], [], 0, []
        self.links = list(links or [])
        self.extra, self.first_ping, self.first_read, self.cycle_at = [], None, None, None
        self.lock = threading.Lock()

    # The AP answers while its port is up, a moment after it comes back.
    def ping(self, address):
        with self.lock:
            self.first_ping = self.first_ping or time.monotonic()
            if self.down_since is not None:
                return False
            if self.up_at is not None:
                return self.comes_back and time.monotonic() - self.up_at >= self.boot
            return self.reachable

    def run_protected(self, app, command, timeout, opts):
        restore = "--restore-only" in command
        (self.restores if restore else self.cycles).append(command)
        if restore:
            return self.restore_rc, "", "" if self.restore_rc == 0 else "[ERR ] SSH transport failed", False
        with self.lock:
            self.down_since = self.cycle_at = time.monotonic()
        time.sleep(0.03)
        with self.lock:
            self.down_since = None
            self.up_at = time.monotonic()
        return self.cycle_rc, "[OK  ] Port cycle completed.", "" if self.cycle_rc == 0 else "[ERR ] The switch rejected a port-cycle command.", False

    def read_switch(self, app, device, timeout, switches=None, ap_addresses=None, extra_commands=()):
        self.first_read = self.first_read or time.monotonic()
        self.reads.append(device.get("ip"))
        self.extra.extend(extra_commands)
        return {"switch_ip": device.get("ip"), "switch_name": device.get("hostname"), "family": self.family,
                "records": [dict(item) for item in self.records], "error": "",
                "extra": {command: self.poe_brief for command in extra_commands}}

    def capture(self, command, timeout=120, opts=None, extra_env=None):
        name = Path(command[0]).name
        if name == "netrune-control" and command[1] == "backup":
            self.backups += 1
            text = self.config if self.backups == 1 or self.after_config is None else self.after_config
            text = text.replace("{stamp}", str(self.backups))
            path = Path(self.test.temp.name) / f"backup-{self.backups}.conf"
            path.write_text(text, encoding="utf-8")
            self.test.app.state.execute(
                "INSERT INTO backup_history(created_at,device_ip,hostname,path,sha256,changed,size_bytes,status,message) VALUES(?,?,?,?,?,?,?,?,?)",
                (int(time.time()), command[2], "sw", str(path), "x", 1, len(text), "saved", "running-config captured"))
            return 0, "[OK  ] Backup saved", ""
        if name == "netrune-discovery" and command[1] == "--wlc-ap-state":
            lines = [f'.1.3.6.1.4.1.14179.2.2.1.1.3.{RADIO} = STRING: "{command[2]}"']
            if self.joined_after is not None:
                ticks = 300 if self.joined_after else 9_000_000
                lines += [f".1.3.6.1.4.1.14179.2.2.1.1.6.{RADIO} = INTEGER: 1",
                          f".1.3.6.1.4.1.14179.2.2.1.1.19.{RADIO} = IpAddress: 192.0.2.40",
                          f".1.3.6.1.4.1.9.9.513.1.1.1.1.6.{RADIO} = Timeticks: ({ticks}) 0:00:03.00",
                          f".1.3.6.1.4.1.9.9.513.1.1.1.1.7.{RADIO} = Timeticks: ({ticks}) 0:00:03.00"]
            else:
                lines = ['.1.3.6.1.4.1.14179.2.2.1.1.3.1.2.3.4.5.6 = STRING: "SOME-OTHER-AP"']
            return 0, "\n".join(lines) + "\n", ""
        raise AssertionError(f"unexpected helper call: {command}")

    def capture_batch(self, target, commands, timeout=120, opts=None, extra_env=None):
        self.reads.extend(commands)
        out = []
        for command in commands:
            if command == "show power-over-ethernet brief":
                out.append((command, self.poe_brief))
            elif command.startswith("show mac"):
                out.append((command, "02bb00-000040    112  1\n"))
            elif "brief" in command:
                out.append((command, "  1   100/1000T | No  Yes  Up  1000FDx\n"))
            else:
                link = self.links.pop(0) if self.links else "connected"
                out.append((command, f"Gi1/0/6  AP  {link}  trunk  a-full a-1000\n"))
        return out


class ApRefreshTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.env = mock.patch.dict(os.environ, {
            "NETOPS_CONFIG_DIR": str(base / "config"), "NETOPS_CACHE_DIR": str(base / "cache"),
            "NETOPS_STATE_DIR": str(base / "state"), "NETOPS_DATA_DIR": str(base / "data"),
            "NETOPS_SQLITE_DB": str(base / "cache" / "netops.sqlite3"), "NETOPS_BACKUP_DIR": str(base / "backups"),
            "NETOPS_PROGRESS": "0", "NETRUNE_NOTIFY": "0",
        }, clear=False)
        self.env.start()
        self.app = netops.App(ROOT)
        self.app.config.public["device_writes_enabled"] = "true"
        seen = int(time.time()) - 600
        for ip, name, platform, model in (("192.0.2.10", "SITE-A-CORE-SW01", "Cisco IOS", "C9200-24PXG"),
                                          ("192.0.2.11", "SITE-A-BLDG2-SW01", "Aruba AOS-S", "2930F-8G-PoE+-2SFP+")):
            self.app.state.execute("INSERT INTO devices(ip,hostname,platform,model,serial,mac,source,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (ip, name, platform, model, "", "", "SSH", seen, "ONLINE"))
        for ip, name, switch_ip, switch_name, port, mac in (
                ("192.0.2.40", "SITE-A-AP40", "192.0.2.11", "SITE-A-BLDG2-SW01", "1", "02bb00000040"),
                ("192.0.2.41", "SITE-A-AP41", "192.0.2.10", "SITE-A-CORE-SW01", "Gi1/0/6", "02bb00000041")):
            self.app.state.execute("INSERT INTO aps(ip,name,platform,switch_ip,switch_name,switch_port,mac,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (ip, name, "Cisco C9124AXE-ROW", switch_ip, switch_name, port, mac, seen, "ONLINE"))

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = self.app.dispatch([*args, "--plain", "--no-color"])
        return code, out.getvalue()

    def refresh(self, network, *args):
        """One run. The background half runs inline, in place of the process
        `spawn_watch` would start, and its desktop notice is recorded."""
        self.spawned, self.notices = [], []

        def spawn(app, path):
            self.spawned.append(path)
            ap_refresh.complete(app, path)
            return 4242

        def notice(title, body):
            self.notices.append((title, body))
            return True

        with mock.patch.object(ap_refresh, "TIMINGS", FAST), \
                mock.patch.object(ap_refresh, "spawn_watch", spawn), \
                mock.patch.object(ap_refresh, "notify_result", notice), \
                mock.patch.object(ap_refresh, "ping_once", network.ping), \
                mock.patch.object(ap_refresh, "run_protected", network.run_protected), \
                mock.patch.object(ap_refresh, "read_switch", network.read_switch), \
                mock.patch.object(self.app, "capture", network.capture), \
                mock.patch.object(self.app, "capture_batch", network.capture_batch), \
                mock.patch.object(self.app, "vault_session_scope", lambda opts, minutes=30, desktop_prompt=False: contextlib.nullcontext(False)):
            return self.run_cli("ap", "refresh", *args)

    def audit(self):
        rows = self.app.state.rows("SELECT * FROM audit_events WHERE action='ap-refresh' ORDER BY id")
        return [dict(row, detail=json.loads(row["detail_json"] or "{}")) for row in rows]

    # ------------------------------------------------------------------

    def test_aruba_ap_is_power_cycled_with_its_poe_line_and_nothing_is_saved(self):
        network = FakeNetwork(self)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("AP refresh WATCHING: SITE-A-AP40 (192.0.2.40) on SITE-A-BLDG2-SW01 port 1", output)
        self.assertIn("this terminal is free", output)
        self.assertIn("AP refresh SUCCESS: SITE-A-AP40 (192.0.2.40) on SITE-A-BLDG2-SW01 port 1", output)
        self.assertEqual(len(self.spawned), 1)
        self.assertEqual(self.notices[-1][0], "AP refresh SUCCESS: SITE-A-AP40")
        self.assertIn("it restarted with the bounce", self.notices[-1][1])
        # The PoE table rides along in the neighbour login; only the check after the bounce reads it again.
        self.assertEqual(network.extra, ["show power-over-ethernet brief"])
        self.assertEqual(network.reads.count("show power-over-ethernet brief"), 1)
        # The ping runs while the switch is checked, and the port goes down 30 s (here 0.15 s) into it.
        self.assertLess(network.first_ping, network.first_read)
        self.assertGreaterEqual(network.cycle_at - network.first_ping, FAST.baseline)
        self.assertEqual(len(network.cycles), 1)
        cycle = network.cycles[0]
        self.assertEqual(cycle[1:], ["port-cycle", "192.0.2.11", "1", "10", "power-over-ethernet critical"])
        self.assertEqual(network.restores, [])
        self.assertEqual(network.backups, 2)
        for phase in ("reachability", "find", "backup", "power", "baseline", "bounce", "return", "steady", "verify", "controller"):
            self.assertRegex(output, rf"{phase}\s+PASS")
        self.assertIn("port 1 delivering PoE (5.5 W)", output)
        self.assertIn("port 1 PoE off and back on", output)
        self.assertIn("configuration unchanged; PoE delivering again (5.5 W)", output)
        self.assertIn("it restarted with the bounce", output)
        events = self.audit()
        self.assertEqual([event["result"] for event in events], ["watching", "success"])
        event = events[-1]
        self.assertEqual((event["target"], event["result"]), ("192.0.2.11:1", "success"))
        self.assertEqual(event["detail"]["poe"], "power-over-ethernet critical")
        code, output = self.run_cli("ap", "refresh", "SITE-A-AP40", "--last")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("AP refresh SUCCESS: SITE-A-AP40", output)
        self.assertRegex(output, r"controller\s+PASS")
        self.assertIn("finished", output)

    def test_cisco_trunk_port_is_shut_without_touching_power_inline(self):
        network = FakeNetwork(self, family="cisco", config=CISCO_CONFIG, after_config=CISCO_CONFIG,
                              records=[record("GigabitEthernet1/0/6", name="SITE-A-AP41", ip="192.0.2.41")])
        code, output = self.refresh(network, "SITE-A-AP41", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        # A FlexConnect AP sits on a trunk; that alone is no reason to refuse.
        self.assertEqual(network.cycles[0][1:], ["port-cycle", "192.0.2.10", "Gi1/0/6", "10", "none"])
        # The Cisco header line changes on every config change; the port's own block does not.
        self.assertIn("configuration unchanged; link up", output)
        self.assertNotIn("show power-over-ethernet brief", network.reads + network.extra)

    def test_a_cisco_link_read_while_the_ap_boots_is_read_again_once_it_answers(self):
        network = FakeNetwork(self, family="cisco", config=CISCO_CONFIG, after_config=CISCO_CONFIG, links=["notconnect"],
                              records=[record("GigabitEthernet1/0/6", name="SITE-A-AP41", ip="192.0.2.41")])
        code, output = self.refresh(network, "SITE-A-AP41", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("verify: PASS - port Gi1/0/6 configuration unchanged; link up", output)
        self.assertEqual(sum(1 for command in network.reads if command.startswith("show interfaces")), 2)

    def test_an_unreachable_ap_is_left_alone_unless_asked(self):
        network = FakeNetwork(self, reachable=False)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.UNREACHABLE, output)
        self.assertIn("does not answer; nothing was touched", output)
        self.assertEqual((network.reads, network.cycles, network.backups), ([], [], 0))
        self.assertEqual(self.audit()[-1]["result"], "blocked")
        network = FakeNetwork(self, reachable=False)
        code, output = self.refresh(network, "SITE-A-AP40", "--even-if-unreachable", "--confirm")
        self.assertEqual(len(network.cycles), 1, output)
        self.assertRegex(output, r"reachability\s+ATTENTION")

    def test_the_switch_not_the_record_decides_the_port(self):
        network = FakeNetwork(self, records=[record("2"), record("5", name="SITE-A-AP55", ip="192.0.2.55")])
        # Port 2 is administratively down in the backup, so this one is refused at the backup step...
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertIn("the record said port 1", output)
        self.assertIn("administratively down already", output)
        self.assertEqual(network.cycles, [])
        # ...and a live port that is not shut is followed instead of the record.
        config = ARUBA_CONFIG.replace("interface 2\n   disable\n   exit\n", "interface 3\n   exit\n")
        network = FakeNetwork(self, config=config, records=[record("3")])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertEqual(network.cycles[0][3], "3")
        # AOS-S lists no block for a port at its defaults: PoE is on, so it is cycled and restored plainly.
        self.assertEqual(network.cycles[0][5], "power-over-ethernet")
        self.assertIn("was recorded on port 1 but SITE-A-BLDG2-SW01 shows it on 3", output)

    def test_refuses_a_port_shared_with_anything_else(self):
        network = FakeNetwork(self, records=[record("1"), record("1", name="SITE-A-BLDG3-SW01", ip="192.0.2.12",
                                                                       platform="cisco C9200L-24P-4G")])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.PARTIAL)
        self.assertIn("port 1 also has SITE-A-BLDG3-SW01", output)
        self.assertEqual((network.cycles, network.backups), ([], 0))

    def test_refuses_two_ports_a_lag_member_and_a_non_cisco_neighbour(self):
        network = FakeNetwork(self, records=[record("1"), record("4")])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertIn("on 2 ports (1, 4)", output)
        network = FakeNetwork(self, records=[record("9")])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertIn("is in a link aggregation (trk1)", output)
        network = FakeNetwork(self, family="cisco", config=CISCO_CONFIG, records=[record("GigabitEthernet1/0/7", name="SITE-A-AP41", ip="192.0.2.41")])
        code, output = self.refresh(network, "SITE-A-AP41", "--confirm")
        self.assertIn("link aggregation (channel-group 1 mode active)", output)
        network = FakeNetwork(self, records=[record("1", platform="Ruckus R650 Multimedia Hotzone Wireless AP")])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertIn("not a Cisco AP", output)
        self.assertEqual(network.cycles, [])

    def test_an_aruba_port_not_powering_the_ap_is_refused(self):
        network = FakeNetwork(self, poe_brief=POE_BRIEF.replace("5.5 W   Delivering", "0.0 W   Searching  "))
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.PARTIAL)
        self.assertIn("port 1 is not delivering PoE (enabled yes, Searching)", output)
        self.assertEqual(network.cycles, [])
        config = ARUBA_CONFIG.replace("   power-over-ethernet critical\n", "   no power-over-ethernet\n")
        network = FakeNetwork(self, config=config)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertIn("PoE is off on port 1 (no power-over-ethernet)", output)
        self.assertEqual(network.cycles, [])

    def test_mac_table_is_the_fallback_when_cdp_and_lldp_say_nothing(self):
        network = FakeNetwork(self, records=[])
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("SITE-A-AP40 on port 1 (MAC table, Cisco by Netrune's records)", output)
        self.assertIn("show mac-address 1", network.reads)

    def test_a_failed_bounce_brings_the_port_back_in_another_login(self):
        network = FakeNetwork(self, cycle_rc=1)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.PARTIAL)
        self.assertRegex(output, r"bounce\s+FAILED")
        self.assertRegex(output, r"restore\s+PASS")
        self.assertEqual(network.restores[0][-1], "--restore-only")
        network = FakeNetwork(self, cycle_rc=1, restore_rc=1)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(len(network.restores), FAST.restore_attempts)
        self.assertIn("may still be without PoE. Bring it back by hand:", output)
        self.assertIn("power-over-ethernet critical", output)
        self.assertEqual(self.audit()[-1]["result"], "failed")

    def test_an_ap_that_never_answers_again_fails_and_the_controller_is_not_asked(self):
        network = FakeNetwork(self, comes_back=False)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.PARTIAL)
        self.assertRegex(output, r"return\s+FAILED")
        self.assertRegex(output, r"controller\s+SKIPPED")

    def test_a_port_whose_configuration_moved_is_attention(self):
        changed = ARUBA_CONFIG.replace("   power-over-ethernet critical\n", "")
        network = FakeNetwork(self, after_config=changed)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.PARTIAL)
        self.assertIn("port 1 changed: -power-over-ethernet critical (not saved, so a reload reverts it)", output)

    def test_an_ap_still_off_the_controller_is_attention(self):
        network = FakeNetwork(self, joined_after=False)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        # The command itself ended well: the AP answered. The background half reports the rest.
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("not rejoined 0s after it came back: listed, but joined before the bounce", output)
        self.assertEqual(self.audit()[-1]["result"], "attention")
        self.assertEqual(self.notices[-1][0], "AP refresh ATTENTION: SITE-A-AP40")
        code, output = self.run_cli("ap", "refresh", "SITE-A-AP40", "--last")
        self.assertEqual(code, netops.PARTIAL, output)
        network = FakeNetwork(self, joined_after=None)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm", "--wait")
        self.assertEqual(code, netops.PARTIAL, output)
        self.assertIn("not listed by the controller", output)

    def test_wait_keeps_the_whole_refresh_in_the_terminal(self):
        network = FakeNetwork(self)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm", "--wait")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertEqual((self.spawned, self.notices), ([], []))
        self.assertNotIn("WATCHING", output)
        for phase in ("verify", "return", "steady", "controller"):
            self.assertRegex(output, rf"{phase}\s+PASS")
        self.assertEqual([event["result"] for event in self.audit()], ["success"])

    def test_a_refresh_still_being_watched_blocks_another_and_shows_in_last(self):
        path = ap_refresh.record_path(self.app, "SITE-A-AP40")
        ap_refresh.write_record(path, {"status": "WATCHING", "pid": 999999, "ap": "SITE-A-AP40", "address": "192.0.2.40",
                                       "switch": "SITE-A-BLDG2-SW01", "port": "1", "started_at": int(time.time()),
                                       "phases": [{"phase": "return", "status": "PASS", "detail": "answering again"}],
                                       "watch": {"until": int(time.time()) + 600}})
        network = FakeNetwork(self)
        with mock.patch.object(ap_refresh, "_watch_alive", lambda pid: True):
            code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
            self.assertEqual(code, netops.PARTIAL, output)
            self.assertIn("still being watched in the background; nothing was touched", output)
            self.assertEqual((network.reads, network.cycles), ([], []))
            code, output = self.refresh(network, "SITE-A-AP40", "--dry-run")
            self.assertIn("--confirm waits for it to finish", output)
            code, output = self.run_cli("ap", "refresh", "SITE-A-AP40", "--last")
            self.assertEqual(code, netops.SUCCESS, output)
            self.assertIn("Still being watched in the background (pid 999999)", output)
        # A watch whose process is gone is reported as stopped, and no longer blocks.
        code, output = self.run_cli("ap", "refresh", "SITE-A-AP40", "--last")
        self.assertEqual(code, netops.PARTIAL, output)
        self.assertIn("AP refresh STOPPED", output)
        self.assertFalse(ap_refresh._watch_alive(999999))
        code, output = self.run_cli("ap", "refresh", "SITE-A-AP99", "--last")
        self.assertEqual(code, netops.VALIDATION, output)

    def test_the_background_entry_point_starts_and_refuses_a_record_with_nothing_to_watch(self):
        path = ap_refresh.record_path(self.app, "SITE-A-AP40")
        ap_refresh.write_record(path, {"status": "SUCCESS", "ap": "SITE-A-AP40"})
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        result = subprocess.run([sys.executable, "-m", "netops_platform.ap_refresh", "--complete", str(path)], cwd=ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(result.returncode, netops.VALIDATION, result.stderr)
        self.assertIn("nothing to watch", result.stderr)
        self.assertEqual(ap_refresh.main(["--bogus"]), 2)

    def test_preview_touches_nothing_and_confirm_is_required(self):
        network = FakeNetwork(self)
        code, output = self.refresh(network, "SITE-A-AP40", "--dry-run")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertIn("Nothing is touched by this preview", output)
        self.assertIn("turn the port's PoE off for 10s (no power-over-ethernet) and back on", output)
        self.assertIn("the command ends there", output)
        self.assertEqual(ap_refresh.TIMINGS.controller_wait, 600)
        self.assertEqual((network.reads, network.cycles, network.backups), ([], [], 0))
        code, output = self.refresh(network, "SITE-A-AP40")
        self.assertEqual(code, netops.CONFIRM_REQUIRED)
        code, output = self.refresh(network, "NO-SUCH-AP", "--dry-run")
        self.assertEqual(code, netops.VALIDATION)
        code, output = self.refresh(network, "SITE-A-AP40", "--bogus", "--dry-run")
        self.assertEqual(code, netops.VALIDATION)

    def test_writes_disabled_or_an_unsupported_switch_is_refused(self):
        self.app.config.public["device_writes_enabled"] = "false"
        network = FakeNetwork(self)
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.UNSUPPORTED, output)
        self.assertEqual(network.cycles, [])
        self.app.config.public["device_writes_enabled"] = "true"
        self.app.state.execute("UPDATE devices SET platform='Aruba AOS-CX', model='6300M' WHERE ip='192.0.2.11'")
        code, output = self.refresh(network, "SITE-A-AP40", "--confirm")
        self.assertEqual(code, netops.UNSUPPORTED, output)

    def test_an_ap_known_only_from_the_controller_needs_a_switch(self):
        self.app.state.execute("UPDATE aps SET switch_ip='198.51.100.131', switch_name='Cisco-WLC', switch_port='not-joined' WHERE ip='192.0.2.40'")
        network = FakeNetwork(self)
        code, output = self.refresh(network, "SITE-A-AP40", "--dry-run")
        self.assertEqual(code, netops.VALIDATION)
        self.assertIn("only from the controller", output)
        code, output = self.refresh(network, "SITE-A-AP40", "--switch", "SITE-A-BLDG2-SW01", "--dry-run")
        self.assertEqual(code, netops.SUCCESS, output)


class PortSettingsTest(unittest.TestCase):
    def test_aos_s_blocks_lags_and_poe_lines(self):
        self.assertEqual(ap_refresh.interface_block(ARUBA_CONFIG, "1"),
                         ['name "SITE-A-AP40"', "power-over-ethernet critical", "untagged vlan 112"])
        self.assertIsNone(ap_refresh.interface_block(ARUBA_CONFIG, "17"))
        self.assertEqual(ap_refresh.aos_trunk_ports("trunk 9-10,A1-A2 trk1 lacp\n"), {"9": "trk1", "10": "trk1", "a1": "trk1", "a2": "trk1"})
        off = ap_refresh.port_settings("aruba-aos-switch", "interface 4\n   no power-over-ethernet\n   exit\n", "4")
        self.assertEqual(off["poe"], "none")
        self.assertIn("PoE is off", off["refuse"])
        odd = ap_refresh.port_settings("aruba-aos-switch", "interface 4\n   power-over-ethernet pre-std-detect\n   exit\n", "4")
        self.assertIn("does not write back", odd["refuse"])
        self.assertEqual(ap_refresh.port_settings("aruba-aos-switch", "", "7")["poe"], "power-over-ethernet")

    def test_aos_s_poe_table(self):
        self.assertEqual(ap_refresh.poe_port_state(POE_BRIEF, "1"), {"enabled": True, "status": "Delivering", "draw": "5.5 W"})
        self.assertEqual(ap_refresh.poe_port_state(POE_BRIEF, "4")["status"], "Searching")
        self.assertFalse(ap_refresh.poe_port_state(POE_BRIEF, "5")["enabled"])
        self.assertIsNone(ap_refresh.poe_port_state(POE_BRIEF, "9"))

    def test_cisco_blocks_match_short_and_long_names(self):
        block = ap_refresh.interface_block(CISCO_CONFIG, "Gi1/0/6")
        self.assertIn("power inline static", block)
        self.assertNotIn("channel-group 1 mode active", block)
        never = ap_refresh.port_settings("cisco-ios", "interface Gi1/0/2\n power inline never\n!\n", "GigabitEthernet1/0/2")
        self.assertEqual(never["poe"], "none")
        self.assertIn("power inline never", never["notes"][0])

    def test_cisco_ap_evidence(self):
        for text in ("cisco C9124AXE-ROW", "Cisco AP Software, ap1g8-k9w8 Version: 17.15.3.28", "cisco AIR-AP2802I-E-K9"):
            self.assertTrue(ap_refresh.is_cisco_ap(text), text)
        for text in ("Ruckus R650 Multimedia Hotzone Wireless AP", "cisco C9200L-24P-4G", "Cisco IP Phone 8841", ""):
            self.assertFalse(ap_refresh.is_cisco_ap(text), text)


class PortCycleStreamTest(unittest.TestCase):
    def plan(self, family, **values):
        return devices.driver_for(family=family).command_plan("port_cycle", writes_enabled=True, **values)

    def test_streams_hold_the_port_down_in_one_login_and_never_save(self):
        aruba = self.plan("aruba-aos-switch", interface="1", seconds=10, poe="power-over-ethernet critical")
        self.assertEqual(aruba[aruba.index("configure"):aruba.index("end") + 1],
                         ["configure", "interface 1", "no power-over-ethernet", "__NETRUNE_PAUSE__ 10",
                          "interface 1", "power-over-ethernet critical", "end"])
        # The link itself is never touched on AOS-S: the AP restarts by its power alone.
        self.assertFalse({"disable", "enable"} & set(aruba))
        cisco = self.plan("cisco-ios", interface="Gi1/0/6", seconds=10, poe="none")
        self.assertEqual(cisco[cisco.index("configure terminal"):cisco.index("end") + 1],
                         ["configure terminal", "interface Gi1/0/6", "shutdown", "__NETRUNE_PAUSE__ 10",
                          "interface Gi1/0/6", "no shutdown", "end"])
        restore = self.plan("aruba-aos-switch", interface="1", seconds=10, poe="power-over-ethernet", restore_only=True)
        self.assertEqual(restore[restore.index("configure"):restore.index("end") + 1],
                         ["configure", "interface 1", "power-over-ethernet", "end"])
        for stream in (aruba, cisco, restore):
            self.assertFalse(any("write" in line or "copy run" in line for line in stream), stream)

    def test_gates_and_inputs(self):
        cisco = devices.driver_for(family="cisco-ios")
        with self.assertRaises(devices.UnsupportedDeviceAction):
            cisco.command_plan("port_cycle", interface="Gi1/0/6", seconds=10, poe="none")
        with self.assertRaises(devices.UnsupportedDeviceAction):
            devices.driver_for(family="aruba-aos-cx").command_plan("port_cycle", writes_enabled=True, interface="1/1/1", seconds=10)
        for bad in ({"interface": "Gi1/0/6; reload", "seconds": 10}, {"interface": "Gi1/0/6", "seconds": 0},
                    {"interface": "Gi1/0/6", "seconds": 10, "poe": "power-over-ethernet"},
                    {"interface": "1", "seconds": 10, "poe": "power-over-ethernet always"},
                    {"interface": "1", "seconds": 10, "poe": "none"}):
            family = "aruba-aos-switch" if bad["interface"] == "1" else "cisco-ios"
            with self.assertRaises(ValueError, msg=bad):
                self.plan(family, **bad)

    def test_external_drivers_may_not_define_port_writes(self):
        registry = devices.REGISTRY.clone()
        loaded = mock.Mock()
        loaded.descriptor.load_status = "loaded"
        loaded.descriptor.group, loaded.descriptor.name = "netops.drivers", "evil"
        loaded.implementation = devices.DeviceDriver(
            family="evil-os", vendor="Evil", os_name="EvilOS", device_kind="switch", support_level="plugin",
            command_templates={"port_down": ("interface {interface}", "shutdown")}, source="plugin")
        reports = registry.load_python_plugins([loaded])
        self.assertNotEqual(registry.get("evil-os").family, "evil-os", reports)


class ControllerStateTest(unittest.TestCase):
    def test_one_ap_is_read_from_the_name_walk_and_its_row(self):
        text = "\n".join([
            f'.1.3.6.1.4.1.14179.2.2.1.1.3.{RADIO} = STRING: "SITE-A-AP40"',
            '.1.3.6.1.4.1.14179.2.2.1.1.3.1.2.3.4.5.6 = STRING: "SITE-A-AP41"',
            f".1.3.6.1.4.1.14179.2.2.1.1.6.{RADIO} = INTEGER: 1",
            f".1.3.6.1.4.1.14179.2.2.1.1.19.{RADIO} = IpAddress: 192.0.2.40",
            f".1.3.6.1.4.1.14179.2.2.1.1.33.{RADIO} = Hex-STRING: 02 BB 00 00 00 40 ",
            f".1.3.6.1.4.1.9.9.513.1.1.1.1.6.{RADIO} = Timeticks: (12000) 0:02:00.00",
            f".1.3.6.1.4.1.9.9.513.1.1.1.1.7.{RADIO} = Timeticks: (9000) 0:01:30.00",
        ])
        state = wlc.cisco_ap_state(text, "site-a-ap40")
        self.assertEqual((state.ip, state.uptime_s, state.join_uptime_s, state.detail), ("192.0.2.40", 120, 90, ""))
        self.assertEqual(wlc.cisco_ap_state(text, "", "02bb00000040").name, "SITE-A-AP40")
        self.assertIsNone(wlc.cisco_ap_state(text, "SITE-A-AP99"))


class PauseInWrapperTest(unittest.TestCase):
    """The pause line is a wait inside the login, never a command sent to the switch."""

    FAKE_SWITCH = r'''#!/usr/bin/env python3
import os, sys, time
log = open(os.environ["FAKE_SWITCH_LOG"], "a")
out = sys.stdout
out.write("SW01# "); out.flush()
buf = ""
while True:
    ch = os.read(0, 1).decode("latin-1")
    if not ch:
        break
    if ch in "\r\n":
        cmd = buf.strip(); buf = ""
        if not cmd:
            continue
        log.write(f"{time.monotonic():.3f} {cmd}\n"); log.flush()
        if cmd == "exit":
            break
        out.write(cmd + "\r\n" + "SW01(config)# "); out.flush()
    else:
        buf += ch
'''

    def test_pause_waits_and_is_not_sent(self):
        if not shutil.which("expect"):
            self.skipTest("expect is not installed")
        with tempfile.TemporaryDirectory() as temp:
            bin_dir = Path(temp) / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "sshpass"
            fake.write_text(self.FAKE_SWITCH, encoding="utf-8")
            fake.chmod(0o700)
            log_path = Path(temp) / "switch.log"
            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", SSHPASS="x", CREDS_ssh_user="admin",
                       NETOPS_SSH_COMMAND_TIMEOUT="8", NETOPS_SSH_SETTLE_TIMEOUT="1", FAKE_SWITCH_LOG=str(log_path))
            result = subprocess.run([str(ROOT / "netops_aruba_ssh.exp"), "198.51.100.1"], cwd=ROOT, env=env,
                                    input="interface 1\ndisable\n__NETRUNE_PAUSE__ 3\nenable\n", text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            sent = [line.split(" ", 1) for line in log_path.read_text().splitlines()]
            commands = [command for _, command in sent]
            self.assertEqual(commands[:3], ["interface 1", "disable", "enable"])
            self.assertNotIn("__NETRUNE_PAUSE__ 3", commands)
            stamps = dict((command, float(at)) for at, command in sent)
            self.assertGreaterEqual(stamps["enable"] - stamps["disable"], 3.0)


if __name__ == "__main__":
    unittest.main()
