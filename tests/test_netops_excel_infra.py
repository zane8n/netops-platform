"""`netrune excel infra`: the register workbooks Netrune keeps its own copy of."""

import contextlib
import datetime as dt
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import netops_core as netops

try:
    import openpyxl
    from openpyxl.worksheet.datavalidation import DataValidation
    from openpyxl.worksheet.table import Table
except ImportError:  # pragma: no cover - environment dependent
    openpyxl = None

from netops_platform import excel, excel_cli, excel_infra


ROOT = Path(__file__).resolve().parents[1]
DAY = 86400

SWITCH_HEADERS = ["IP ADDRESS", "HOSTNAME", "Model", "MAC Address", "Location", "Serial", "Remarks"]
AP_HEADERS = ["HOST NAME", "IP ADDRESS", "Model", "Mac Address", "Brand", "Counts", "Remarks", "Location"]
LIST_HEADERS = ["Date", "AP Name", "In / Outdoor", "Assigned Location", "Status", "Survey", "Mapped / Documented"]


def ap_row(name, ip=None, model=None, mac=None, brand=None, count=None, remark=None, location=None):
    return [name, ip, model, mac, brand, count, remark, location]


@unittest.skipUnless(openpyxl, "openpyxl is not installed")
class ExcelInfraTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.env = mock.patch.dict(os.environ, {
            "NETOPS_CONFIG_DIR": str(self.base / "config"), "NETOPS_CACHE_DIR": str(self.base / "cache"),
            "NETOPS_STATE_DIR": str(self.base / "state"), "NETOPS_DATA_DIR": str(self.base / "data"),
            "NETOPS_SQLITE_DB": str(self.base / "cache" / "netops.sqlite3"), "NETOPS_BACKUP_DIR": str(self.base / "backups"),
            "NETOPS_PROGRESS": "0",
        }, clear=False)
        self.env.start()
        self.app = netops.App(ROOT)
        self.now = int(time.time())
        seen = self.now - 3600
        for ip, name, model, serial, mac in (
            ("192.0.2.1", "SITE-CORE-SW01", "C9300-48P", "FOC0000A001", "02aa00000001"),
            ("192.0.2.2", "SITE-BLDG2-SW01", "C9200-24PXG", "FVH0000A002", "02aa00000002"),
            ("192.0.2.5", "SITE-NEW-SW01", "C9200CX-12P-2X2G", "FJZ0000A005", "02aa00000005"),
        ):
            self.app.state.execute("INSERT INTO devices(ip,hostname,platform,model,serial,mac,source,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (ip, name, "Cisco IOS", model, serial, mac, "SSH+SNMP", seen, "ONLINE"))
        # name, ip, platform, mac, status, controller, model, first seen (days ago)
        self.aps = [
            ("SQ24AP164", "198.51.100.10", "Cisco C9124AXE-ROW", "02bb00000010", "ONLINE", "Cisco-WLC", "C9124AXE-ROW", 10),
            ("BLDG2-AP010", "198.51.100.11", "Ruckus R610", "02bb00000011", "ONLINE", "Ruckus-vSZ", "R610", 100),
            ("BLDG2-AP011", "198.51.100.12", "Cisco C9136I-ROW", "02bb00000012", "ONLINE", "Cisco-WLC", "C9136I-ROW", 5),
            ("BLDG2-AP012", "198.51.100.13", "Cisco CW9164I-ROW", "02bb00000013", "ONLINE", "Cisco-WLC", "CW9164I-ROW", 100),
            ("BLDG2-AP013", "198.51.100.14", "Ruckus T300", "02bb00000014", "OFFLINE", "Ruckus-vSZ", "T300", 100),
        ]
        for name, ip, platform, mac, status, controller, model, days in self.aps:
            self.app.state.execute("INSERT INTO aps(ip,name,platform,switch_ip,switch_name,switch_port,mac,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (ip, name, platform, "192.0.2.2", "SITE-BLDG2-SW01", "Gi1/0/5", mac, seen, status))
            self.app.state.execute(
                "INSERT INTO ap_controller_state(mac,controller_ip,controller,name,ip,model,serial,status,polled_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (mac, "203.0.113.1", controller, name, ip, model, f"SER{mac[-4:]}", status, seen))
            self.app.state.execute(
                "INSERT INTO inventory_identity_state(identity_kind,identity_value,entity_type,name,mac,first_seen,last_seen,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)", ("name", name.lower(), "ap", name, mac, self.now - days * DAY, seen, seen))

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    # -- workbooks ------------------------------------------------------

    def infrastructure(self, name="Site Infrastructure.xlsx"):
        wb = openpyxl.Workbook()
        switches = wb.active
        switches.title = "SWITCHES"
        switches.append(SWITCH_HEADERS)
        for row in (
            ["192.0.2.1", "SITE-CORE-SW01", None, None, "Server room", None, None],
            ["192.0.2.2", "SITE-BLDG2-SW01", "C9200-24PXG", None, "Building 2", None, "installed by tech"],
            ["192.0.2.3", None, None, None, None, None, None],
            ["192.0.2.4", "OLD-TEMP-SW01", "2930F", None, None, None, None],
        ):
            switches.append(row)
        switches["C2"].fill = openpyxl.styles.PatternFill(start_color="AAFCCE", end_color="AAFCCE", fill_type="solid")
        aps = wb.create_sheet("APS")
        aps.append(AP_HEADERS)
        for row in (
            ap_row("SQ24-AP-0164", "198.51.100.99", "T300", None, "Ruckus", 1, "replaced 2021"),
            ap_row("BLDG2-AP010", "198.51.100.11", "610", None, "Ruckus", 1),
            ap_row("WRONGNAME-AP099", "198.51.100.70", "CW9164I-ROW", "02bb.0000.0013", "Cisco"),
            ap_row("BLDG2-AP010", "198.51.100.11", "R610", None, "Ruckus", 1, "installed by tech"),
            ap_row("GONE-AP020", "198.51.100.11", "T300", None, "Ruckus", 1),
            ap_row("SITE-TWR-BR", "198.51.100.50", "IS-5AC", None, "Ubiquiti", 1),
            ap_row("SPARE-AP030", None, "C9105AXW-E", None, "Cisco", None, "to be installed at the gate"),
            ap_row("AP010"),
            ap_row("AP777"),
            ap_row(None, "198.51.100.60"),
            ap_row("BLDG2-AP013", "198.51.100.14", "T300", None, "Ruckus", 1),
        ):
            aps.append(row)
        wb.create_sheet("Other notes")["A1"] = "not a register"
        path = self.base / name
        wb.save(path)
        return path

    def deployments(self, name="Wifi Deployments (1).xlsx"):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Inventory"
        ws.append(LIST_HEADERS)
        for row in (
            [None, "SQ24AP164", "Outdoor", "SQ24", "NO"],
            [None, "BLDG2AP0010", "Indoor", "Building 2", "NO"],     # the old AP's pattern: not its replacement
            [None, "BLDG2-AP012", "Indoor", "Building 2", "D"],      # already deployed: left as the operator wrote it
            [None, "BLDG2-AP013", "Indoor", "Building 2", "P"],      # offline: not deployed
            [dt.datetime(2026, 1, 5), "PLANNED-AP400", "Indoor", "Gate", "P"],
        ):
            ws.append(row)
        ws.cell(row=6, column=1).number_format = "m/d/yyyy;@"
        for cell, value in (("H2", "P"), ("H3", "D"), ("H4", "NO")):
            ws[cell] = value
        ws["J3"] = '=COUNTIFS(DeviceList[Status], "D")'
        validation = DataValidation(type="list", formula1="$H$2:$H$4", allow_blank=True)
        ws.add_data_validation(validation)
        validation.add("E2:E6")
        ws.add_table(Table(displayName="DeviceList", ref="A1:G1000"))
        wb.create_sheet("Schedule")["A1"] = "a chart lives here"
        path = self.base / name
        wb.save(path)
        return path

    def run_cli(self, *args, json_output=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = self.app.dispatch(["excel", "infra", *map(str, args), "--plain", "--no-color"] + (["--json"] if json_output else []))
        text = out.getvalue()
        return code, (json.loads(text) if json_output else text)

    def learn_both(self):
        self.assertEqual(self.run_cli("learn", self.infrastructure())[0], 0)
        self.assertEqual(self.run_cli("learn", self.deployments())[0], 0)

    # -- learning ---------------------------------------------------------

    def test_roles_are_read_from_the_headers_and_only_the_leading_register_sheets_are_kept(self):
        wb = excel.load_workbook(self.infrastructure())
        picked = excel_infra.pick_sheets(wb)
        self.assertEqual([(sheet.title, sheet.role) for sheet in picked], [("SWITCHES", "switches"), ("APS", "aps")])
        self.assertEqual(picked[1].columns["counts"], 6)
        self.assertEqual(picked[1].columns["location"], 8)
        listed = excel_infra.pick_sheets(excel.load_workbook(self.deployments()))
        self.assertEqual([(sheet.title, sheet.role) for sheet in listed], [("Inventory", "deployments")])
        self.assertEqual(listed[0].last_row, 6)
        with self.assertRaises(excel.ExcelError):
            excel_infra.pick_sheets(wb, "Other notes")

    def test_learn_keeps_a_trimmed_clean_copy_and_relearning_needs_confirm(self):
        source = self.infrastructure()
        code, text = self.run_cli("learn", source)
        self.assertEqual(code, 0, text)
        self.assertIn("switch register", text)
        master = self.base / "data" / "registers" / "Site Infrastructure.xlsx"
        wb = openpyxl.load_workbook(master)
        self.assertEqual(wb.sheetnames, ["SWITCHES", "APS"])
        self.assertIsNone(wb["SWITCHES"]["C2"].fill.fill_type)  # an earlier sync's shading starts a period of its own
        code, text = self.run_cli("learn", source)
        self.assertEqual(code, netops.CONFIRM_REQUIRED, text)
        self.assertEqual(self.run_cli("learn", source, "--confirm")[0], 0)
        self.assertTrue(list((self.base / "data" / "registers" / "history").glob("Site Infrastructure-*.xlsx")))
        # A browser's "(1)" is not part of the name.
        self.run_cli("learn", self.deployments())
        status = self.run_cli("status", json_output=True)[1]
        self.assertEqual(sorted(row["name"] for row in status["registers"]), ["Site Infrastructure", "Wifi Deployments"])

    def test_a_role_already_kept_from_another_workbook_is_refused(self):
        self.run_cli("learn", self.infrastructure())
        code, text = self.run_cli("learn", self.infrastructure("Another.xlsx"))
        self.assertEqual(code, netops.VALIDATION)
        self.assertIn("forget", text)

    def test_update_with_nothing_learned_is_a_quiet_success(self):
        code, text = self.run_cli("update", "--no-probe")
        self.assertEqual(code, 0)
        self.assertIn("nothing to update", text)

    # -- the AP register --------------------------------------------------

    def test_ap_rows_are_matched_cleaned_up_and_completed(self):
        self.learn_both()
        code, payload = self.run_cli("update", "--no-probe", json_output=True)
        self.assertEqual(code, 0, payload)
        wb = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")
        ws = wb["APS"]
        rows = {ws.cell(row=row, column=1).value: [ws.cell(row=row, column=col).value for col in range(1, 9)]
                for row in range(2, ws.max_row + 1)}
        # An old AP's row follows the AP that replaced it at that location and number.
        self.assertEqual(rows["SQ24AP164"][:5], ["SQ24AP164", "198.51.100.10", "C9124AXE-ROW", "02bb.0000.0010", "Cisco"])
        self.assertIn("Renamed from SQ24-AP-0164", rows["SQ24AP164"][6])
        self.assertIn("replaced 2021", rows["SQ24AP164"][6])
        # The second row for one AP is taken out, its remark kept on the first.
        self.assertEqual(rows["BLDG2-AP010"][2], "R610")
        self.assertIn("installed by tech", rows["BLDG2-AP010"][6])
        # A row whose name matches nothing follows its MAC, renamed.
        self.assertIn("BLDG2-AP012", rows)
        self.assertNotIn("WRONGNAME-AP099", rows)
        # Kept though unseen: a bridge, a planned spare; a free AP number; an
        # offline AP. A register is not a status sheet: none of them is said
        # to be offline, unseen, or answering.
        self.assertIsNone(rows["SITE-TWR-BR"][6])
        self.assertEqual(rows["SPARE-AP030"][6], "to be installed at the gate")
        self.assertEqual(rows["AP777"][6], "Free to use")
        self.assertIsNone(rows["BLDG2-AP013"][6])
        # Missing APs on the network are appended, located by their switch.
        self.assertEqual(rows["BLDG2-AP011"][4:], ["Cisco", 1, "Added, found on network", "Building 2"])
        removed = {row[3]: row[2] for row in wb["Removed APs"].iter_rows(min_row=2, values_only=True)}
        self.assertIn("its address is now BLDG2-AP010's", removed["GONE-AP020"])
        self.assertIn("Placeholder for AP number 10", removed["AP010"])
        self.assertIn("Duplicate of row", removed["BLDG2-AP010"])
        self.assertIn("Blank row", removed[None])
        self.assertEqual(len(removed), 4)
        changes = wb["Netrune changes"]
        self.assertEqual([cell.value for cell in changes[3]][:4], ["Date", "Sheet", "Cell", "Device"])
        self.assertGreater(changes.max_row, 10)

    def test_switch_register_marks_empty_addresses_free_and_appends_new_switches(self):
        self.learn_both()
        self.assertEqual(self.run_cli("update", "--no-probe")[0], 0)
        ws = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")["SWITCHES"]
        rows = {ws.cell(row=row, column=1).value: [ws.cell(row=row, column=col).value for col in range(1, 8)]
                for row in range(2, ws.max_row + 1)}
        self.assertEqual(rows["192.0.2.3"][6], "Free to use")
        self.assertEqual(rows["192.0.2.1"][2:4], ["C9300-48P", "02:aa:00:00:00:01"])
        self.assertEqual(rows["192.0.2.5"][1], "SITE-NEW-SW01")
        # Field updates are shaded and listed, not written into the remarks.
        self.assertEqual(rows["192.0.2.1"][6], None)
        # A named row nothing answers for is a question for health review, not a guess.
        from netops_platform.excel_cli import pending_review
        self.assertEqual([item["ip"] for item in pending_review(self.app)], ["192.0.2.4"])

    # -- the deployment list ----------------------------------------------

    def test_deployments_are_marked_dated_and_appended(self):
        self.learn_both()
        self.assertEqual(self.run_cli("update", "--no-probe")[0], 0)
        wb = openpyxl.load_workbook(self.base / "backups" / "Wifi Deployments.xlsx")
        ws = wb["Inventory"]
        rows = {ws.cell(row=row, column=2).value: [ws.cell(row=row, column=col).value for col in range(1, 6)]
                for row in range(2, ws.max_row + 1) if ws.cell(row=row, column=2).value}
        first_day = dt.datetime.combine(dt.date.fromtimestamp(self.now - 10 * DAY), dt.time())
        self.assertEqual(rows["SQ24AP164"][0], first_day)
        self.assertEqual(rows["SQ24AP164"][4], "D")
        self.assertEqual(rows["BLDG2AP0010"][4], "NO")      # the old Ruckus at that number is not its replacement
        self.assertEqual(rows["BLDG2-AP012"][:1] + rows["BLDG2-AP012"][4:], [None, "D"])  # the operator's own D, undated
        self.assertEqual(rows["BLDG2-AP013"][4], "P")       # offline
        added = rows["BLDG2-AP011"]
        self.assertEqual(added[0], dt.datetime.combine(dt.date.fromtimestamp(self.now - 5 * DAY), dt.time()))
        self.assertEqual(added[2:], ["Indoor", "Building 2", "D"])
        row = next(number for number in range(2, ws.max_row + 1) if ws.cell(row=number, column=2).value == "BLDG2-AP011")
        self.assertEqual(ws.cell(row=row, column=1).number_format, "m/d/yyyy;@")
        self.assertIn(f"E{row}", str(ws.data_validations.dataValidation[0].sqref))
        self.assertEqual(ws.tables["DeviceList"].ref, "A1:G1000")
        self.assertEqual(wb.sheetnames, ["Inventory", "Netrune changes"])
        self.assertEqual(ws["J3"].value, '=COUNTIFS(DeviceList[Status], "D")')

    def test_first_discovered_days_are_kept_for_good(self):
        aps = excel_infra.ap_inventory(self.app)
        first, baseline = excel_infra.remember_first_seen(self.app, aps, write=True, now=self.now)
        by_name = {aps[position]["hostname"]: item for position, item in first.items()}
        self.assertTrue(by_name["SQ24AP164"]["witnessed"])
        self.assertFalse(by_name["BLDG2-AP010"]["witnessed"])
        self.assertEqual(self.app.state.get_marker(excel_infra.BASELINE_MARKER), str(baseline))
        # Evidence that later says otherwise does not move a recorded day.
        self.app.state.execute("UPDATE inventory_identity_state SET first_seen=? WHERE identity_value='sq24ap164'", (self.now - 400 * DAY,))
        again, _ = excel_infra.remember_first_seen(self.app, aps, write=True, now=self.now + DAY)
        self.assertEqual({aps[p]["hostname"]: i["first_seen"] for p, i in again.items()}["SQ24AP164"], self.now - 10 * DAY)

    # -- the period, the copies, the workflow -------------------------------

    def test_update_is_idempotent_and_fresh_starts_a_new_period(self):
        self.learn_both()
        self.assertEqual(self.run_cli("update", "--no-probe")[0], 0)
        dated = self.base / "backups" / dt.date.today().strftime("%Y-%m-%d") / "Site Infrastructure.xlsx"
        self.assertTrue(dated.exists())
        code, payload = self.run_cli("update", "--no-probe", json_output=True)
        self.assertEqual(code, 0)
        self.assertEqual(sum(row["changed_cells"] + row["new_rows"] + row["removed_rows"] for row in payload["summary"]), 0)
        ws = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")["SWITCHES"]
        self.assertEqual(ws["C2"].fill.fgColor.rgb[-6:], excel.CONFIDENCE_FILLS["strong"])  # still shaded: same period
        code, payload = self.run_cli("update", "--no-probe", "--fresh", json_output=True)
        self.assertGreater(payload["cleared_shading"], 0)
        wb = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")
        self.assertIsNone(wb["SWITCHES"]["C2"].fill.fill_type)
        self.assertEqual(wb["Netrune changes"].max_row, 3)  # a new period, nothing changed in it yet

    def test_dry_run_writes_nothing(self):
        self.learn_both()
        master = self.base / "data" / "registers" / "Site Infrastructure.xlsx"
        before = master.read_bytes()
        code, text = self.run_cli("update", "--no-probe", "--dry-run")
        self.assertEqual(code, 0, text)
        self.assertIn("Nothing written", text)
        self.assertEqual(master.read_bytes(), before)
        self.assertFalse((self.base / "backups").exists())
        self.assertEqual(self.app.state.rows("SELECT * FROM ap_first_seen"), [])

    def test_forget_needs_confirm_and_keeps_the_last_copy(self):
        self.run_cli("learn", self.infrastructure())
        self.assertEqual(self.run_cli("forget", "Site Infrastructure")[0], netops.CONFIRM_REQUIRED)
        self.assertEqual(self.run_cli("forget", "Site Infrastructure", "--confirm")[0], 0)
        self.assertEqual(self.run_cli("status", json_output=True)[1]["registers"], [])
        self.assertTrue(list((self.base / "data" / "registers" / "history").glob("*.xlsx")))

    def test_weekly_workflow_updates_every_workbook_after_realignment(self):
        steps = [item["id"] for item in self.app.workflow_manifest("weekly")["steps"]]
        self.assertEqual(steps[steps.index("coherence") + 1], "excel")
        step = next(item for item in self.app.workflow_manifest("weekly")["steps"] if item["id"] == "excel")
        self.assertEqual(step["command"][1:], ["excel", "update"])
        self.assertFalse(step["needs_vault"])

    # -- a register, not a status sheet -------------------------------------

    def test_status_remarks_an_earlier_update_wrote_are_cleared(self):
        source = self.infrastructure()
        wb = openpyxl.load_workbook(source)
        wb["SWITCHES"]["G3"] = "installed by tech; Offline"
        wb["SWITCHES"]["G2"] = "Last seen 2026-01-02"
        wb["APS"]["G7"] = "Not seen on the network"                 # SITE-TWR-BR
        wb["APS"]["G12"] = "In use (answers ping); mounted on the mast"  # BLDG2-AP013
        wb.save(source)
        self.run_cli("learn", source)
        self.assertEqual(self.run_cli("update", "--no-probe")[0], 0)
        out = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")
        self.assertEqual(out["SWITCHES"]["G3"].value, "installed by tech")
        self.assertIsNone(out["SWITCHES"]["G2"].value)
        aps = {row[0]: row[6] for row in out["APS"].iter_rows(min_row=2, values_only=True)}
        self.assertIsNone(aps["SITE-TWR-BR"])
        self.assertEqual(aps["BLDG2-AP013"], "mounted on the mast")

    def test_only_an_empty_address_says_what_holds_it(self):
        source = self.infrastructure()
        wb = openpyxl.load_workbook(source)
        wb["SWITCHES"].append(["198.51.100.12", "LISTED-AP-ROW", None, None, None, None, None])  # names its device
        wb["SWITCHES"].append(["198.51.100.13", None, None, None, None, None, None])           # empty, an AP holds it
        wb.save(source)
        self.run_cli("learn", source)
        self.assertEqual(self.run_cli("update", "--no-probe")[0], 0)
        ws = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")["SWITCHES"]
        remarks = {ws.cell(row=row, column=1).value: ws.cell(row=row, column=7).value for row in range(2, ws.max_row + 1)}
        self.assertIsNone(remarks["198.51.100.12"])
        self.assertEqual(remarks["198.51.100.13"], "In use (AP BLDG2-AP012)")

    def test_a_run_that_cannot_probe_uses_the_last_check_that_could(self):
        self.learn_both()
        with mock.patch("netops_platform.excel_cli.probe_addresses", return_value=({"192.0.2.3": "answers ping"}, "")):
            self.assertEqual(self.run_cli("update")[0], 0)
        ws = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")["SWITCHES"]
        self.assertEqual(ws["G4"].value, "In use (answers ping)")
        # Off the site network: nothing answers at all, so nothing is learned from it.
        silent = {ip: "" for ip in ("192.0.2.3", "198.51.100.50", "198.51.100.99", "198.51.100.70", "198.51.100.60")}
        with mock.patch("netops_platform.excel_cli.probe_addresses", return_value=(silent, "")):
            code, payload = self.run_cli("update", json_output=True)
        self.assertEqual(code, 0)
        self.assertIn("last check that could tell", payload["probe_note"])
        self.assertEqual(sum(row["changed_cells"] for row in payload["summary"]), 0)
        ws = openpyxl.load_workbook(self.base / "backups" / "Site Infrastructure.xlsx")["SWITCHES"]
        self.assertEqual(ws["G4"].value, "In use (answers ping)")

    # -- excel update: everything at once ------------------------------------

    def run_excel(self, *args, json_output=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = self.app.dispatch(["excel", *map(str, args), "--plain", "--no-color"] + (["--json"] if json_output else []))
        text = out.getvalue()
        return code, (json.loads(text) if json_output else text)

    def test_excel_update_refreshes_registers_and_status_workbooks_together(self):
        self.learn_both()
        report = self.base / "status.xlsx"
        self.assertEqual(self.run_excel("report", report, "--report", "active-aps", "--since", "12w")[0], 0)
        before = report.stat().st_mtime_ns
        code, payload = self.run_excel("update", "--no-probe", "--dry-run", json_output=True)
        self.assertEqual(code, 0)
        self.assertEqual([row["result"] for row in payload["status_workbooks"]], ["would refresh"])
        self.assertEqual(report.stat().st_mtime_ns, before)
        self.assertFalse((self.base / "backups").exists())
        time.sleep(0.01)
        code, payload = self.run_excel("update", "--no-probe", json_output=True)
        self.assertEqual(code, 0, payload)
        row = payload["status_workbooks"][0]
        self.assertEqual((row["workbook"], row["result"]), (str(report.resolve()), "refreshed"))
        self.assertTrue(row["period"].startswith("last 84 days"))  # the span it was written with, from today
        self.assertNotEqual(report.stat().st_mtime_ns, before)
        self.assertEqual(openpyxl.load_workbook(report).sheetnames, ["Report Info", "Active APs"])
        self.assertTrue((self.base / "backups" / "Site Infrastructure.xlsx").exists())
        self.assertTrue(payload["registers"]["outputs"])
        # Stop refreshing one; a deleted one is forgotten on its own.
        self.assertEqual(self.run_excel("update", "--forget", report)[0], 0)
        self.assertEqual(self.run_excel("update", "--no-probe", json_output=True)[1]["status_workbooks"], [])

    def test_reports_written_before_excel_update_existed_are_found_from_the_audit_trail(self):
        report = self.base / "older.xlsx"
        self.run_excel("report", report, "--report", "active-switches")
        self.app.state.set_marker(excel_cli.STATUS_MARKER, "")  # as if written by an earlier version
        found = excel_cli.status_workbooks(self.app)
        self.assertEqual(found[str(report.resolve())]["reports"], ["active-switches"])
        rows, problems = excel_cli.refresh_status_workbooks(self.app, netops.GlobalOptions())
        self.assertEqual((rows[0]["result"], problems), ("refreshed", []))
        report.unlink()
        rows, problems = excel_cli.refresh_status_workbooks(self.app, netops.GlobalOptions())
        self.assertEqual(rows[0]["result"], "no longer there; forgotten")
        self.assertEqual(excel_cli.status_workbooks(self.app), {})

    def test_excel_update_with_nothing_kept_says_how_to_start(self):
        code, text = self.run_excel("update", "--no-probe")
        self.assertEqual(code, 0)
        self.assertIn("excel infra learn", text)
        self.assertIn("excel report", text)

    def test_health_review_points_kept_workbooks_at_the_next_update(self):
        self.learn_both()
        self.run_cli("update", "--no-probe")
        from netops_platform import review_cli
        master = str(self.base / "data" / "registers" / "Site Infrastructure.xlsx")
        self.assertTrue(excel_infra.is_register(self.app, master))
        lines = review_cli._finish(self.app, False, [master])
        self.assertIn("netrune excel infra update", lines[0])


@unittest.skipUnless(openpyxl, "openpyxl is not installed")
class PlannerOptionsTest(unittest.TestCase):
    def sheet(self):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["Hostname", "IP", "MAC", "Remarks"])
        ws.append(["OLD-NAME", "192.0.2.10", None, None])
        return wb, ws

    def test_remark_changes_off_notes_only_a_rename(self):
        wb, ws = self.sheet()
        index = excel.DeviceIndex.build([{"hostname": "NEW-NAME", "ip": "192.0.2.10", "mac": "02aa000000aa",
                                          "last_seen": int(time.time()), "status": "ONLINE"}])
        plan = excel.plan_sheet(ws, excel.detect_layout(ws), index, remarks=True, remark_changes=False)
        remark = next(change.new for change in plan.changes if change.field == "remarks")
        self.assertTrue(remark.startswith("Renamed from OLD-NAME"))
        self.assertNotIn("Added", remark)

    def test_row_match_decides_and_mac_format_follows_the_device(self):
        wb, ws = self.sheet()
        devices = [{"hostname": "A", "ip": "192.0.2.10", "mac": "02aa000000aa", "maker": "x"},
                   {"hostname": "B", "ip": "192.0.2.99", "mac": "02aa000000bb", "maker": "y"}]
        plan = excel.plan_sheet(ws, excel.detect_layout(ws), excel.DeviceIndex.build(devices), row_match={2: (1, "AP name pattern")},
                                mac_format_for=lambda device: ("dotted", False) if device["maker"] == "y" else None,
                                add_missing=True, add_filter=lambda device: False)
        written = {change.field: change.new for change in plan.changes}
        self.assertEqual(written["hostname"], "B")
        self.assertEqual(written["mac"], "02aa.0000.00bb")
        self.assertEqual(plan.additions, [])

    def test_apply_plans_grows_a_table_but_never_shrinks_one(self):
        wb, ws = self.sheet()
        ws.add_table(Table(displayName="Whole", ref="A1:D500"))
        layout = excel.detect_layout(ws)
        plan = excel.plan_sheet(ws, layout, excel.DeviceIndex.build([{"hostname": "C", "ip": "192.0.2.11"}]), add_missing=True)
        excel.apply_plans(wb, [plan])
        self.assertEqual(ws.tables["Whole"].ref, "A1:D500")


if __name__ == "__main__":
    unittest.main()
