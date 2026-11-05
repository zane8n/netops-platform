"""A status line drawn over a child that shares the terminal must never hide
what the child asks or garble what it prints."""

import fcntl
import os
import select
import struct
import termios
import shutil
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

import netops_core as netops

ROOT = Path(__file__).resolve().parents[1]
LINUX_PROC = sys.platform.startswith("linux") and os.uname().machine in {"x86_64", "aarch64"} and Path("/proc/self/syscall").exists()

try:
    import pty
except ImportError:  # pragma: no cover - not on POSIX
    pty = None


def run_in_pty(argv, env, *, prompt=b"", answer=b"", hold=1.5, timeout=30):
    """Run argv in a fresh pty; answer `prompt` after `hold` seconds.
    Returns (all bytes, bytes written while the prompt waited)."""
    pid, fd = pty.fork()
    if pid == 0:  # pragma: no cover - the child execs
        os.execvpe(argv[0], argv, env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
    out = b""
    waiting = b""
    seen_at = None
    answered = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if seen_at is not None and not answered:
                waiting += chunk
        if prompt and seen_at is None and prompt in out:
            seen_at = time.time()
            waiting = out[out.index(prompt) + len(prompt):]
        if seen_at is not None and not answered and time.time() - seen_at >= hold:
            os.write(fd, answer + b"\r")
            answered = True
    os.waitpid(pid, 0)
    return out, waiting


@unittest.skipUnless(pty is not None, "needs a pty")
class StatusLineOverChildTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.env = {**os.environ,
                    "NETOPS_CONFIG_DIR": str(base / "config"), "NETOPS_CACHE_DIR": str(base / "cache"),
                    "NETOPS_STATE_DIR": str(base / "state"), "NETOPS_DATA_DIR": str(base / "data"),
                    "NETOPS_SQLITE_DB": str(base / "cache" / "netops.sqlite3"), "NETOPS_BACKUP_DIR": str(base / "backups"),
                    "NETRUNE_PROGRESS": "1", "NETOPS_PROGRESS": "1", "PYTHONPATH": str(ROOT)}
        self.env.pop("NO_COLOR", None)

    def tearDown(self):
        self.temp.cleanup()

    def run_subprocess_in_pty(self, child_argv, **kwargs):
        script = textwrap.dedent(f"""
            import sys
            from pathlib import Path
            import netops_core as netops
            app = netops.App(Path({str(ROOT)!r}))
            sys.exit(app.run_subprocess({child_argv!r}, netops.GlobalOptions()))
        """)
        return run_in_pty([sys.executable, "-c", script], self.env, **kwargs)

    @unittest.skipUnless(LINUX_PROC, "reads /proc/<pid>/syscall")
    def test_a_helper_question_is_not_painted_over(self):
        out, waiting = self.run_subprocess_in_pty(
            ["bash", "-c", "sleep 1.3; read -rp 'Pick a switch: ' n; echo picked-$n"],
            prompt=b"Pick a switch: ", answer=b"2")
        # The status line ran while the helper was silent...
        self.assertIn(b"[STATUS] running bash", out[:out.index(b"Pick a switch: ")])
        # ...and nothing was erased or redrawn while the question waited, apart
        # from clearing what was left of the status line to its right.
        self.assertNotIn(b"\x1b[2K", waiting)
        self.assertNotIn(b"[STATUS]", waiting)
        self.assertIn(b"picked-2", out)

    @unittest.skipUnless(LINUX_PROC, "reads /proc/<pid>/syscall")
    def test_helper_output_replaces_the_status_line_instead_of_gluing_onto_it(self):
        out, _ = self.run_subprocess_in_pty(["bash", "-c", "sleep 1.3; echo done-and-dusted-with-a-long-enough-line-to-cover-it"])
        self.assertNotRegex(out, rb"Ctrl\+C cancelsdone-and-dusted")
        self.assertRegex(out, rb"Ctrl\+C cancels\rdone-and-dusted")

    def test_netrune_itself_gets_no_parent_status_line(self):
        # Its own progress and its own questions (the morning check's
        # "Go through them now?") are drawn by the child.
        bin_dir = Path(self.temp.name) / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "netrune"
        fake.write_text("#!/bin/sh\nsleep 1.2\n", encoding="utf-8")
        fake.chmod(0o755)
        with mock.patch.dict(os.environ, {k: v for k, v in self.env.items() if k.startswith("NETOPS_")}):
            app = netops.App(ROOT)
            with mock.patch.object(app, "_progress_enabled", lambda opts=None: True), \
                    mock.patch.object(app, "_progress_update") as update:
                code = app.run_subprocess([str(fake)], netops.GlobalOptions())
        self.assertEqual(code, netops.SUCCESS)
        update.assert_not_called()

    @unittest.skipUnless(LINUX_PROC, "reads /proc/<pid>/syscall")
    def test_a_child_waiting_on_the_terminal_is_recognised(self):
        with mock.patch.dict(os.environ, {k: v for k, v in self.env.items() if k.startswith("NETOPS_")}):
            app = netops.App(ROOT)
        pid, fd = pty.fork()
        if pid == 0:  # pragma: no cover - the child execs
            os.setsid() if os.getsid(0) != os.getpid() else None
            os.execvp("python3", ["python3", "-c", "input('Proceed? [Y/n] ')"])
        try:
            deadline = time.time() + 10
            waiting = False
            while time.time() < deadline and not waiting:
                time.sleep(0.2)
                waiting = app._child_awaits_terminal(os.getsid(pid))
            self.assertTrue(waiting)
        finally:
            os.write(fd, b"n\r")
            os.waitpid(pid, 0)
        sleeper = __import__("subprocess").Popen(["sleep", "3"], start_new_session=True)
        try:
            time.sleep(0.3)
            self.assertFalse(app._child_awaits_terminal(sleeper.pid))
        finally:
            sleeper.kill()
            sleeper.wait()


if __name__ == "__main__":
    unittest.main()
