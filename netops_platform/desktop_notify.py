"""Desktop notifications for runs that have no terminal to speak through.

A scheduled workflow runs under systemd, where nothing it prints is seen. The
operator still meets it: the weekly run raises a Windows Hello prompt, and a
fingerprint request from nowhere is one a careful person declines. These
notices say who is asking, before it asks.

Best effort throughout: a notification that cannot be shown never fails,
slows or changes the run it describes.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional
from xml.sax.saxutils import escape

from netops_platform.profiles import environment_value

# systemd user units get a minimal PATH with no Windows directories on it.
POWERSHELL_PATHS = (
    "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
    "/mnt/c/WINDOWS/System32/WindowsPowerShell/v1.0/powershell.exe",
)
# Windows only shows a toast for a registered application; this is the
# identity Windows PowerShell registers for itself on every installation.
TOAST_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
TIMEOUT_SECONDS = 20


def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text(errors="ignore").lower()
    except OSError:
        return False


def scheduled_run() -> bool:
    """Whether this process was started by a systemd unit rather than at a
    terminal. NETRUNE_NOTIFY=1 forces notices on, =0 turns them off."""
    choice = environment_value("NETRUNE_NOTIFY", "NETOPS_NOTIFY", "").strip().lower()
    if choice in {"0", "false", "no", "off"}:
        return False
    if choice in {"1", "true", "yes", "on"}:
        return True
    # systemd sets INVOCATION_ID for every unit it starts.
    return bool(os.environ.get("INVOCATION_ID")) and not sys.stdin.isatty()


def _powershell() -> Optional[str]:
    found = shutil.which("powershell.exe")
    if found:
        return found
    return next((path for path in POWERSHELL_PATHS if os.path.exists(path)), None)


def toast_command(title: str, body: str, *, long: bool = False) -> Optional[List[str]]:
    """The command that shows one notification here, or None if this desktop
    has no way to show one."""
    title, body = " ".join(str(title).split())[:120], str(body).strip()[:400]
    if is_wsl():
        powershell = _powershell()
        if not powershell:
            return None
        duration = ' duration="long"' if long else ""
        # Quotes become entities so no text can end the here-string below.
        quotes = {"'": "&apos;", '"': "&quot;"}
        xml = (f"<toast{duration}><visual><binding template=\"ToastGeneric\">"
               f"<text>{escape(title, quotes)}</text><text>{escape(body, quotes)}</text>"
               "</binding></visual></toast>")
        script = (
            "$ErrorActionPreference = 'Stop'\n"
            "$ProgressPreference = 'SilentlyContinue'\n"
            "[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]\n"
            "[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]\n"
            "$doc = New-Object Windows.Data.Xml.Dom.XmlDocument\n"
            # A single-quoted here-string: nothing in the text is expanded.
            f"$doc.LoadXml(@'\n{xml}\n'@)\n"
            "$toast = New-Object Windows.UI.Notifications.ToastNotification $doc\n"
            f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{TOAST_APP_ID}').Show($toast)\n"
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        return [powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    notify_send = shutil.which("notify-send")
    if notify_send:
        return [notify_send, "--app-name=Netrune", f"--expire-time={25000 if long else 8000}", title, body]
    return None


def notify(title: str, body: str, *, long: bool = False) -> bool:
    """Show a desktop notification. True if it was handed to the desktop."""
    try:
        command = toast_command(title, body, long=long)
        if not command:
            return False
        done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS)
        return done.returncode == 0
    except Exception:
        return False
