"""Move a profile to another machine: `netrune profile export` / `profile import`.

A bundle is one gzip tarball with a manifest, laid out by where each file
lives in a profile (config/, cache/, state/, data/), so importing never has
to guess. What goes in:

- always: the profile's configuration (profile.toml, netsnmp.conf, aliases,
  channels, drivers, the SSH known_hosts that pins switch host keys) and the
  flat caches the helpers read (devices, APs, neighbours, AP attachments, the
  controller sidecar), so the first command on the new machine already knows
  the network;
- --with-state: the SQLite memory (identity history, merges, decisions,
  traffic samples; a validated snapshot, never the live file), the device
  configuration backups from wherever `default_backup_dir` points (they
  land in the new profile's data/backups), and the profile's data files
  (register workbooks and their history, workbook and map backups);
- --with-secrets: the SNMP communities (config/.env and the per-device
  community cache), and then the whole bundle is GPG-encrypted with a
  passphrase, so a bundle holding credentials is never written in the clear.

Never in a bundle: the SSH password vault and the named secrets. They are
encrypted to a key held behind this machine's sudo, so a copy is useless
elsewhere; the import says to run `netrune vault set` instead. Also left
out: the database snapshots taken before risky changes (data/manual-backups,
superseded by the database itself) and the traffic collector's identity, so
two machines never report as one collector.

The database records files by absolute path (each backup, each register
workbook). The manifest notes where the data and backups lived, and the
import moves those paths to where the files were restored.
"""

from __future__ import annotations

import getpass
import io
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from netops_platform.profiles import _sqlite_snapshot

BUNDLE_VERSION = 1
CONFIG_SKIP_SUFFIXES = (".lock", ".tmp", "~")
# Flat caches worth carrying; everything else in the cache directory is
# rebuilt (locks, runtime state, stale pre-v8 files).
CACHE_FILES = ("devices.db", "ap_devices.db", "neighbor.db", "ap_attachments.db", "ap_controller.db")
SECRET_CONFIG = (".env",)
SECRET_CACHE = ("snmp_cache.db",)
PASSPHRASE_ENV = "NETRUNE_BUNDLE_PASSPHRASE"
GZIP_MAGIC = b"\x1f\x8b"
# Top-level entries of the data directory that never travel: the named
# secrets are bound to this machine's sudo key, and manual-backups holds
# database snapshots the bundle's own snapshot supersedes.
DATA_SKIP = ("secrets.gpg", "manual-backups")
REGISTRY_MARKER_KEY = "marker:excel_registers"


class BundleError(Exception):
    pass


def _passphrase(confirm: bool) -> str:
    supplied = os.environ.get(PASSPHRASE_ENV, "")
    if supplied:
        return supplied
    if not os.isatty(0):
        raise BundleError(f"a bundle with secrets is encrypted: give its passphrase in {PASSPHRASE_ENV} "
                          "or run this in a terminal")
    first = getpass.getpass("Bundle passphrase: ")
    if not first:
        raise BundleError("an empty passphrase would not protect the communities in the bundle")
    if confirm and getpass.getpass("Again: ") != first:
        raise BundleError("the two passphrases differ")
    return first


def _gpg(args: List[str], passphrase: str, source: Path, output: Path) -> None:
    """Run gpg from file to file: a bundle can be gigabytes, so it never
    passes through memory."""
    gpg = shutil.which("gpg")
    if not gpg:
        raise BundleError("gpg is needed to encrypt or decrypt a bundle with secrets")
    with tempfile.TemporaryDirectory(prefix="netrune-gpg-") as home:
        # A throwaway GPG home: symmetric encryption needs no keyring, and
        # the operator's own agent and keys are never touched.
        os.chmod(home, 0o700)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, passphrase.encode() + b"\n")
        os.close(write_fd)
        try:
            proc = subprocess.run(
                [gpg, "--homedir", home, "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback",
                 "--passphrase-fd", str(read_fd), *args, "--output", str(output), str(source)],
                stdin=subprocess.DEVNULL, capture_output=True, pass_fds=(read_fd,), timeout=3600)
        finally:
            os.close(read_fd)
    if proc.returncode != 0:
        output.unlink(missing_ok=True)
        detail = proc.stderr.decode(errors="replace").strip().splitlines()
        raise BundleError("gpg failed: " + (detail[-1] if detail else f"exit {proc.returncode}"))


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _carried(path: Path) -> bool:
    """A regular file, and not a lock, temp file, or an operator's .bak copy."""
    if path.is_symlink() or not path.is_file():
        return False
    return not (path.name.endswith(CONFIG_SKIP_SUFFIXES) or ".bak" in path.name or ".before-" in path.name)


def _files(root: Path, *, skip_names: tuple = (), skip_under: Optional[Path] = None) -> Iterator[Tuple[Path, Path]]:
    """(path, relative) for every file worth carrying under `root`."""
    if not root.is_dir():
        return
    for path in sorted(root.rglob("*")):
        if not _carried(path) or path.name in skip_names:
            continue
        if skip_under is not None and _within(path, skip_under):
            continue
        yield path, path.relative_to(root)


def state_plan(paths: Any, backup_dir: Optional[Path] = None) -> Dict[str, Any]:
    """The files --with-state carries besides the database, and what it
    leaves out. `profile pack` shows this before writing anything."""
    backups = Path(backup_dir or paths.backup_dir).expanduser()
    data_dir = getattr(paths, "data_dir", None)
    entries: List[Tuple[Path, str]] = [(path, f"data/backups/{rel}") for path, rel in _files(backups)]
    backup_count = len(entries)
    left_out: List[str] = []
    if data_dir is not None and Path(data_dir).is_dir():
        data_dir = Path(data_dir)
        for top in sorted(data_dir.iterdir()):
            if top.name in DATA_SKIP:
                left_out.append(top.name)
                continue
            if _within(top, backups):
                continue  # the backups themselves, already taken above
            if top.name == "backups":
                # A stale data/backups beside a configured backup directory
                # elsewhere: it would collide with the real backups.
                left_out.append("backups (not the configured backup directory)")
                continue
            if not top.is_dir():
                tops = [(top, Path(top.name))] if _carried(top) else []
            else:
                tops = [(path, Path(top.name) / rel) for path, rel in _files(top, skip_under=backups)]
            entries += [(path, f"data/{rel}") for path, rel in tops]
    return {
        "backup_dir": str(backups), "backup_files": backup_count,
        "data_dir": str(data_dir) if data_dir is not None else "",
        "data_files": len(entries) - backup_count, "left_out": left_out,
        "bytes": sum(path.stat().st_size for path, _ in entries), "entries": entries,
    }


def export_bundle(paths: Any, destination: Path, *, with_state: bool = False, with_secrets: bool = False,
                  backup_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Write `paths`' profile to `destination`; returns the manifest.
    `backup_dir` is where the device backups really are (the configured
    default_backup_dir), when that is not the profile's own data/backups."""
    destination = Path(destination).expanduser()
    if destination.exists() and destination.is_dir():
        raise BundleError(f"{destination} is a directory; name the bundle file")
    # Ask first: the snapshot and compression can take minutes.
    passphrase = _passphrase(confirm=True) if with_secrets else ""
    manifest: Dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION, "profile": paths.profile, "created_at": int(time.time()),
        "source_host": socket.gethostname(), "with_state": with_state, "with_secrets": with_secrets, "files": [],
    }
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Staged beside the destination, so the finished file is renamed into
    # place rather than copied across file systems.
    with tempfile.TemporaryDirectory(prefix=".netrune-export-", dir=destination.parent) as staging:
        os.chmod(staging, 0o700)
        plain = Path(staging) / "bundle.tgz"
        with tarfile.open(plain, mode="w:gz") as tar:
            for path, rel in _files(paths.config_dir, skip_names=() if with_secrets else SECRET_CONFIG):
                tar.add(path, arcname=f"config/{rel}", recursive=False)
                manifest["files"].append(f"config/{rel}")
            for name in CACHE_FILES + (SECRET_CACHE if with_secrets else ()):
                path = paths.cache_dir / name
                if path.is_file():
                    tar.add(path, arcname=f"cache/{name}", recursive=False)
                    manifest["files"].append(f"cache/{name}")
            if with_state:
                if paths.sqlite_db.is_file():
                    snapshot = Path(staging) / "netrune.sqlite3"
                    _sqlite_snapshot(paths.sqlite_db, snapshot)
                    tar.add(snapshot, arcname="state/netrune.sqlite3", recursive=False)
                    manifest["files"].append("state/netrune.sqlite3")
                    snapshot.unlink()
                plan = state_plan(paths, backup_dir)
                for path, arcname in plan["entries"]:
                    tar.add(path, arcname=arcname, recursive=False)
                    manifest["files"].append(arcname)
                manifest["roots"] = {"backups": plan["backup_dir"], "data": plan["data_dir"]}
                manifest["left_out"] = plan["left_out"]
            data = json.dumps(manifest, indent=2, sort_keys=True).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mtime, info.mode = len(data), manifest["created_at"], 0o600
            tar.addfile(info, io.BytesIO(data))
        finished = plain
        if with_secrets:
            finished = Path(staging) / "bundle.tgz.gpg"
            _gpg(["--symmetric", "--cipher-algo", "AES256"], passphrase, plain, finished)
            plain.unlink()
        os.chmod(finished, 0o600)
        os.replace(finished, destination)
    manifest["bytes"] = destination.stat().st_size
    manifest["path"] = str(destination)
    return manifest


def _members(tar: tarfile.TarFile) -> List[tarfile.TarInfo]:
    """Regular files under the known roots only: no links, devices, or escapes."""
    safe = []
    for member in tar.getmembers():
        name = member.name
        parts = Path(name).parts
        if member.isdir():
            continue
        if not member.isfile() or name.startswith("/") or ".." in parts or not parts:
            raise BundleError(f"refusing bundle entry {name!r}")
        if name != "manifest.json" and parts[0] not in {"config", "cache", "state", "data"}:
            raise BundleError(f"refusing bundle entry {name!r}")
        safe.append(member)
    return safe


@contextmanager
def read_bundle(source: Path) -> Iterator[tarfile.TarFile]:
    source = Path(source).expanduser()
    with open(source, "rb") as handle:
        encrypted = handle.read(2) != GZIP_MAGIC
    with tempfile.TemporaryDirectory(prefix="netrune-import-") as staging:
        os.chmod(staging, 0o700)
        plain = source
        if encrypted:
            plain = Path(staging) / "bundle.tgz"
            _gpg(["--decrypt"], _passphrase(confirm=False), source, plain)
        with tarfile.open(plain, mode="r:gz") as tar:
            yield tar


def _has_content(layout: Any) -> bool:
    """Whether a profile already holds something an import would overwrite."""
    config = layout.config_dir
    meaningful = [p for p in config.rglob("*") if p.is_file() and p.name not in {"profile.toml", "netsnmp.conf"}] if config.is_dir() else []
    database = layout.state_dir / "netrune.sqlite3"
    return bool(meaningful) or (database.is_file() and database.stat().st_size > 512 * 1024)


def import_bundle(store: Any, source: Path, *, as_name: str = "", force: bool = False) -> Dict[str, Any]:
    """Restore a bundle into a profile (its own name unless `as_name`) and select it."""
    with read_bundle(source) as tar:
        members = _members(tar)
        names = {member.name: member for member in members}
        if "manifest.json" not in names:
            raise BundleError("not a Netrune profile bundle (no manifest)")
        manifest = json.loads(tar.extractfile(names["manifest.json"]).read())
        if int(manifest.get("bundle_version") or 0) > BUNDLE_VERSION:
            raise BundleError("this bundle was written by a newer Netrune; upgrade before importing it")
        layout = store.layout(as_name or manifest.get("profile") or "default")
        if _has_content(layout) and not force:
            raise BundleError(f"profile '{layout.name}' already holds configuration or memory; "
                              "import --as NEW_NAME, or --force to replace it (the old files are kept beside the new)")
        store.ensure(layout.name)
        roots = {"config": layout.config_dir, "cache": layout.cache_dir, "state": layout.state_dir, "data": layout.data_dir}
        stamp = time.strftime("%Y%m%d-%H%M%S")
        restored = []
        for member in members:
            if member.name == "manifest.json":
                continue
            root, _, relative = member.name.partition("/")
            target = roots[root] / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and force:
                target.rename(target.with_name(f"{target.name}.before-import-{stamp}"))
            if root == "state":
                for sidecar in ("-wal", "-shm"):
                    Path(str(target) + sidecar).unlink(missing_ok=True)
            with tar.extractfile(member) as src, open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as dst:
                shutil.copyfileobj(src, dst)
            restored.append(member.name)
    moved = _relocate(layout, manifest, restored)
    store.use(layout.name)
    return {"profile": layout.name, "restored": restored, "manifest": manifest,
            "config_dir": str(layout.config_dir), "relocated": moved}


def _relocate(layout: Any, manifest: Dict[str, Any], restored: List[str]) -> Dict[str, Any]:
    """Point the restored database and configuration at where the files
    landed: backups in data/backups, everything else in the data directory.
    Rows that named other places are left alone."""
    roots = manifest.get("roots") or {}
    new_backups = layout.data_dir / "backups"
    moves = [(str(roots.get("backups") or "").rstrip("/"), str(new_backups)),
             (str(roots.get("data") or "").rstrip("/"), str(layout.data_dir))]
    moves = [(old, new) for old, new in moves if old and old != new]
    report = {"backup_rows": 0, "registers": 0, "backup_dir": ""}
    if not moves:
        return report

    def move(value: str) -> str:
        for old, new in moves:  # backups first: they may sit inside the data directory
            if value == old or value.startswith(old + "/"):
                return new + value[len(old):]
        return value

    database = layout.state_dir / "netrune.sqlite3"
    if "state/netrune.sqlite3" in restored and database.is_file():
        con = sqlite3.connect(database)
        try:
            with con:
                tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "backup_history" in tables:
                    rows = con.execute("SELECT id, path FROM backup_history WHERE path IS NOT NULL").fetchall()
                    changed = [(move(path), row_id) for row_id, path in rows if move(path) != path]
                    con.executemany("UPDATE backup_history SET path=? WHERE id=?", changed)
                    report["backup_rows"] = len(changed)
                if "schema_meta" in tables:
                    row = con.execute("SELECT value FROM schema_meta WHERE key=?", (REGISTRY_MARKER_KEY,)).fetchone()
                    if row and row[0]:
                        counter = [0]

                        def walk(node: Any) -> Any:
                            if isinstance(node, dict):
                                return {key: walk(value) for key, value in node.items()}
                            if isinstance(node, list):
                                return [walk(value) for value in node]
                            if isinstance(node, str) and move(node) != node:
                                counter[0] += 1
                                return move(node)
                            return node
                        try:
                            value = walk(json.loads(row[0]))
                        except ValueError:
                            value = None
                        if value is not None and counter[0]:
                            con.execute("UPDATE schema_meta SET value=? WHERE key=?",
                                        (json.dumps(value, sort_keys=True), REGISTRY_MARKER_KEY))
                            report["registers"] = counter[0]
        finally:
            con.close()
    compat = layout.config_dir / "netsnmp.conf"
    if roots.get("backups") and compat.is_file():
        lines = compat.read_text().splitlines()
        for index, line in enumerate(lines):
            if line.split("=", 1)[0].strip() == "default_backup_dir":
                lines[index] = f"default_backup_dir={new_backups}"
                report["backup_dir"] = str(new_backups)
        if report["backup_dir"]:
            compat.write_text("\n".join(lines) + "\n")
            os.chmod(compat, 0o600)
    return report
