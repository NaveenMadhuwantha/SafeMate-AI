"""Post-installation setup file detection, verification, archiving, and cleanup for SafeMate AI."""

from __future__ import annotations

import logging
import os
import queue
import re
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    import winreg

    _HAS_WINREG = True
except ImportError:
    winreg = None  # type: ignore[assignment]
    _HAS_WINREG = False

try:
    from backend.scanner_engine import format_exact_size_mb_gb, permanent_delete
except ImportError:
    from scanner_engine import format_exact_size_mb_gb, permanent_delete

logger = logging.getLogger(__name__)

INSTALLER_EXTENSIONS = frozenset({".exe", ".msi", ".iso"})

DEFAULT_MIN_INSTALLER_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUP_DIR = Path.home() / "SafeMate_Backups"

_INSTALLER_FILENAME_HINTS = (
    "setup",
    "install",
    "installer",
    "bootstrap",
    "redist",
    "webinstall",
    "update",
    "updater",
)

_PORTABLE_FILENAME_HINTS = (
    "portable",
    "standalone",
    "nopack",
    "portableapps",
)

_INSTALLER_BINARY_MARKERS = (
    b"Inno Setup",
    b"Nullsoft Install System",
    b"NullsoftInst",
    b"InstallShield",
    b"WiX Toolset",
    b"WixBurn",
    b"Windows Installer",
    b"Squirrel",
    b"7zS.sfx",
    b"WinRAR SFX",
    b"NSIS Error",
)

_UNINSTALL_REGISTRY_LOCATIONS = (
    (getattr(winreg, "HKEY_LOCAL_MACHINE", None), r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (
        getattr(winreg, "HKEY_LOCAL_MACHINE", None),
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (getattr(winreg, "HKEY_CURRENT_USER", None), r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
)


@dataclass(slots=True)
class InstalledAppRecord:
    """Snapshot entry representing an installed Windows desktop application."""

    key_id: str
    app_name: str
    publisher: str = ""
    install_location: str = ""
    display_version: str = ""


@dataclass(slots=True)
class InstallerMatchAlert:
    """Alert prompting the user to archive or delete an unneeded installer file."""

    app_name: str
    file_name: str
    full_path: str
    size_bytes: int
    size_formatted: str
    verification_reason: str
    message: str
    options: list[str] = field(default_factory=lambda: ["compress", "delete", "keep"])
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _format_human_size(size_bytes: int) -> str:
    info = format_exact_size_mb_gb(size_bytes)
    if size_bytes >= 1024 * 1024 * 1024:
        return f"{info['size_gb']:.2f} GB"
    return f"{info['size_mb']:.2f} MB"


def _normalize_tokens(text: str) -> set[str]:
    cleaned = re.sub(r"[^a-z0-9]+", " ", text.lower())
    stop = {"setup", "installer", "install", "win64", "win32", "x64", "x86", "exe", "msi", "iso", "v"}
    return {
        tok
        for tok in cleaned.split()
        if len(tok) >= 3 and tok not in stop and not tok.isdigit()
    }


def snapshot_installed_apps() -> dict[str, InstalledAppRecord]:
    """Read Windows Registry Uninstall keys and Program Files folders into a snapshot dict."""
    apps: dict[str, InstalledAppRecord] = {}

    if _HAS_WINREG:
        for root_hive, subkey_path in _UNINSTALL_REGISTRY_LOCATIONS:
            if root_hive is None:
                continue
            try:
                with winreg.OpenKey(root_hive, subkey_path) as parent_key:
                    subkey_count = winreg.QueryInfoKey(parent_key)[0]
                    for idx in range(subkey_count):
                        try:
                            sub_name = winreg.EnumKey(parent_key, idx)
                            with winreg.OpenKey(parent_key, sub_name) as app_key:
                                display_name = _read_reg_str(app_key, "DisplayName")
                                if not display_name:
                                    continue
                                system_comp = _read_reg_int(app_key, "SystemComponent")
                                if system_comp == 1:
                                    continue
                                key_id = f"reg:{subkey_path}\\{sub_name}"
                                apps[key_id] = InstalledAppRecord(
                                    key_id=key_id,
                                    app_name=display_name.strip(),
                                    publisher=_read_reg_str(app_key, "Publisher") or "",
                                    install_location=_read_reg_str(app_key, "InstallLocation") or "",
                                    display_version=_read_reg_str(app_key, "DisplayVersion") or "",
                                )
                        except OSError:
                            continue
            except OSError:
                continue

    for prog_dir in _get_program_files_dirs():
        if not prog_dir.exists() or not prog_dir.is_dir():
            continue
        try:
            with os.scandir(prog_dir) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        key_id = f"dir:{entry.path.lower()}"
                        apps.setdefault(
                            key_id,
                            InstalledAppRecord(
                                key_id=key_id,
                                app_name=entry.name,
                                install_location=entry.path,
                            ),
                        )
        except OSError:
            continue

    return apps


def _read_reg_str(key: Any, value_name: str) -> str | None:
    try:
        value, _ = winreg.QueryValueEx(key, value_name)
        return str(value) if value is not None else None
    except OSError:
        return None


def _read_reg_int(key: Any, value_name: str) -> int | None:
    try:
        value, _ = winreg.QueryValueEx(key, value_name)
        return int(value)
    except (OSError, ValueError, TypeError):
        return None


def _get_program_files_dirs() -> list[Path]:
    candidates = [
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
        os.environ.get("LOCALAPPDATA") and str(Path(os.environ["LOCALAPPDATA"]) / "Programs"),
    ]
    return [Path(p) for p in candidates if p]


def is_installer_file(file_path: str | Path) -> tuple[bool, str]:
    """Verify whether a file is an installer package rather than a standalone portable app."""
    path = Path(file_path)
    if not path.exists() or not path.is_file() or path.is_symlink():
        return False, "Not a valid regular file."

    ext = path.suffix.lower()
    if ext not in INSTALLER_EXTENSIONS:
        return False, f"Unsupported extension '{ext}'."

    stem_lower = path.stem.lower()
    if any(hint in stem_lower for hint in _PORTABLE_FILENAME_HINTS):
        return False, "Filename indicates a standalone portable application."

    if ext == ".msi":
        return True, "Windows Installer (.msi) package."

    if ext == ".iso":
        return True, "Disk image (.iso) installation media."

    if _looks_like_portable_app_folder(path):
        return False, "Executable resides alongside portable app runtime files."

    if any(hint in stem_lower for hint in _INSTALLER_FILENAME_HINTS):
        return True, "Executable filename matches installer naming convention."

    marker = _scan_exe_for_installer_markers(path)
    if marker is not None:
        return True, f"Executable contains installer framework signature ({marker})."

    return False, "Executable lacks installer signatures and may be a standalone portable app."


def _looks_like_portable_app_folder(exe_path: Path) -> bool:
    """Detect whether an .exe sits inside an extracted portable app folder rather than Downloads."""
    parent = exe_path.parent
    common_drop_folders = {"downloads", "desktop", "installers", "temp"}
    if parent.name.lower() in common_drop_folders:
        return False

    try:
        sibling_names = [entry.name.lower() for entry in os.scandir(parent)]
    except OSError:
        return False

    has_portable_ini = any(name.endswith(".ini") or name == "portable" for name in sibling_names)
    dll_count = sum(1 for name in sibling_names if name.endswith(".dll"))
    return has_portable_ini or dll_count >= 3


def _scan_exe_for_installer_markers(exe_path: Path) -> str | None:
    """Inspect bounded slices of an .exe file for common installer framework strings."""
    try:
        size = exe_path.stat().st_size
        with open(exe_path, "rb") as handle:
            if handle.read(2) != b"MZ":
                return None
            handle.seek(0)
            head = handle.read(min(size, 512 * 1024))
            tail = b""
            if size > 512 * 1024:
                handle.seek(max(0, size - 512 * 1024))
                tail = handle.read(512 * 1024)
    except OSError:
        return None

    blob = head + tail
    for marker in _INSTALLER_BINARY_MARKERS:
        if marker in blob:
            return marker.decode("ascii", errors="ignore")
    return None


def compress_installer(
    file_path: str | Path,
    backup_dir: str | Path = DEFAULT_BACKUP_DIR,
) -> dict[str, Any]:
    """Zip an installer file into SafeMate_Backups and remove the original setup file."""
    source = Path(file_path)
    if not source.exists() or not source.is_file() or source.is_symlink():
        return {
            "success": False,
            "file_path": str(source),
            "error": "Installer file does not exist or is not a regular file.",
        }

    dest_dir = Path(backup_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive_path = dest_dir / f"{source.stem}_{stamp}.zip"
    original_size = source.stat().st_size

    try:
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(source, arcname=source.name)

        with zipfile.ZipFile(archive_path, "r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                raise zipfile.BadZipFile(f"Corrupt member in archive: {bad_member}")

        compressed_size = archive_path.stat().st_size
        delete_res = permanent_delete(source)
        if not delete_res.get("deleted"):
            return {
                "success": False,
                "file_path": str(source),
                "archive_path": str(archive_path),
                "error": f"Archived successfully but failed to remove original: {delete_res.get('error')}",
            }

        space_saved = max(0, original_size - compressed_size)
        return {
            "success": True,
            "file_path": str(source),
            "archive_path": str(archive_path),
            "original_size_bytes": original_size,
            "compressed_size_bytes": compressed_size,
            "space_saved_bytes": space_saved,
            "space_saved_formatted": _format_human_size(space_saved),
        }
    except Exception as exc:
        if archive_path.exists():
            try:
                archive_path.unlink()
            except OSError:
                pass
        return {"success": False, "file_path": str(source), "error": str(exc)}


def delete_installer(file_path: str | Path) -> dict[str, Any]:
    """Permanently delete a verified installer file from disk."""
    source = Path(file_path)
    size_bytes = source.stat().st_size if source.exists() and source.is_file() else 0
    res = permanent_delete(source)
    return {
        "success": bool(res.get("deleted")),
        "file_path": str(source),
        "freed_bytes": size_bytes if res.get("deleted") else 0,
        "freed_formatted": _format_human_size(size_bytes) if res.get("deleted") else "0.00 MB",
        "error": res.get("error"),
    }


class InstallerManager:
    """Monitors newly installed apps and matches them to unneeded local setup files."""

    def __init__(
        self,
        watch_folders: Iterable[str | Path] | None = None,
        backup_dir: str | Path = DEFAULT_BACKUP_DIR,
        min_installer_bytes: int = DEFAULT_MIN_INSTALLER_BYTES,
        recent_window_days: float = 14.0,
        poll_interval: float = 5.0,
        alert_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        home = Path.home()
        default_folders = [home / "Downloads", home / "Desktop"]
        self.watch_folders = [Path(p) for p in watch_folders] if watch_folders else default_folders
        self.backup_dir = Path(backup_dir)
        self.min_installer_bytes = max(0, min_installer_bytes)
        self.recent_window_seconds = max(60.0, recent_window_days * 86400.0)
        self.poll_interval = max(1.0, poll_interval)
        self.alert_callback = alert_callback

        self.alerts: queue.Queue[dict[str, Any]] = queue.Queue()
        self._baseline_apps: dict[str, InstalledAppRecord] = {}
        self._notified_pairs: set[tuple[str, str]] = set()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def start(self) -> None:
        """Capture baseline installed apps and start polling for new installations."""
        if self.is_running:
            return
        self._stop_event.clear()
        self._baseline_apps = snapshot_installed_apps()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="SafeMate-Installer-Manager",
            daemon=True,
        )
        self._thread.start()
        logger.info("Started InstallerManager with %d baseline app records.", len(self._baseline_apps))

    def stop(self) -> None:
        """Stop monitoring for new app installations."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def drain_alerts(self) -> list[dict[str, Any]]:
        """Return and clear queued post-install cleanup alerts."""
        items: list[dict[str, Any]] = []
        while True:
            try:
                items.append(self.alerts.get_nowait())
            except queue.Empty:
                break
        return items

    def check_for_new_installations(self) -> list[dict[str, Any]]:
        """Compare current installed apps against baseline and match setup files."""
        current = snapshot_installed_apps()
        new_keys = set(current.keys()) - set(self._baseline_apps.keys())
        if not new_keys:
            return []

        new_apps = [current[k] for k in new_keys]
        self._baseline_apps = current

        candidate_installers = self._find_recent_installers()
        generated_alerts: list[dict[str, Any]] = []

        for app in new_apps:
            match = self._match_installer_to_app(app, candidate_installers)
            if match is None:
                continue

            installer_path, size_bytes, reason = match
            pair_key = (app.app_name.lower(), str(installer_path).lower())
            if pair_key in self._notified_pairs:
                continue
            self._notified_pairs.add(pair_key)

            size_str = _format_human_size(size_bytes)
            prompt_msg = (
                f"You just installed {app.app_name}. The setup file "
                f"({installer_path.name}, {size_str}) is no longer needed. "
                "Would you like to ZIP/archive it to a backup folder to save space, "
                "or permanently DELETE it?"
            )
            alert = InstallerMatchAlert(
                app_name=app.app_name,
                file_name=installer_path.name,
                full_path=str(installer_path),
                size_bytes=size_bytes,
                size_formatted=size_str,
                verification_reason=reason,
                message=prompt_msg,
                timestamp=datetime.now(timezone.utc).isoformat(),
            ).to_dict()

            self.alerts.put(alert)
            generated_alerts.append(alert)
            if self.alert_callback:
                try:
                    self.alert_callback(alert)
                except Exception:
                    logger.exception("InstallerManager alert callback failed.")

        return generated_alerts

    def _find_recent_installers(self) -> list[tuple[Path, int, float, str]]:
        """Discover recent, verified large installer files in watched user folders."""
        now = time.time()
        results: list[tuple[Path, int, float, str]] = []
        seen: set[str] = set()

        for folder in self.watch_folders:
            if not folder.exists() or not folder.is_dir():
                continue
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        path = Path(entry.path)
                        key = str(path).lower()
                        if key in seen:
                            continue
                        seen.add(key)

                        if path.suffix.lower() not in INSTALLER_EXTENSIONS:
                            continue
                        try:
                            stat_res = path.stat(follow_symlinks=False)
                        except OSError:
                            continue

                        if stat_res.st_size < self.min_installer_bytes:
                            continue
                        recency_ts = max(stat_res.st_mtime, stat_res.st_atime)
                        if (now - recency_ts) > self.recent_window_seconds:
                            continue

                        is_inst, reason = is_installer_file(path)
                        if is_inst:
                            results.append((path, stat_res.st_size, recency_ts, reason))
            except OSError:
                continue

        results.sort(key=lambda item: item[2], reverse=True)
        return results

    def _match_installer_to_app(
        self,
        app: InstalledAppRecord,
        candidates: list[tuple[Path, int, float, str]],
    ) -> tuple[Path, int, str] | None:
        """Find the best matching verified installer for a newly installed application."""
        app_tokens = _normalize_tokens(f"{app.app_name} {app.publisher}")
        if not app_tokens:
            return None

        best_score = 0
        best_match: tuple[Path, int, str] | None = None

        for path, size_bytes, _, reason in candidates:
            file_tokens = _normalize_tokens(path.stem)
            overlap = app_tokens & file_tokens
            if overlap:
                score = len(overlap)
                if score > best_score:
                    best_score = score
                    best_match = (path, size_bytes, reason)
                continue

            compact_stem = re.sub(r"[^a-z0-9]", "", path.stem.lower())
            compact_app = re.sub(r"[^a-z0-9]", "", app.app_name.lower())
            if len(compact_app) >= 4 and compact_app in compact_stem:
                return (path, size_bytes, reason)

        return best_match

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            try:
                self.check_for_new_installations()
            except Exception:
                logger.exception("Error while checking for new installations.")
