"""Real-time Downloads folder and removable USB drive watcher for SafeMate AI."""

from __future__ import annotations

import logging
import os
import queue
import tempfile
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

try:
    import win32file

    _HAS_WIN32FILE = True
except ImportError:
    _HAS_WIN32FILE = False

try:
    from backend.scanner_engine import (
        ScannerEngine,
        ThreatMatch,
        disinfect_file,
        format_exact_size_mb_gb,
    )
except ImportError:
    from scanner_engine import (
        ScannerEngine,
        ThreatMatch,
        disinfect_file,
        format_exact_size_mb_gb,
    )

logger = logging.getLogger(__name__)

INCOMPLETE_EXTENSIONS = frozenset(
    {
        ".crdownload",
        ".tmp",
        ".temp",
        ".part",
        ".partial",
        ".opdownload",
        ".download",
    }
)


@dataclass(slots=True)
class WatcherAlert:
    """Structured real-time alert emitted to the backend API or WebSocket stream."""

    event_type: str
    source: str
    timestamp: str
    message: str
    file_path: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_incomplete_download(path: Path) -> bool:
    name_lower = path.name.lower()
    if path.suffix.lower() in INCOMPLETE_EXTENSIONS:
        return True
    return name_lower.endswith(".crdownload") or name_lower.endswith(".part")


def _wait_for_file_ready(file_path: Path, timeout_seconds: float = 10.0) -> bool:
    """Wait briefly until a newly downloaded file stops growing and is readable."""
    deadline = time.monotonic() + timeout_seconds
    last_size = -1
    while time.monotonic() < deadline:
        if not file_path.exists() or not file_path.is_file():
            return False
        try:
            current_size = file_path.stat().st_size
            with open(file_path, "rb"):
                pass
            if current_size == last_size:
                return True
            last_size = current_size
        except OSError:
            pass
        time.sleep(0.35)
    return file_path.exists() and file_path.is_file()


def sanitize_zip_archive(
    zip_path: Path,
    scanner: ScannerEngine,
    max_member_extract_bytes: int = 100 * 1024 * 1024,
) -> dict[str, Any]:
    """Scan members of a .zip archive, stripping only infected inner files and keeping the safe archive."""
    if not zip_path.exists() or not zip_path.is_file():
        return {"is_zip": True, "clean": True, "removed_entries": [], "error": "Archive not found."}

    infected_entries: list[dict[str, Any]] = []
    skipped_entries: list[str] = []

    try:
        with zipfile.ZipFile(zip_path, "r") as zf, tempfile.TemporaryDirectory(
            prefix="safemate_zip_"
        ) as tmp_dir:
            tmp_root = Path(tmp_dir)
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.file_size > max_member_extract_bytes:
                    skipped_entries.append(info.filename)
                    continue

                safe_name = Path(info.filename).name or "entry.bin"
                extracted_path = tmp_root / f"{abs(hash(info.filename))}_{safe_name}"
                try:
                    with zf.open(info, "r") as src, open(extracted_path, "wb") as dst:
                        while chunk := src.read(1024 * 1024):
                            dst.write(chunk)
                    match: ThreatMatch | None = scanner.inspect_file(
                        extracted_path, size_bytes=info.file_size
                    )
                    if match is not None:
                        infected_entries.append(
                            {
                                "archive_entry": info.filename,
                                "threat_label": match.threat_label,
                                "detection_source": match.detection_source,
                                "sha256": match.sha256,
                                "size_bytes": info.file_size,
                            }
                        )
                except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                    logger.debug("Could not inspect zip entry %s in %s: %s", info.filename, zip_path, exc)
                    skipped_entries.append(info.filename)
                finally:
                    if extracted_path.exists():
                        try:
                            extracted_path.unlink()
                        except OSError:
                            pass
    except (zipfile.BadZipFile, OSError) as exc:
        return {"is_zip": True, "clean": False, "removed_entries": [], "error": str(exc)}

    if not infected_entries:
        return {
            "is_zip": True,
            "clean": True,
            "removed_entries": [],
            "skipped_entries": skipped_entries,
        }

    infected_names = {entry["archive_entry"] for entry in infected_entries}
    fd, tmp_zip_path = tempfile.mkstemp(prefix=".safemate_zip_", dir=str(zip_path.parent))
    os.close(fd)
    try:
        with zipfile.ZipFile(zip_path, "r") as src, zipfile.ZipFile(
            tmp_zip_path, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for item in src.infolist():
                if item.filename in infected_names:
                    continue
                dst.writestr(item, src.read(item.filename))
        os.replace(tmp_zip_path, zip_path)
    except Exception:
        try:
            os.unlink(tmp_zip_path)
        except OSError:
            pass
        raise

    return {
        "is_zip": True,
        "clean": False,
        "archive_preserved": True,
        "removed_entries": infected_entries,
        "skipped_entries": skipped_entries,
    }


def _get_removable_drive_roots() -> set[str]:
    """Return currently mounted removable drive root paths (Windows USB/external drives)."""
    removable: set[str] = set()
    for part in psutil.disk_partitions(all=False):
        mount = part.mountpoint
        opts_lower = part.opts.lower()
        is_removable = "removable" in opts_lower

        if not is_removable and _HAS_WIN32FILE and os.name == "nt":
            try:
                drive_type = win32file.GetDriveType(mount)
                if drive_type == win32file.DRIVE_REMOVABLE:
                    is_removable = True
            except Exception:
                pass

        if is_removable and Path(mount).exists():
            removable.add(mount)
    return removable


class _DownloadsEventHandler(FileSystemEventHandler):
    """Watchdog handler that triggers scans when browser downloads finish."""

    def __init__(self, watcher: "RealtimeWatcher") -> None:
        super().__init__()
        self._watcher = watcher

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._watcher._schedule_download_scan(Path(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory and hasattr(event, "dest_path"):
            self._watcher._schedule_download_scan(Path(event.dest_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._watcher._schedule_download_scan(Path(event.src_path))


class RealtimeWatcher:
    """Coordinates real-time Downloads monitoring and USB removable drive detection."""

    def __init__(
        self,
        downloads_dir: str | Path | None = None,
        scanner: ScannerEngine | None = None,
        alert_callback: Callable[[dict[str, Any]], None] | None = None,
        usb_poll_interval: float = 2.0,
        auto_disinfect: bool = True,
    ) -> None:
        self.downloads_dir = Path(downloads_dir) if downloads_dir else (Path.home() / "Downloads")
        self.scanner = scanner or ScannerEngine()
        self.alert_callback = alert_callback
        self.usb_poll_interval = max(0.5, usb_poll_interval)
        self.auto_disinfect = auto_disinfect

        self.alerts: queue.Queue[dict[str, Any]] = queue.Queue()
        self._observer: Observer | None = None
        self._stop_event = threading.Event()
        self._usb_thread: threading.Thread | None = None
        self._scan_lock = threading.Lock()
        self._recent_scans: dict[str, float] = {}
        self._known_removable_drives: set[str] = set()

    @property
    def is_running(self) -> bool:
        return not self._stop_event.is_set() and (
            (self._observer is not None and self._observer.is_alive())
            or (self._usb_thread is not None and self._usb_thread.is_alive())
        )

    def start(self) -> None:
        """Start both the Downloads watchdog observer and removable drive monitor."""
        if self.is_running:
            return

        self._stop_event.clear()
        self._known_removable_drives = _get_removable_drive_roots()

        if self.downloads_dir.exists() and self.downloads_dir.is_dir():
            handler = _DownloadsEventHandler(self)
            observer = Observer()
            observer.schedule(handler, str(self.downloads_dir), recursive=False)
            observer.start()
            self._observer = observer
            logger.info("Started Downloads watcher on %s", self.downloads_dir)
        else:
            logger.warning("Downloads directory does not exist: %s", self.downloads_dir)

        self._usb_thread = threading.Thread(
            target=self._poll_removable_drives,
            name="SafeMate-USB-Watcher",
            daemon=True,
        )
        self._usb_thread.start()
        logger.info("Started removable drive watcher.")

    def stop(self) -> None:
        """Stop all background watchers cleanly."""
        self._stop_event.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5.0)
            self._observer = None
        if self._usb_thread is not None:
            self._usb_thread.join(timeout=5.0)
            self._usb_thread = None

    def drain_alerts(self) -> list[dict[str, Any]]:
        """Return and clear all queued alerts."""
        items: list[dict[str, Any]] = []
        while True:
            try:
                items.append(self.alerts.get_nowait())
            except queue.Empty:
                break
        return items

    def _emit(self, alert: WatcherAlert) -> None:
        payload = alert.to_dict()
        self.alerts.put(payload)
        if self.alert_callback:
            try:
                self.alert_callback(payload)
            except Exception:
                logger.exception("Alert callback failed.")

    def _schedule_download_scan(self, file_path: Path) -> None:
        if _is_incomplete_download(file_path):
            return

        key = str(file_path).lower()
        now = time.monotonic()
        with self._scan_lock:
            last = self._recent_scans.get(key, 0.0)
            if now - last < 2.0:
                return
            self._recent_scans[key] = now

        worker = threading.Thread(
            target=self.process_completed_download,
            args=(file_path,),
            name=f"SafeMate-Scan-{file_path.name[:24]}",
            daemon=True,
        )
        worker.start()

    def process_completed_download(self, file_path: Path) -> dict[str, Any] | None:
        """Scan a completed download, sanitizing infected .zip entries or handling threats."""
        if _is_incomplete_download(file_path):
            return None
        if not _wait_for_file_ready(file_path):
            return None

        now_iso = datetime.now(timezone.utc).isoformat()

        if file_path.suffix.lower() == ".zip":
            zip_result = sanitize_zip_archive(file_path, self.scanner)
            if zip_result.get("removed_entries"):
                alert = WatcherAlert(
                    event_type="zip_sanitized",
                    source="downloads_watcher",
                    timestamp=now_iso,
                    file_path=str(file_path),
                    message=(
                        f"Removed {len(zip_result['removed_entries'])} infected file(s) from "
                        f"'{file_path.name}' and preserved the safe archive."
                    ),
                    details=zip_result,
                )
                self._emit(alert)
                return alert.to_dict()

        try:
            size_bytes = file_path.stat(follow_symlinks=False).st_size
            match = self.scanner.inspect_file(file_path, size_bytes=size_bytes)
        except OSError as exc:
            logger.debug("Download scan error for %s: %s", file_path, exc)
            return None

        if match is None:
            return None

        return self._handle_detected_threat(file_path, match, source="downloads_watcher")

    def _handle_detected_threat(
        self,
        file_path: Path,
        match: ThreatMatch,
        source: str,
    ) -> dict[str, Any]:
        """Apply disinfection, auto-quarantine, or pause-and-alert policy to a threat."""
        now_iso = datetime.now(timezone.utc).isoformat()
        outcome = self.scanner._apply_protection_policy(file_path, match)

        if outcome["policy"] == "auto_quarantined":
            alert = WatcherAlert(
                event_type="threat_quarantined",
                source=source,
                timestamp=now_iso,
                file_path=str(file_path),
                message=f"Moved threat '{match.threat_label}' in '{file_path.name}' to Quarantine.",
                details=outcome["payload"],
            )
            self._emit(alert)
            return alert.to_dict()

        paused_payload = outcome["payload"]
        if self.auto_disinfect and paused_payload.get("can_disinfect"):
            disinfect_res = disinfect_file(file_path)
            if disinfect_res.get("success"):
                alert = WatcherAlert(
                    event_type="threat_disinfected",
                    source=source,
                    timestamp=now_iso,
                    file_path=str(file_path),
                    message=(
                        f"Cleaned virus from '{file_path.name}' ({match.threat_label}) "
                        "and kept your file safe."
                    ),
                    details={**paused_payload, "disinfection": disinfect_res},
                )
                self._emit(alert)
                return alert.to_dict()

        size_info = format_exact_size_mb_gb(match.size_bytes)
        alert = WatcherAlert(
            event_type="threat_paused",
            source=source,
            timestamp=now_iso,
            file_path=str(file_path),
            message=(
                f"Threat detected in protected file '{file_path.name}' "
                f"({size_info['exact_size']}): {match.threat_label}. Needs your decision."
            ),
            details=paused_payload,
        )
        self._emit(alert)
        return alert.to_dict()

    def _poll_removable_drives(self) -> None:
        """Poll for newly inserted removable USB/external drives and scan them immediately."""
        while not self._stop_event.wait(self.usb_poll_interval):
            current_drives = _get_removable_drive_roots()
            newly_inserted = sorted(current_drives - self._known_removable_drives)
            self._known_removable_drives = current_drives

            for drive_root in newly_inserted:
                self.scan_removable_drive(Path(drive_root))

    def scan_removable_drive(self, drive_root: Path) -> dict[str, Any]:
        """Immediately scan a newly inserted removable drive and clean or alert on threats."""
        logger.info("Removable drive detected at %s; starting immediate scan.", drive_root)
        zip_cleanups: list[dict[str, Any]] = []
        for dirpath, _, filenames in os.walk(drive_root, topdown=True, followlinks=False):
            for name in filenames:
                if name.lower().endswith(".zip"):
                    zpath = Path(dirpath) / name
                    res = sanitize_zip_archive(zpath, self.scanner)
                    if res.get("removed_entries"):
                        zip_cleanups.append({"path": str(zpath), **res})

        scan_result = self.scanner.custom_scan([drive_root])

        disinfected_items: list[dict[str, Any]] = []
        remaining_paused: list[dict[str, Any]] = []
        for paused in scan_result.get("paused_alerts", []):
            if self.auto_disinfect and paused.get("can_disinfect"):
                res = disinfect_file(paused["full_path"])
                if res.get("success"):
                    disinfected_items.append({**paused, "disinfection": res})
                    continue
            remaining_paused.append(paused)

        scan_result["paused_alerts"] = remaining_paused
        scan_result["disinfected"] = disinfected_items
        scan_result["zip_sanitized"] = zip_cleanups

        alert = WatcherAlert(
            event_type="usb_scan_complete",
            source="usb_watcher",
            timestamp=datetime.now(timezone.utc).isoformat(),
            file_path=str(drive_root),
            message=(
                f"Removable drive '{drive_root}' scanned: "
                f"{scan_result['threats_detected']} threat(s) found."
            ),
            details=scan_result,
        )
        self._emit(alert)
        return scan_result
