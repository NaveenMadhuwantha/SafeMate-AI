"""Safe temporary and cache folder scanner and cleaner for SafeMate AI."""

from __future__ import annotations

import logging
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

try:
    import pywintypes
    import win32con
    import win32file

    _HAS_WIN32 = True
except ImportError:
    _HAS_WIN32 = False

logger = logging.getLogger(__name__)

# Critical paths that must never be targeted directly for recursive cleanup.
_FORBIDDEN_ROOT_NAMES = {
    "",
    "\\",
    "/",
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
}


@dataclass(slots=True)
class TargetCategory:
    """Represents a selectable temporary or cache folder category."""

    id: str
    name: str
    description: str
    paths: list[str]


@dataclass(slots=True)
class FolderScanResult:
    """Scan breakdown for a single target folder."""

    path: str
    exists: bool
    total_files: int = 0
    reclaimable_files: int = 0
    locked_files: int = 0
    skipped_recent_files: int = 0
    total_bytes: int = 0
    reclaimable_bytes: int = 0
    locked_bytes: int = 0
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class ScanSummary:
    """Aggregated scan metrics across all selected folders."""

    folders: list[FolderScanResult] = field(default_factory=list)
    total_files: int = 0
    reclaimable_files: int = 0
    locked_files: int = 0
    skipped_recent_files: int = 0
    total_bytes: int = 0
    reclaimable_bytes: int = 0
    locked_bytes: int = 0
    reclaimable_formatted: str = "0 B"

    def to_dict(self) -> dict:
        return {
            "folders": [folder.to_dict() for folder in self.folders],
            "total_files": self.total_files,
            "reclaimable_files": self.reclaimable_files,
            "locked_files": self.locked_files,
            "skipped_recent_files": self.skipped_recent_files,
            "total_bytes": self.total_bytes,
            "reclaimable_bytes": self.reclaimable_bytes,
            "locked_bytes": self.locked_bytes,
            "reclaimable_formatted": self.reclaimable_formatted,
        }


@dataclass(slots=True)
class FolderCleanResult:
    """Cleanup outcome for a single target folder."""

    path: str
    exists: bool
    removed_files: int = 0
    removed_dirs: int = 0
    freed_bytes: int = 0
    skipped_locked_files: int = 0
    skipped_recent_files: int = 0
    failed_files: int = 0
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class CleanSummary:
    """Aggregated cleanup metrics across all selected folders."""

    dry_run: bool
    folders: list[FolderCleanResult] = field(default_factory=list)
    removed_files: int = 0
    removed_dirs: int = 0
    freed_bytes: int = 0
    freed_formatted: str = "0 B"
    skipped_locked_files: int = 0
    skipped_recent_files: int = 0
    failed_files: int = 0

    def to_dict(self) -> dict:
        return {
            "dry_run": self.dry_run,
            "folders": [folder.to_dict() for folder in self.folders],
            "removed_files": self.removed_files,
            "removed_dirs": self.removed_dirs,
            "freed_bytes": self.freed_bytes,
            "freed_formatted": self.freed_formatted,
            "skipped_locked_files": self.skipped_locked_files,
            "skipped_recent_files": self.skipped_recent_files,
            "failed_files": self.failed_files,
        }


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def get_preset_categories() -> list[TargetCategory]:
    """Return preset user-selectable temporary and cache folder categories."""
    local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    user_temp = Path(os.environ.get("TEMP") or os.environ.get("TMP") or (local_app_data / "Temp"))
    windows_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))

    return [
        TargetCategory(
            id="user_temp",
            name="User Temporary Files",
            description="Temporary files left by apps you use (%TEMP%).",
            paths=[str(user_temp)],
        ),
        TargetCategory(
            id="windows_temp",
            name="Windows Temp Files",
            description="System-wide Windows temporary files.",
            paths=[str(windows_root / "Temp")],
        ),
        TargetCategory(
            id="windows_update_cache",
            name="Windows Update Cache",
            description="Old Windows Update installer files.",
            paths=[str(windows_root / "SoftwareDistribution" / "Download")],
        ),
        TargetCategory(
            id="browser_caches",
            name="Browser Cache",
            description="Temporary cache files for Chrome, Edge, and Brave.",
            paths=[
                str(local_app_data / "Google" / "Chrome" / "User Data" / "Default" / "Cache"),
                str(local_app_data / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache"),
                str(local_app_data / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache"),
            ],
        ),
        TargetCategory(
            id="dev_caches",
            name="Package Caches",
            description="Downloaded package caches for pip and npm.",
            paths=[
                str(local_app_data / "pip" / "Cache"),
                str(local_app_data / "npm-cache"),
            ],
        ),
    ]


def _is_safe_target_path(path: Path) -> tuple[bool, str | None]:
    """Validate that a target path is safe to scan and clean."""
    try:
        resolved = path.resolve(strict=False)
    except OSError as exc:
        return False, f"Invalid path: {exc}"

    if path.is_symlink():
        return False, "Refusing to target a symbolic link."

    if len(resolved.parts) <= 1:
        return False, "Refusing to target a filesystem root directory."

    user_home = Path.home().resolve(strict=False)
    if resolved == user_home:
        return False, "Refusing to target the user home directory directly."

    if resolved.name.lower() in _FORBIDDEN_ROOT_NAMES and len(resolved.parts) <= 3:
        return False, f"Refusing to target protected system directory: {resolved}"

    return True, None


def _resolve_target_paths(
    selected_paths: Iterable[str | Path] | None = None,
    categories: Iterable[str] | None = None,
) -> list[Path]:
    """Resolve deduplicated target paths from explicit paths and/or preset category IDs."""
    raw_paths: list[Path] = []

    if categories is not None:
        category_set = set(categories)
        for category in get_preset_categories():
            if category.id in category_set:
                raw_paths.extend(Path(p) for p in category.paths)

    if selected_paths is not None:
        raw_paths.extend(Path(p) for p in selected_paths)

    if selected_paths is None and categories is None:
        for category in get_preset_categories():
            raw_paths.extend(Path(p) for p in category.paths)

    deduped: list[Path] = []
    seen: set[str] = set()
    for path in raw_paths:
        expanded = Path(os.path.expandvars(os.path.expanduser(str(path))))
        key = str(expanded).lower()
        if key not in seen:
            seen.add(key)
            deduped.append(expanded)
    return deduped


def is_file_locked(file_path: Path) -> bool:
    """Return True if the file appears locked or inaccessible by another process."""
    if _HAS_WIN32:
        handle = None
        try:
            handle = win32file.CreateFile(
                str(file_path),
                win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                0,
                None,
                win32con.OPEN_EXISTING,
                win32con.FILE_ATTRIBUTE_NORMAL,
                None,
            )
            return False
        except pywintypes.error:
            return True
        except OSError:
            return True
        finally:
            if handle is not None:
                try:
                    win32file.CloseHandle(handle)
                except Exception:
                    pass

    try:
        with open(file_path, "r+b"):
            return False
    except OSError:
        return True


def _iter_files_safely(root: Path) -> Iterable[Path]:
    """Yield regular files under root without following symlinks or junctions."""
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            yield Path(entry.path)
                    except OSError:
                        continue
        except OSError as exc:
            logger.debug("Skipping unreadable directory %s: %s", current, exc)


def _is_too_recent(stat_result: os.stat_result, min_age_seconds: float, now: float) -> bool:
    """Return True when a file was modified more recently than min_age_seconds."""
    if min_age_seconds <= 0:
        return False
    return (now - stat_result.st_mtime) < min_age_seconds


def scan_temp_folders(
    selected_paths: Iterable[str | Path] | None = None,
    categories: Iterable[str] | None = None,
    min_age_hours: float = 0.0,
    check_locks: bool = True,
) -> ScanSummary:
    """Scan selected temp/cache folders and calculate reclaimable storage."""
    targets = _resolve_target_paths(selected_paths=selected_paths, categories=categories)
    summary = ScanSummary()
    min_age_seconds = max(0.0, min_age_hours) * 3600.0
    now = time.time()

    for target in targets:
        safe, reason = _is_safe_target_path(target)
        if not safe:
            summary.folders.append(
                FolderScanResult(path=str(target), exists=target.exists(), error=reason)
            )
            continue

        if not target.exists() or not target.is_dir():
            summary.folders.append(FolderScanResult(path=str(target), exists=False))
            continue

        folder_result = FolderScanResult(path=str(target), exists=True)
        for file_path in _iter_files_safely(target):
            try:
                stat_res = file_path.stat(follow_symlinks=False)
            except OSError:
                folder_result.total_files += 1
                folder_result.locked_files += 1
                continue

            size = stat_res.st_size
            folder_result.total_files += 1
            folder_result.total_bytes += size

            if _is_too_recent(stat_res, min_age_seconds, now):
                folder_result.skipped_recent_files += 1
                continue

            if check_locks and is_file_locked(file_path):
                folder_result.locked_files += 1
                folder_result.locked_bytes += size
            else:
                folder_result.reclaimable_files += 1
                folder_result.reclaimable_bytes += size

        summary.folders.append(folder_result)
        summary.total_files += folder_result.total_files
        summary.reclaimable_files += folder_result.reclaimable_files
        summary.locked_files += folder_result.locked_files
        summary.skipped_recent_files += folder_result.skipped_recent_files
        summary.total_bytes += folder_result.total_bytes
        summary.reclaimable_bytes += folder_result.reclaimable_bytes
        summary.locked_bytes += folder_result.locked_bytes

    summary.reclaimable_formatted = format_bytes(summary.reclaimable_bytes)
    return summary


def _remove_empty_subdirectories(root: Path) -> int:
    """Remove empty subdirectories below root without removing root itself."""
    removed_dirs = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current = Path(dirpath)
        if current == root or current.is_symlink():
            continue
        if not dirnames and not filenames:
            try:
                current.rmdir()
                removed_dirs += 1
            except OSError:
                continue
        else:
            try:
                if not any(current.iterdir()):
                    current.rmdir()
                    removed_dirs += 1
            except OSError:
                continue
    return removed_dirs


def clean_temp_folders(
    selected_paths: Iterable[str | Path] | None = None,
    categories: Iterable[str] | None = None,
    min_age_hours: float = 0.0,
    remove_empty_dirs: bool = True,
    dry_run: bool = False,
) -> CleanSummary:
    """Safely delete unlocked temporary and cache files in selected folders."""
    targets = _resolve_target_paths(selected_paths=selected_paths, categories=categories)
    summary = CleanSummary(dry_run=dry_run)
    min_age_seconds = max(0.0, min_age_hours) * 3600.0
    now = time.time()

    for target in targets:
        safe, reason = _is_safe_target_path(target)
        if not safe:
            summary.folders.append(
                FolderCleanResult(path=str(target), exists=target.exists(), error=reason)
            )
            continue

        if not target.exists() or not target.is_dir():
            summary.folders.append(FolderCleanResult(path=str(target), exists=False))
            continue

        folder_result = FolderCleanResult(path=str(target), exists=True)
        for file_path in _iter_files_safely(target):
            try:
                stat_res = file_path.stat(follow_symlinks=False)
            except OSError:
                folder_result.skipped_locked_files += 1
                continue

            if _is_too_recent(stat_res, min_age_seconds, now):
                folder_result.skipped_recent_files += 1
                continue

            if is_file_locked(file_path):
                folder_result.skipped_locked_files += 1
                continue

            size = stat_res.st_size
            if dry_run:
                folder_result.removed_files += 1
                folder_result.freed_bytes += size
                continue

            try:
                file_path.unlink()
                folder_result.removed_files += 1
                folder_result.freed_bytes += size
            except PermissionError:
                folder_result.skipped_locked_files += 1
            except FileNotFoundError:
                continue
            except OSError as exc:
                logger.debug("Failed deleting %s: %s", file_path, exc)
                folder_result.failed_files += 1

        if remove_empty_dirs and not dry_run:
            folder_result.removed_dirs = _remove_empty_subdirectories(target)

        summary.folders.append(folder_result)
        summary.removed_files += folder_result.removed_files
        summary.removed_dirs += folder_result.removed_dirs
        summary.freed_bytes += folder_result.freed_bytes
        summary.skipped_locked_files += folder_result.skipped_locked_files
        summary.skipped_recent_files += folder_result.skipped_recent_files
        summary.failed_files += folder_result.failed_files

    summary.freed_formatted = format_bytes(summary.freed_bytes)
    return summary
