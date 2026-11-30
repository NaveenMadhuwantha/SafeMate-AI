"""Core malware scanning, threat definition updater, protection, and disinfection engine for SafeMate AI."""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import psutil
import requests

if os.name == "nt":
    from ctypes import wintypes
else:
    wintypes = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# Size threshold: files < 5 MB (and not protected extensions) are auto-quarantined & removed.
AUTO_DELETE_MAX_BYTES = 5 * 1024 * 1024  # 5 MB

# Important user extensions that must always pause for explicit user confirmation.
PROTECTED_EXTENSIONS = frozenset({".exe", ".zip", ".rar", ".iso", ".docx", ".pdf"})

_BASE_DATA_DIR = Path(__file__).resolve().parent / ".safemate_data"
DEFAULT_DEFINITIONS_PATH = _BASE_DATA_DIR / "threat_definitions.json"
DEFAULT_QUARANTINE_DIR = _BASE_DATA_DIR / "quarantine"

_EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

_DEFAULT_THREAT_DEFINITIONS: dict[str, Any] = {
    "version": "1.0.0",
    "updated_at": "2026-12-01T00:00:00Z",
    "source": "builtin",
    "malicious_hashes": {
        _EICAR_SHA256: "EICAR-Test-File",
    },
    "byte_signatures": [
        {
            "label": "EICAR-Test-Signature",
            "pattern_hex": "58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a",
            "disinfectable": True,
        },
    ],
    "heuristic_indicators": [
        {"label": "Heuristic.PowerShell.EncodedCommand", "pattern": "powershell -encodedcommand"},
        {"label": "Heuristic.PowerShell.HiddenExec", "pattern": "powershell -w hidden"},
        {"label": "Heuristic.VBA.AutoExec", "pattern": "autoopen"},
        {"label": "Heuristic.VBA.ShellExec", "pattern": "wscript.shell"},
        {"label": "Heuristic.Script.CertutilDropper", "pattern": "certutil -urlcache -split -f"},
        {"label": "Heuristic.Script.MshtaPayload", "pattern": "mshta vbscript:"},
    ],
    "suspicious_double_extensions": [
        ".pdf.exe",
        ".docx.exe",
        ".jpg.exe",
        ".png.exe",
        ".zip.exe",
        ".txt.exe",
        ".pdf.scr",
        ".docx.js",
    ],
}

_PROTECTED_DELETE_ROOTS = {
    "",
    "\\",
    "/",
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "users",
}

_PROTECTED_PROCESS_NAMES = frozenset(
    {
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "explorer.exe",
        "taskmgr.exe",
        "msmpeng.exe",
        "mpcmdrun.exe",
        "python.exe",
        "pythonw.exe",
        "uvicorn.exe",
        "node.exe",
        "electron.exe",
        "code.exe",
    }
)

_HIGH_RISK_DEFENDER_EXTS = frozenset(
    {".exe", ".dll", ".scr", ".msi", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".com"}
)


@dataclass(slots=True)
class ThreatMatch:
    """Represents a positive threat detection on a scanned file."""

    file_name: str
    full_path: str
    size_bytes: int
    sha256: str
    threat_label: str
    detection_source: str
    confidence: str = "high"
    details: str | None = None


@dataclass(slots=True)
class ScanSummary:
    """Aggregated outcome of a directory scan."""

    mode: str
    scanned_roots: list[str]
    files_scanned: int = 0
    threats_detected: int = 0
    auto_quarantined: list[dict[str, Any]] = field(default_factory=list)
    paused_alerts: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest().lower()


def format_exact_size_mb_gb(size_bytes: int) -> dict[str, Any]:
    """Return exact MB/GB values and a formatted MB/GB display string."""
    size_mb = size_bytes / (1024 * 1024)
    size_gb = size_bytes / (1024 * 1024 * 1024)
    display = f"{size_gb:.4f} GB" if size_bytes >= (1024 * 1024 * 1024) else f"{size_mb:.4f} MB"
    return {
        "size_bytes": size_bytes,
        "size_mb": round(size_mb, 4),
        "size_gb": round(size_gb, 6),
        "exact_size": display,
    }


def load_threat_definitions(definitions_path: str | Path = DEFAULT_DEFINITIONS_PATH) -> dict[str, Any]:
    """Load local threat definitions from disk, initializing defaults if missing."""
    path = Path(definitions_path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_DEFAULT_THREAT_DEFINITIONS, indent=2), encoding="utf-8")
        return json.loads(json.dumps(_DEFAULT_THREAT_DEFINITIONS))

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Threat definitions JSON root must be an object.")
        return data
    except Exception as exc:
        logger.warning("Failed to parse threat definitions (%s); falling back to defaults.", exc)
        return json.loads(json.dumps(_DEFAULT_THREAT_DEFINITIONS))


def update_threat_definitions(
    feed_url: str | None = None,
    definitions_path: str | Path = DEFAULT_DEFINITIONS_PATH,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Auto-update local threat definitions from a remote JSON feed or refresh builtin metadata."""
    path = Path(definitions_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    current = load_threat_definitions(path)

    effective_url = feed_url or os.environ.get("SAFEMATE_THREAT_FEED_URL")
    if not effective_url:
        current["updated_at"] = datetime.now(timezone.utc).isoformat()
        _atomic_write_text(path, json.dumps(current, indent=2))
        return {
            "updated": True,
            "source": "local_builtin",
            "version": current.get("version", "1.0.0"),
            "updated_at": current["updated_at"],
            "hash_count": len(current.get("malicious_hashes", {})),
            "message": "No remote feed URL configured; verified local definitions.",
        }

    try:
        response = requests.get(effective_url, timeout=timeout_seconds)
        response.raise_for_status()
        remote = response.json()
        if not isinstance(remote, dict):
            raise ValueError("Remote threat definitions payload must be a JSON object.")

        merged = {
            "version": str(remote.get("version", current.get("version", "1.0.0"))),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "source": effective_url,
            "malicious_hashes": {
                **current.get("malicious_hashes", {}),
                **{k.lower(): v for k, v in remote.get("malicious_hashes", {}).items()},
            },
            "byte_signatures": remote.get("byte_signatures", current.get("byte_signatures", [])),
            "heuristic_indicators": remote.get(
                "heuristic_indicators", current.get("heuristic_indicators", [])
            ),
            "suspicious_double_extensions": remote.get(
                "suspicious_double_extensions", current.get("suspicious_double_extensions", [])
            ),
        }
        _atomic_write_text(path, json.dumps(merged, indent=2))
        return {
            "updated": True,
            "source": effective_url,
            "version": merged["version"],
            "updated_at": merged["updated_at"],
            "hash_count": len(merged["malicious_hashes"]),
            "message": "Threat definitions updated from remote feed.",
        }
    except Exception as exc:
        logger.warning("Threat definition update failed: %s", exc)
        return {
            "updated": False,
            "source": effective_url,
            "version": current.get("version", "1.0.0"),
            "updated_at": current.get("updated_at"),
            "hash_count": len(current.get("malicious_hashes", {})),
            "error": str(exc),
        }


def lookup_virustotal(
    sha256_hash: str,
    api_key: str | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Query VirusTotal v3 API for a file SHA-256 hash."""
    key = api_key or os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return {"checked": False, "malicious": False, "reason": "missing_api_key"}

    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {"x-apikey": key, "Accept": "application/json"}
    try:
        response = requests.get(url, headers=headers, timeout=timeout_seconds)
        if response.status_code == 404:
            return {"checked": True, "found": False, "malicious": False}
        if response.status_code == 429:
            return {"checked": False, "malicious": False, "reason": "rate_limited"}
        response.raise_for_status()

        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious_count = int(stats.get("malicious", 0))
        suspicious_count = int(stats.get("suspicious", 0))
        threat_name = (
            attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
            or attrs.get("meaningful_name")
            or "VirusTotal.Malicious"
        )
        return {
            "checked": True,
            "found": True,
            "malicious": malicious_count > 0 or suspicious_count >= 3,
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "threat_label": threat_name,
            "stats": stats,
        }
    except requests.RequestException as exc:
        logger.debug("VirusTotal lookup failed for %s: %s", sha256_hash, exc)
        return {"checked": False, "malicious": False, "error": str(exc)}


def _inspect_disinfection_capability(file_path: Path) -> tuple[bool, str | None]:
    """Determine whether byte-level EOF stripping or macro cleaning is applicable."""
    ext = file_path.suffix.lower()

    if ext == ".docx":
        if _docx_has_macros(file_path):
            return True, "macro_strip"
        if _zip_trailing_eof_bytes(file_path) > 0:
            return True, "eof_strip"
        return False, None

    if ext == ".zip":
        if _zip_trailing_eof_bytes(file_path) > 0:
            return True, "eof_strip"
        return False, None

    if ext == ".pdf":
        if _pdf_trailing_eof_bytes(file_path) > 0:
            return True, "eof_strip"
        return False, None

    if ext == ".exe":
        if _pe_suspicious_overlay_offset(file_path) is not None:
            return True, "eof_strip"
        return False, None

    if _has_appended_script_or_eicar(file_path):
        return True, "eof_strip"

    return False, None


def _build_paused_alert(match: ThreatMatch) -> dict[str, Any]:
    """Build the structured pause-and-confirm alert dictionary for protected/large files."""
    path = Path(match.full_path)
    ext = path.suffix.lower()
    reasons: list[str] = []
    if match.size_bytes >= AUTO_DELETE_MAX_BYTES:
        reasons.append("size_gte_5mb")
    if ext in PROTECTED_EXTENSIONS:
        reasons.append(f"protected_extension:{ext}")

    can_disinfect, method = _inspect_disinfection_capability(path)
    size_info = format_exact_size_mb_gb(match.size_bytes)

    return {
        "action_required": "USER_CONFIRMATION",
        "status": "paused",
        "file_name": match.file_name,
        "full_path": match.full_path,
        "exact_size": size_info["exact_size"],
        "size_mb": size_info["size_mb"],
        "size_gb": size_info["size_gb"],
        "size_bytes": size_info["size_bytes"],
        "threat_label": match.threat_label,
        "detection_source": match.detection_source,
        "sha256": match.sha256,
        "can_disinfect": can_disinfect,
        "disinfection_method": method,
        "protection_reasons": reasons,
    }


def _quarantine_and_delete(
    file_path: Path,
    match: ThreatMatch,
    quarantine_dir: Path,
) -> dict[str, Any]:
    """Move a small confirmed non-protected threat file to quarantine and delete the original."""
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    vault_name = f"{stamp}_{match.sha256[:12]}_{file_path.name}.quarantine"
    quarantined_path = quarantine_dir / vault_name
    meta_path = quarantine_dir / f"{vault_name}.meta.json"

    terminated: list[dict[str, Any]] = []
    try:
        shutil.copy2(file_path, quarantined_path)
    except PermissionError:
        terminated = terminate_processes_using_file(file_path)
        time.sleep(0.2)
        shutil.copy2(file_path, quarantined_path)

    metadata = {
        "original_path": str(file_path),
        "file_name": file_path.name,
        "sha256": match.sha256,
        "size_bytes": match.size_bytes,
        "threat_label": match.threat_label,
        "detection_source": match.detection_source,
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write_text(meta_path, json.dumps(metadata, indent=2))

    delete_result = permanent_delete(file_path, kill_locking_process=True)
    all_terminated = terminated + delete_result.get("terminated_processes", [])
    return {
        "status": "quarantined_and_deleted" if delete_result["deleted"] else "quarantined_delete_failed",
        "file_name": file_path.name,
        "full_path": str(file_path),
        "quarantine_path": str(quarantined_path),
        "threat_label": match.threat_label,
        "size_bytes": match.size_bytes,
        "sha256": match.sha256,
        "deleted": delete_result["deleted"],
        "terminated_processes": all_terminated,
        "error": delete_result.get("error"),
    }


def find_defender_cli() -> Path | None:
    """Locate and Authenticode-verify Microsoft's official Windows Defender MpCmdRun.exe."""
    if os.name != "nt":
        return None

    candidates: list[Path] = []
    program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    platform_root = program_data / "Microsoft" / "Windows Defender" / "Platform"
    if platform_root.exists() and platform_root.is_dir():
        try:
            version_dirs = sorted(
                (d for d in platform_root.iterdir() if d.is_dir() and not d.is_symlink()),
                key=lambda p: p.name,
                reverse=True,
            )
            for vdir in version_dirs:
                candidates.append(vdir / "MpCmdRun.exe")
        except OSError:
            pass

    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    candidates.append(program_files / "Windows Defender" / "MpCmdRun.exe")

    for candidate in candidates:
        try:
            if (
                candidate.exists()
                and candidate.is_file()
                and not candidate.is_symlink()
                and _has_valid_authenticode_signature(candidate)
            ):
                return candidate
        except OSError:
            continue
    return None


def _parse_defender_output(output: str) -> dict[str, str]:
    """Parse threat labels and infected file paths from MpCmdRun.exe output."""
    hits: dict[str, str] = {}
    current_threat = "WindowsDefender.Malware"
    for line in output.splitlines():
        threat_match = re.match(r"^\s*Threat\s*:\s*(.+)$", line, re.IGNORECASE)
        if threat_match:
            current_threat = threat_match.group(1).strip()
            continue
        file_match = re.match(r"^\s*(?:file|containerfile)\s*:\s*(.+)$", line, re.IGNORECASE)
        if file_match:
            raw_path = file_match.group(1).strip()
            # MpCmdRun uses "outer.zip->inner.exe" for archive entries; map to outer file path.
            outer_path = raw_path.split("->", 1)[0].strip()
            if outer_path:
                hits[outer_path.lower()] = current_threat
    return hits


def scan_with_defender(
    target_path: Path,
    defender_cli: Path | None,
    timeout_seconds: float = 90.0,
) -> dict[str, str]:
    """Run Microsoft's verified MpCmdRun.exe safely (shell=False) in detection-only mode."""
    if defender_cli is None or os.name != "nt" or not target_path.exists():
        return {}

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmd = [
        str(defender_cli),
        "-Scan",
        "-ScanType",
        "3",
        "-File",
        str(target_path),
        "-DisableRemediation",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout_seconds,
            creationflags=creation_flags,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("Defender CLI scan skipped for %s: %s", target_path, exc)
        return {}

    if proc.returncode != 2:
        return {}

    combined_output = f"{proc.stdout}\n{proc.stderr}"
    parsed = _parse_defender_output(combined_output)
    if not parsed and target_path.is_file():
        threat_match = re.search(r"Threat\s*:\s*(.+)", combined_output, re.IGNORECASE)
        label = threat_match.group(1).strip() if threat_match else "WindowsDefender.Malware"
        parsed[str(target_path).lower()] = label
    return parsed


def terminate_processes_using_file(file_path: str | Path) -> list[dict[str, Any]]:
    """Safely terminate non-system processes locking or executing a confirmed threat file."""
    target = Path(file_path)
    try:
        target_resolved = target.resolve(strict=False)
    except OSError:
        return []

    target_key = str(target_resolved).lower()
    windows_root = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve(strict=False)
    protected_dirs = {
        str((windows_root / "System32").resolve(strict=False)).lower(),
        str((windows_root / "SysWOW64").resolve(strict=False)).lower(),
    }
    current_pid = os.getpid()
    terminated: list[dict[str, Any]] = []

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pid = int(proc.info.get("pid") or 0)
            if pid <= 4 or pid == current_pid:
                continue

            proc_name = str(proc.info.get("name") or "")
            if proc_name.lower() in _PROTECTED_PROCESS_NAMES:
                continue

            proc_exe = proc.info.get("exe")
            matches_target = False
            if proc_exe:
                exe_resolved = str(Path(proc_exe).resolve(strict=False)).lower()
                if any(exe_resolved.startswith(pdir) for pdir in protected_dirs):
                    continue
                if exe_resolved == target_key:
                    matches_target = True

            if not matches_target:
                try:
                    for open_f in proc.open_files():
                        if str(Path(open_f.path).resolve(strict=False)).lower() == target_key:
                            matches_target = True
                            break
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    pass

            if not matches_target:
                continue

            proc.terminate()
            try:
                proc.wait(timeout=2.5)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.5)

            terminated.append({"pid": pid, "name": proc_name, "status": "terminated"})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    return terminated


class ScannerEngine:
    """Malware scanner with Windows Defender CLI, VirusTotal lookup, local heuristics, and disinfection."""

    def __init__(
        self,
        definitions_path: str | Path = DEFAULT_DEFINITIONS_PATH,
        quarantine_dir: str | Path = DEFAULT_QUARANTINE_DIR,
        virustotal_api_key: str | None = None,
        enable_virustotal: bool = True,
        enable_defender: bool = True,
        max_heuristic_read_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self.definitions_path = Path(definitions_path)
        self.quarantine_dir = Path(quarantine_dir)
        self.virustotal_api_key = virustotal_api_key or os.environ.get("VIRUSTOTAL_API_KEY")
        self.enable_virustotal = enable_virustotal
        self.enable_defender = enable_defender
        self.max_heuristic_read_bytes = max_heuristic_read_bytes
        self.definitions = load_threat_definitions(self.definitions_path)
        self._vt_cache: dict[str, dict[str, Any]] = {}
        self.defender_cli: Path | None = find_defender_cli() if self.enable_defender else None

    def refresh_definitions(self, feed_url: str | None = None) -> dict[str, Any]:
        """Update and reload threat definitions."""
        result = update_threat_definitions(feed_url=feed_url, definitions_path=self.definitions_path)
        self.definitions = load_threat_definitions(self.definitions_path)
        return result

    def get_quick_scan_paths(self) -> list[Path]:
        """Return common high-risk directories for a quick scan."""
        home = Path.home()
        local_app_data = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        roaming_app_data = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        user_temp = Path(os.environ.get("TEMP") or os.environ.get("TMP") or (local_app_data / "Temp"))

        candidates = [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            user_temp,
            roaming_app_data / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        ]
        return [p for p in candidates if p.exists() and p.is_dir()]

    def get_full_scan_paths(self) -> list[Path]:
        """Return mounted fixed drive roots for a full system scan."""
        roots: list[Path] = []
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in part.opts.lower():
                continue
            mount = Path(part.mountpoint)
            if mount.exists():
                roots.append(mount)
        return roots or [Path(Path.home().anchor or "/")]

    def quick_scan(
        self,
        progress_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Scan common high-risk user directories."""
        return self._scan_roots(
            mode="quick",
            roots=self.get_quick_scan_paths(),
            progress_callback=progress_callback,
        ).to_dict()

    def full_scan(
        self,
        progress_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Scan all fixed drives on the machine."""
        return self._scan_roots(
            mode="full",
            roots=self.get_full_scan_paths(),
            progress_callback=progress_callback,
        ).to_dict()

    def custom_scan(
        self,
        folder_paths: Iterable[str | Path],
        progress_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Scan user-selected folders."""
        roots = [Path(os.path.expandvars(os.path.expanduser(str(p)))) for p in folder_paths]
        return self._scan_roots(
            mode="custom",
            roots=roots,
            progress_callback=progress_callback,
        ).to_dict()

    def _scan_roots(
        self,
        mode: str,
        roots: list[Path],
        progress_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> ScanSummary:
        start = time.monotonic()
        summary = ScanSummary(mode=mode, scanned_roots=[str(r) for r in roots])
        quarantine_resolved = self.quarantine_dir.resolve(strict=False)

        for root in roots:
            if not root.exists():
                summary.errors.append({"path": str(root), "error": "Directory does not exist."})
                continue

            # Batch-scan targeted roots with Windows Defender CLI for real-world threat coverage.
            defender_hits: dict[str, str] | None = None
            if self.defender_cli is not None and mode in {"quick", "custom"}:
                defender_hits = scan_with_defender(root, self.defender_cli, timeout_seconds=60.0)

            for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
                current_dir = Path(dirpath)
                dirnames[:] = [
                    d
                    for d in dirnames
                    if not (current_dir / d).is_symlink()
                    and (current_dir / d).resolve(strict=False) != quarantine_resolved
                ]

                for name in filenames:
                    file_path = current_dir / name
                    if file_path.is_symlink():
                        continue

                    try:
                        stat_res = file_path.stat(follow_symlinks=False)
                    except OSError as exc:
                        summary.errors.append({"path": str(file_path), "error": str(exc)})
                        continue

                    summary.files_scanned += 1
                    try:
                        match = self.inspect_file(
                            file_path,
                            size_bytes=stat_res.st_size,
                            defender_hits=defender_hits,
                        )
                    except OSError as exc:
                        summary.errors.append({"path": str(file_path), "error": str(exc)})
                        continue

                    if match is not None:
                        summary.threats_detected += 1
                        outcome = self._apply_protection_policy(file_path, match)
                        if outcome["policy"] == "paused":
                            summary.paused_alerts.append(outcome["payload"])
                        else:
                            summary.auto_quarantined.append(outcome["payload"])

                    if progress_callback and (summary.files_scanned % 25 == 0 or match is not None):
                        progress_callback(
                            {
                                "mode": mode,
                                "current_file": str(file_path),
                                "files_scanned": summary.files_scanned,
                                "threats_detected": summary.threats_detected,
                            }
                        )

        summary.duration_seconds = round(time.monotonic() - start, 3)
        return summary

    def inspect_file(
        self,
        file_path: Path,
        size_bytes: int | None = None,
        defender_hits: dict[str, str] | None = None,
    ) -> ThreatMatch | None:
        """Run SHA-256 hash, local heuristics, Windows Defender CLI, and optional VirusTotal lookup."""
        actual_size = size_bytes if size_bytes is not None else file_path.stat(follow_symlinks=False).st_size
        sha256 = compute_sha256(file_path)

        hash_map: dict[str, str] = self.definitions.get("malicious_hashes", {})
        if sha256 in hash_map:
            return ThreatMatch(
                file_name=file_path.name,
                full_path=str(file_path),
                size_bytes=actual_size,
                sha256=sha256,
                threat_label=hash_map[sha256],
                detection_source="local_signature",
            )

        heuristic_match = self._check_local_heuristics(file_path, actual_size, sha256)
        if heuristic_match is not None:
            return heuristic_match

        if self.defender_cli is not None:
            norm_key = str(file_path).lower()
            defender_label: str | None = None
            if defender_hits is not None:
                defender_label = defender_hits.get(norm_key)
            elif file_path.suffix.lower() in _HIGH_RISK_DEFENDER_EXTS or size_bytes is None:
                single_hits = scan_with_defender(file_path, self.defender_cli, timeout_seconds=20.0)
                defender_label = single_hits.get(norm_key)

            if defender_label:
                return ThreatMatch(
                    file_name=file_path.name,
                    full_path=str(file_path),
                    size_bytes=actual_size,
                    sha256=sha256,
                    threat_label=defender_label,
                    detection_source="windows_defender",
                )

        if self.enable_virustotal and self.virustotal_api_key:
            vt_res = self._vt_cache.get(sha256)
            if vt_res is None:
                vt_res = lookup_virustotal(sha256, api_key=self.virustotal_api_key)
                self._vt_cache[sha256] = vt_res
            if vt_res.get("malicious"):
                return ThreatMatch(
                    file_name=file_path.name,
                    full_path=str(file_path),
                    size_bytes=actual_size,
                    sha256=sha256,
                    threat_label=str(vt_res.get("threat_label", "VirusTotal.Malicious")),
                    detection_source="virustotal",
                    details=f"Detections: {vt_res.get('malicious_count', 0)}",
                )

        return None

    def _check_local_heuristics(
        self,
        file_path: Path,
        size_bytes: int,
        sha256: str,
    ) -> ThreatMatch | None:
        """Check double extensions, byte signatures, suspicious macros, and appended EOF anomalies."""
        lower_name = file_path.name.lower()
        for dbl_ext in self.definitions.get("suspicious_double_extensions", []):
            if lower_name.endswith(dbl_ext):
                return ThreatMatch(
                    file_name=file_path.name,
                    full_path=str(file_path),
                    size_bytes=size_bytes,
                    sha256=sha256,
                    threat_label=f"Heuristic.Masquerade{dbl_ext}",
                    detection_source="heuristic",
                    confidence="medium",
                )

        sample = _read_head_and_tail(file_path, self.max_heuristic_read_bytes)

        for sig in self.definitions.get("byte_signatures", []):
            pattern_hex = sig.get("pattern_hex", "")
            if not pattern_hex:
                continue
            try:
                needle = bytes.fromhex(pattern_hex)
            except ValueError:
                continue
            if needle and needle in sample:
                return ThreatMatch(
                    file_name=file_path.name,
                    full_path=str(file_path),
                    size_bytes=size_bytes,
                    sha256=sha256,
                    threat_label=str(sig.get("label", "Local.ByteSignature")),
                    detection_source="local_signature",
                )

        ext = file_path.suffix.lower()
        if ext in {".exe", ".msi"} and _has_valid_authenticode_signature(file_path):
            return None

        if ext == ".docx" and _docx_has_macros(file_path):
            return ThreatMatch(
                file_name=file_path.name,
                full_path=str(file_path),
                size_bytes=size_bytes,
                sha256=sha256,
                threat_label="Heuristic.Office.SuspiciousMacro",
                detection_source="heuristic",
                confidence="medium",
            )

        if ext == ".pdf" and _pdf_trailing_eof_bytes(file_path) > 0:
            return ThreatMatch(
                file_name=file_path.name,
                full_path=str(file_path),
                size_bytes=size_bytes,
                sha256=sha256,
                threat_label="Heuristic.PDF.AppendedEOFPayload",
                detection_source="heuristic",
                confidence="medium",
            )

        if ext == ".zip" and _zip_trailing_eof_bytes(file_path) > 0:
            return ThreatMatch(
                file_name=file_path.name,
                full_path=str(file_path),
                size_bytes=size_bytes,
                sha256=sha256,
                threat_label="Heuristic.ZIP.AppendedEOFPayload",
                detection_source="heuristic",
                confidence="medium",
            )

        if ext == ".exe" and _pe_suspicious_overlay_offset(file_path) is not None:
            return ThreatMatch(
                file_name=file_path.name,
                full_path=str(file_path),
                size_bytes=size_bytes,
                sha256=sha256,
                threat_label="Heuristic.PE.SuspiciousEOFOverlay",
                detection_source="heuristic",
                confidence="medium",
            )

        if ext in {".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".txt", ".html", ".htm"}:
            lowered_text = sample.decode("utf-8", errors="ignore").lower()
            hits = [
                ind
                for ind in self.definitions.get("heuristic_indicators", [])
                if ind.get("pattern", "").lower() in lowered_text
            ]
            if hits:
                return ThreatMatch(
                    file_name=file_path.name,
                    full_path=str(file_path),
                    size_bytes=size_bytes,
                    sha256=sha256,
                    threat_label=str(hits[0].get("label", "Heuristic.SuspiciousScript")),
                    detection_source="heuristic",
                    confidence="medium",
                )

        return None

    def _apply_protection_policy(self, file_path: Path, match: ThreatMatch) -> dict[str, Any]:
        """Pause on >= 5MB or protected extensions; auto-quarantine & delete smaller threats."""
        ext = file_path.suffix.lower()
        if match.size_bytes >= AUTO_DELETE_MAX_BYTES or ext in PROTECTED_EXTENSIONS:
            return {"policy": "paused", "payload": _build_paused_alert(match)}

        result = _quarantine_and_delete(file_path, match, self.quarantine_dir)
        return {"policy": "auto_quarantined", "payload": result}


def disinfect_file(file_path: str | Path) -> dict[str, Any]:
    """Strip appended malicious EOF bytes or clean suspicious macro scripts without deleting the core file."""
    target = Path(file_path)
    if not target.exists() or not target.is_file() or target.is_symlink():
        return {
            "success": False,
            "file_path": str(target),
            "actions_taken": [],
            "bytes_removed": 0,
            "message": "Target is not a valid regular file.",
        }

    original_size = target.stat().st_size
    ext = target.suffix.lower()
    actions: list[str] = []

    try:
        if ext == ".docx":
            if _strip_docx_macros(target):
                actions.append("removed_suspicious_vba_macros")
            if _strip_zip_eof_overlay(target) > 0:
                actions.append("stripped_zip_eof_overlay")

        elif ext == ".zip":
            if _strip_zip_eof_overlay(target) > 0:
                actions.append("stripped_zip_eof_overlay")

        elif ext == ".pdf":
            if _strip_pdf_eof_overlay(target) > 0:
                actions.append("stripped_pdf_eof_overlay")

        elif ext == ".exe":
            overlay_offset = _pe_suspicious_overlay_offset(target)
            if overlay_offset is not None:
                _truncate_file_atomic(target, overlay_offset)
                actions.append("stripped_pe_suspicious_eof_overlay")

        if _strip_trailing_eicar_or_script(target):
            actions.append("stripped_appended_malicious_payload")

        new_size = target.stat().st_size
        bytes_removed = max(0, original_size - new_size)
        if not actions:
            return {
                "success": False,
                "file_path": str(target),
                "actions_taken": [],
                "bytes_removed": 0,
                "message": "No cleanable EOF overlay or embedded macro script detected.",
            }

        return {
            "success": True,
            "file_path": str(target),
            "actions_taken": actions,
            "bytes_removed": bytes_removed,
            "new_size_bytes": new_size,
            "new_sha256": compute_sha256(target),
            "message": "File disinfected while preserving the core file.",
        }
    except Exception as exc:
        logger.exception("Disinfection failed for %s", target)
        return {
            "success": False,
            "file_path": str(target),
            "actions_taken": actions,
            "bytes_removed": 0,
            "error": str(exc),
            "message": f"Disinfection failed: {exc}",
        }


def permanent_delete(
    file_path: str | Path,
    kill_locking_process: bool = False,
) -> dict[str, Any]:
    """Permanently delete a confirmed malicious file from disk with system-path safeguards."""
    target = Path(file_path)
    try:
        resolved = target.resolve(strict=False)
    except OSError as exc:
        return {"deleted": False, "file_path": str(target), "error": f"Invalid path: {exc}"}

    if target.is_symlink():
        return {"deleted": False, "file_path": str(target), "error": "Refusing to delete a symbolic link."}

    if len(resolved.parts) <= 1 or (
        resolved.name.lower() in _PROTECTED_DELETE_ROOTS and len(resolved.parts) <= 3
    ):
        return {
            "deleted": False,
            "file_path": str(target),
            "error": f"Refusing to delete protected system path: {resolved}",
        }

    if not target.exists():
        return {"deleted": False, "file_path": str(target), "error": "File does not exist."}

    if not target.is_file():
        return {"deleted": False, "file_path": str(target), "error": "Target is not a regular file."}

    try:
        os.chmod(target, 0o666)
    except OSError:
        pass

    try:
        target.unlink()
        return {"deleted": True, "file_path": str(target), "terminated_processes": []}
    except OSError as exc:
        if kill_locking_process:
            stopped = terminate_processes_using_file(target)
            if stopped:
                time.sleep(0.2)
                try:
                    os.chmod(target, 0o666)
                except OSError:
                    pass
                try:
                    target.unlink()
                    return {
                        "deleted": True,
                        "file_path": str(target),
                        "terminated_processes": stopped,
                    }
                except OSError as retry_exc:
                    return {
                        "deleted": False,
                        "file_path": str(target),
                        "terminated_processes": stopped,
                        "error": str(retry_exc),
                    }
        return {"deleted": False, "file_path": str(target), "error": str(exc)}


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".safemate_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _truncate_file_atomic(target: Path, keep_bytes: int) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".safemate_clean_", dir=str(target.parent))
    try:
        with open(target, "rb") as src, os.fdopen(fd, "wb") as dst:
            remaining = keep_bytes
            while remaining > 0:
                chunk = src.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                dst.write(chunk)
                remaining -= len(chunk)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_head_and_tail(file_path: Path, max_bytes: int) -> bytes:
    size = file_path.stat().st_size
    if size <= max_bytes:
        return file_path.read_bytes()
    half = max_bytes // 2
    with open(file_path, "rb") as handle:
        head = handle.read(half)
        handle.seek(max(0, size - half))
        tail = handle.read(half)
    return head + tail


def _pdf_trailing_eof_bytes(file_path: Path) -> int:
    size = file_path.stat().st_size
    if size < 5:
        return 0
    tail_len = min(size, 2 * 1024 * 1024)
    with open(file_path, "rb") as handle:
        handle.seek(size - tail_len)
        tail = handle.read(tail_len)
    marker = b"%%EOF"
    idx = tail.rfind(marker)
    if idx == -1:
        return 0
    end_pos = (size - tail_len) + idx + len(marker)
    trailing = tail[idx + len(marker) :].strip(b"\r\n\t \x00")
    if not trailing:
        return 0
    suspicious_tokens = (b"MZ", b"<script", b"powershell", b"EICAR", b"eval(", b"WScript")
    if len(trailing) > 64 or any(tok.lower() in trailing.lower() for tok in suspicious_tokens):
        return size - end_pos
    return 0


def _strip_pdf_eof_overlay(file_path: Path) -> int:
    trailing = _pdf_trailing_eof_bytes(file_path)
    if trailing <= 0:
        return 0
    size = file_path.stat().st_size
    clean_len = size - trailing
    _truncate_file_atomic(file_path, clean_len)
    with open(file_path, "ab") as handle:
        handle.write(b"\n")
    return trailing


def _zip_trailing_eof_bytes(file_path: Path) -> int:
    size = file_path.stat().st_size
    if size < 22:
        return 0
    read_tail = min(size, 65536 + 22)
    with open(file_path, "rb") as handle:
        handle.seek(size - read_tail)
        tail = handle.read(read_tail)
    eocd_sig = b"PK\x05\x06"
    idx = tail.rfind(eocd_sig)
    if idx == -1 or idx + 22 > len(tail):
        return 0
    comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
    expected_end = (size - read_tail) + idx + 22 + comment_len
    if expected_end < size:
        return size - expected_end
    return 0


def _strip_zip_eof_overlay(file_path: Path) -> int:
    trailing = _zip_trailing_eof_bytes(file_path)
    if trailing <= 0:
        return 0
    size = file_path.stat().st_size
    _truncate_file_atomic(file_path, size - trailing)
    return trailing


def _docx_has_macros(file_path: Path) -> bool:
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            for name in zf.namelist():
                lower = name.lower()
                if lower.endswith("vbaproject.bin") or lower.endswith("vbadata.xml"):
                    return True
    except (zipfile.BadZipFile, OSError):
        return False
    return False


def _strip_docx_macros(file_path: Path) -> bool:
    if not _docx_has_macros(file_path):
        return False

    fd, tmp_name = tempfile.mkstemp(prefix=".safemate_docx_", dir=str(file_path.parent))
    os.close(fd)
    removed = False
    try:
        with zipfile.ZipFile(file_path, "r") as src, zipfile.ZipFile(
            tmp_name, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for item in src.infolist():
                lower = item.filename.lower()
                if lower.endswith("vbaproject.bin") or lower.endswith("vbadata.xml"):
                    removed = True
                    continue
                content = src.read(item.filename)
                if lower == "[content_types].xml":
                    text = content.decode("utf-8", errors="ignore")
                    text = text.replace(
                        "application/vnd.ms-office.vbaProject",
                        "application/octet-stream",
                    )
                    content = text.encode("utf-8")
                dst.writestr(item, content)
        if removed:
            os.replace(tmp_name, file_path)
        else:
            os.unlink(tmp_name)
        return removed
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _has_valid_authenticode_signature(file_path: Path) -> bool:
    """Verify Windows Authenticode digital signature via WinVerifyTrust."""
    if os.name != "nt" or wintypes is None:
        return False

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    try:
        wintrust = ctypes.windll.wintrust  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False

    action_guid = _GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    file_info = _WINTRUST_FILE_INFO(
        cbStruct=ctypes.sizeof(_WINTRUST_FILE_INFO),
        pcwszFilePath=str(file_path),
        hFile=None,
        pgKnownSubject=None,
    )
    trust_data = _WINTRUST_DATA(
        cbStruct=ctypes.sizeof(_WINTRUST_DATA),
        pPolicyCallbackData=None,
        pSIPClientData=None,
        dwUIChoice=2,  # WTD_UI_NONE
        fdwRevocationChecks=0,  # WTD_REVOKE_NONE
        dwUnionChoice=1,  # WTD_CHOICE_FILE
        pFile=ctypes.pointer(file_info),
        dwStateAction=1,  # WTD_STATEACTION_VERIFY
        hWVTStateData=None,
        pwszURLReference=None,
        dwProvFlags=0x00000004,  # WTD_CACHE_ONLY_URL_RETRIEVAL
        dwUIContext=0,
        pSignatureSettings=None,
    )

    try:
        result = wintrust.WinVerifyTrust(
            None,
            ctypes.byref(action_guid),
            ctypes.byref(trust_data),
        )
        return result == 0
    except Exception:
        return False
    finally:
        trust_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
        try:
            wintrust.WinVerifyTrust(
                None,
                ctypes.byref(action_guid),
                ctypes.byref(trust_data),
            )
        except Exception:
            pass


def _pe_suspicious_overlay_offset(file_path: Path) -> int | None:
    """Return the PE section end offset if an unverified suspicious overlay payload is appended."""
    if _has_valid_authenticode_signature(file_path):
        return None

    size = file_path.stat().st_size
    if size < 128:
        return None
    with open(file_path, "rb") as handle:
        dos_header = handle.read(64)
        if len(dos_header) < 64 or dos_header[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", dos_header, 60)[0]
        if e_lfanew + 24 > size:
            return None
        handle.seek(e_lfanew)
        pe_sig_and_coff = handle.read(24)
        if len(pe_sig_and_coff) < 24 or pe_sig_and_coff[:4] != b"PE\x00\x00":
            return None

        num_sections = struct.unpack_from("<H", pe_sig_and_coff, 6)[0]
        opt_header_size = struct.unpack_from("<H", pe_sig_and_coff, 20)[0]
        opt_offset = e_lfanew + 24
        sections_offset = opt_offset + opt_header_size
        if sections_offset + (num_sections * 40) > size:
            return None

        # Check PE Optional Header Security Directory (IMAGE_DIRECTORY_ENTRY_SECURITY, index 4)
        # so signed certificate blocks aren't treated as unverified overlays.
        cert_end = 0
        if opt_header_size >= 112:
            handle.seek(opt_offset)
            opt_header = handle.read(min(opt_header_size, 256))
            if len(opt_header) >= 112:
                magic = struct.unpack_from("<H", opt_header, 0)[0]
                dd_offset = 96 if magic == 0x10B else 112 if magic == 0x20B else -1
                if dd_offset != -1 and len(opt_header) >= dd_offset + (5 * 8):
                    num_dirs = struct.unpack_from("<I", opt_header, dd_offset - 4)[0]
                    if num_dirs > 4:
                        cert_offset, cert_size = struct.unpack_from("<II", opt_header, dd_offset + (4 * 8))
                        if cert_offset > 0 and cert_size > 0 and cert_offset + cert_size <= size:
                            cert_end = cert_offset + cert_size

        max_end = sections_offset + (num_sections * 40)
        handle.seek(sections_offset)
        for _ in range(num_sections):
            sec = handle.read(40)
            if len(sec) < 40:
                return None
            raw_size = struct.unpack_from("<I", sec, 16)[0]
            raw_ptr = struct.unpack_from("<I", sec, 20)[0]
            if raw_ptr and raw_size:
                max_end = max(max_end, raw_ptr + raw_size)

        verified_end = max(max_end, cert_end)
        if verified_end >= size:
            return None

        overlay_len = min(size - verified_end, 1024 * 1024)
        handle.seek(verified_end)
        overlay_sample = handle.read(overlay_len)
        suspicious_markers = (
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
            b"<!--SAFEMATE_EOF_PAYLOAD-->",
            b"powershell -encodedcommand",
            b"powershell -w hidden",
            b"WScript.Shell",
            b"<script",
        )
        lowered = overlay_sample.lower()
        has_appended_pe = overlay_sample.startswith(b"MZ") and b"PE\x00\x00" in overlay_sample[:512]
        if has_appended_pe or any(m.lower() in lowered for m in suspicious_markers):
            return verified_end
    return None


def _has_appended_script_or_eicar(file_path: Path) -> bool:
    eicar = bytes.fromhex(_DEFAULT_THREAT_DEFINITIONS["byte_signatures"][0]["pattern_hex"])
    tail = _read_head_and_tail(file_path, 65536)
    return eicar in tail or b"<!--SAFEMATE_EOF_PAYLOAD-->" in tail


def _strip_trailing_eicar_or_script(file_path: Path) -> bool:
    eicar = bytes.fromhex(_DEFAULT_THREAT_DEFINITIONS["byte_signatures"][0]["pattern_hex"])
    marker = b"<!--SAFEMATE_EOF_PAYLOAD-->"
    size = file_path.stat().st_size
    tail_len = min(size, 1024 * 1024)
    tail_start = size - tail_len
    with open(file_path, "rb") as handle:
        handle.seek(tail_start)
        tail = handle.read(tail_len)

    cut_offset: int | None = None
    for tok in (marker, eicar):
        idx = tail.find(tok)
        if idx != -1:
            candidate = tail_start + idx
            cut_offset = candidate if cut_offset is None else min(cut_offset, candidate)

    if cut_offset is None:
        return False

    _truncate_file_atomic(file_path, cut_offset)
    return True
