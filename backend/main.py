"""FastAPI + WebSocket backend entrypoint for SafeMate AI."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

try:
    from backend.ai_assistant import SafeMateAIAssistant
    from backend.installer_manager import (
        InstallerManager,
        compress_installer,
        delete_installer,
        is_installer_file,
    )
    from backend.realtime_watcher import RealtimeWatcher
    from backend.scanner_engine import (
        AUTO_DELETE_MAX_BYTES,
        ScannerEngine,
        compute_sha256,
        disinfect_file,
        format_exact_size_mb_gb,
        permanent_delete,
    )
    from backend.temp_cleaner import (
        clean_temp_folders,
        format_bytes,
        get_preset_categories,
        scan_temp_folders,
    )
except ImportError:
    from ai_assistant import SafeMateAIAssistant
    from installer_manager import (
        InstallerManager,
        compress_installer,
        delete_installer,
        is_installer_file,
    )
    from realtime_watcher import RealtimeWatcher
    from scanner_engine import (
        AUTO_DELETE_MAX_BYTES,
        ScannerEngine,
        compute_sha256,
        disinfect_file,
        format_exact_size_mb_gb,
        permanent_delete,
    )
    from temp_cleaner import (
        clean_temp_folders,
        format_bytes,
        get_preset_categories,
        scan_temp_folders,
    )

logger = logging.getLogger(__name__)

SANDBOX_DIR = Path(__file__).resolve().parent / "SafeMate_Sandbox"
_EICAR_STRING = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class ConnectionManager:
    """Tracks connected WebSocket clients and broadcasts real-time JSON events."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

    async def broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        message = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        async with self._lock:
            targets = list(self._connections)

        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.discard(ws)


class AppState:
    """Shared runtime state across REST endpoints, watchers, and WebSocket streams."""

    def __init__(self) -> None:
        self.ws_manager = ConnectionManager()
        self.scanner = ScannerEngine()
        self.ai = SafeMateAIAssistant()
        self.loop: asyncio.AbstractEventLoop | None = None

        self.storage_saved_bytes: int = 0
        self.total_scans_completed: int = 0
        self.auto_cleaned_count: int = 0
        self.pending_threats: dict[str, dict[str, Any]] = {}
        self.pending_installers: dict[str, dict[str, Any]] = {}
        self.activity_logs: list[dict[str, Any]] = []

        self.realtime_watcher = RealtimeWatcher(
            scanner=self.scanner,
            alert_callback=self._on_watcher_alert,
        )
        self.installer_manager = InstallerManager(
            alert_callback=self._on_installer_alert,
        )

    def add_log(self, category: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "category": category,
            "message": message,
            "details": details or {},
        }
        self.activity_logs.insert(0, entry)
        del self.activity_logs[100:]
        return entry

    def emit_ws_from_thread(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self.ws_manager.broadcast(event_type, payload),
                self.loop,
            )

    def _on_watcher_alert(self, alert: dict[str, Any]) -> None:
        event_type = alert.get("event_type", "watcher_alert")
        details = alert.get("details", {})

        if event_type in {"threat_quarantined", "threat_disinfected", "zip_sanitized"}:
            self.auto_cleaned_count += 1
            size_bytes = int(details.get("size_bytes", 0))
            if event_type == "threat_quarantined":
                self.storage_saved_bytes += size_bytes
            log_entry = self.add_log("auto_cleaned", alert.get("message", ""), details)
            self.emit_ws_from_thread("auto_cleaned_log", log_entry)
        elif event_type == "threat_paused" and details.get("full_path"):
            self.pending_threats[details["full_path"]] = details
            self.add_log("threat_popup", alert.get("message", ""), details)
            self.emit_ws_from_thread("threat_popup", details)
        elif event_type == "usb_scan_complete":
            for paused in details.get("paused_alerts", []):
                self.pending_threats[paused["full_path"]] = paused
                self.emit_ws_from_thread("threat_popup", paused)
            for auto_item in details.get("auto_quarantined", []):
                self.auto_cleaned_count += 1
                self.storage_saved_bytes += int(auto_item.get("size_bytes", 0))
            log_entry = self.add_log("usb_scan", alert.get("message", ""), details)
            self.emit_ws_from_thread("auto_cleaned_log", log_entry)

    def _on_installer_alert(self, alert: dict[str, Any]) -> None:
        full_path = alert.get("full_path")
        if full_path:
            self.pending_installers[full_path] = alert
        self.add_log("installer_popup", alert.get("message", ""), alert)
        self.emit_ws_from_thread("installer_popup", alert)

    def compute_health_score(self) -> int:
        score = 100
        score -= min(50, len(self.pending_threats) * 15)
        if not self.realtime_watcher.is_running:
            score -= 10
        if not self.installer_manager.is_running:
            score -= 5
        return max(0, score)


state = AppState()


@asynccontextmanager
async def lifespan(_: FastAPI):
    state.loop = asyncio.get_running_loop()
    state.realtime_watcher.start()
    state.installer_manager.start()
    state.add_log("system", "SafeMate AI protection shields started.")
    try:
        yield
    finally:
        state.realtime_watcher.stop()
        state.installer_manager.stop()


app = FastAPI(
    title="SafeMate AI Backend",
    description="Real-time malware defense, smart file disinfection, installer cleanup, and temp cleaner API.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["null", "file://"],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanStartRequest(BaseModel):
    mode: Literal["quick", "full", "custom", "sandbox"] = "quick"
    paths: list[str] = Field(default_factory=list)


class ThreatActionRequest(BaseModel):
    file_path: str
    action: Literal["disinfect", "delete", "ignore"]


class InstallerActionRequest(BaseModel):
    file_path: str
    action: Literal["zip", "compress", "delete", "keep"]


class CleanerScanRequest(BaseModel):
    selected_paths: list[str] | None = None
    categories: list[str] | None = None
    min_age_hours: float = 0.0


class CleanerCleanRequest(CleanerScanRequest):
    remove_empty_dirs: bool = True
    dry_run: bool = False


class AIChatRequest(BaseModel):
    message: str = ""
    language: Literal["both", "en", "si"] = "both"
    mode: Literal["chat", "threat", "installer"] = "chat"
    context: dict[str, Any] | None = None
    history: list[dict[str, str]] = Field(default_factory=list)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await state.ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": {
                    "health_score": state.compute_health_score(),
                    "pending_threats": list(state.pending_threats.values()),
                    "pending_installers": list(state.pending_installers.values()),
                },
            }
        )
        while True:
            raw = await websocket.receive_text()
            if raw.strip().lower() == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await state.ws_manager.disconnect(websocket)
    except Exception:
        await state.ws_manager.disconnect(websocket)


@app.get("/api/dashboard/stats")
async def get_dashboard_stats() -> dict[str, Any]:
    return {
        "health_score": state.compute_health_score(),
        "storage_saved_bytes": state.storage_saved_bytes,
        "storage_saved_formatted": format_bytes(state.storage_saved_bytes),
        "total_scans_completed": state.total_scans_completed,
        "auto_cleaned_count": state.auto_cleaned_count,
        "active_shields": {
            "downloads_realtime_shield": state.realtime_watcher.is_running,
            "usb_drive_shield": state.realtime_watcher.is_running,
            "installer_cleanup_monitor": state.installer_manager.is_running,
            "windows_defender_engine": state.scanner.defender_cli is not None,
            "virustotal_lookup": bool(state.scanner.virustotal_api_key),
            "ai_assistant_gemini": state.ai.gemini_enabled,
        },
        "pending_threats": list(state.pending_threats.values()),
        "pending_installers": list(state.pending_installers.values()),
        "recent_logs": state.activity_logs[:20],
    }


@app.post("/api/scan/start")
async def start_scan(payload: ScanStartRequest) -> dict[str, Any]:
    if payload.mode == "custom" and not payload.paths:
        raise HTTPException(status_code=400, detail="Custom scan requires at least one folder path.")

    if payload.mode == "sandbox" and not SANDBOX_DIR.exists():
        _create_sandbox_environment()

    def on_progress(progress: dict[str, Any]) -> None:
        state.emit_ws_from_thread("scan_progress", progress)

    def run_scan() -> dict[str, Any]:
        if payload.mode == "quick":
            return state.scanner.quick_scan(progress_callback=on_progress)
        if payload.mode == "full":
            return state.scanner.full_scan(progress_callback=on_progress)
        if payload.mode == "sandbox":
            return state.scanner.custom_scan([SANDBOX_DIR], progress_callback=on_progress)
        return state.scanner.custom_scan(payload.paths, progress_callback=on_progress)

    result = await asyncio.to_thread(run_scan)
    state.total_scans_completed += 1

    for item in result.get("auto_quarantined", []):
        state.auto_cleaned_count += 1
        state.storage_saved_bytes += int(item.get("size_bytes", 0))
        log_entry = state.add_log(
            "auto_cleaned",
            f"Auto-quarantined '{item.get('file_name')}' ({item.get('threat_label')}).",
            item,
        )
        await state.ws_manager.broadcast("auto_cleaned_log", log_entry)

    for paused in result.get("paused_alerts", []):
        state.pending_threats[paused["full_path"]] = paused
        await state.ws_manager.broadcast("threat_popup", paused)

    if payload.mode == "sandbox":
        sandbox_installer = SANDBOX_DIR / "installers" / "SafeMateDemo_Setup_x64.exe"
        if sandbox_installer.exists():
            installer_alert = _build_sandbox_installer_alert(sandbox_installer)
            state.pending_installers[str(sandbox_installer)] = installer_alert
            await state.ws_manager.broadcast("installer_popup", installer_alert)

    scan_log = state.add_log(
        "scan_complete",
        f"Completed {payload.mode} scan: {result['files_scanned']} files, {result['threats_detected']} threats.",
        {
            "mode": payload.mode,
            "files_scanned": result["files_scanned"],
            "threats_detected": result["threats_detected"],
        },
    )
    await state.ws_manager.broadcast("scan_complete", {**result, "log": scan_log})
    return result


@app.post("/api/threat/action")
async def handle_threat_action(payload: ThreatActionRequest) -> dict[str, Any]:
    target = Path(payload.file_path)

    if payload.action == "disinfect":
        res = await asyncio.to_thread(disinfect_file, target)
        if res.get("success"):
            state.pending_threats.pop(str(target), None)
            state.auto_cleaned_count += 1
            state.storage_saved_bytes += int(res.get("bytes_removed", 0))
            log_entry = state.add_log("threat_disinfected", f"Disinfected '{target.name}'.", res)
            await state.ws_manager.broadcast("auto_cleaned_log", log_entry)
        return res

    if payload.action == "delete":
        size_bytes = target.stat().st_size if target.exists() and target.is_file() else 0
        res = await asyncio.to_thread(permanent_delete, target, True)
        if res.get("deleted"):
            state.pending_threats.pop(str(target), None)
            state.auto_cleaned_count += 1
            state.storage_saved_bytes += size_bytes
            stopped = res.get("terminated_processes", [])
            stopped_note = f" (stopped {len(stopped)} running threat process)" if stopped else ""
            log_entry = state.add_log(
                "threat_deleted",
                f"Permanently deleted '{target.name}' ({format_bytes(size_bytes)}){stopped_note}.",
                {**res, "freed_bytes": size_bytes},
            )
            await state.ws_manager.broadcast("auto_cleaned_log", log_entry)
        return {**res, "freed_bytes": size_bytes if res.get("deleted") else 0}

    removed = state.pending_threats.pop(str(target), None)
    log_entry = state.add_log("threat_ignored", f"User ignored threat alert for '{target.name}'.")
    await state.ws_manager.broadcast("threat_resolved", {"file_path": str(target), "action": "ignore"})
    return {"ignored": True, "file_path": str(target), "was_pending": removed is not None, "log": log_entry}


@app.post("/api/installer/action")
async def handle_installer_action(payload: InstallerActionRequest) -> dict[str, Any]:
    target = Path(payload.file_path)

    if payload.action in {"zip", "compress"}:
        res = await asyncio.to_thread(compress_installer, target)
        if res.get("success"):
            state.pending_installers.pop(str(target), None)
            state.storage_saved_bytes += int(res.get("space_saved_bytes", 0))
            log_entry = state.add_log(
                "installer_archived",
                f"Archived '{target.name}' to SafeMate_Backups (saved {res.get('space_saved_formatted')}).",
                res,
            )
            await state.ws_manager.broadcast("auto_cleaned_log", log_entry)
        return res

    if payload.action == "delete":
        res = await asyncio.to_thread(delete_installer, target)
        if res.get("success"):
            state.pending_installers.pop(str(target), None)
            state.storage_saved_bytes += int(res.get("freed_bytes", 0))
            log_entry = state.add_log(
                "installer_deleted",
                f"Deleted setup file '{target.name}' (freed {res.get('freed_formatted')}).",
                res,
            )
            await state.ws_manager.broadcast("auto_cleaned_log", log_entry)
        return res

    removed = state.pending_installers.pop(str(target), None)
    log_entry = state.add_log("installer_kept", f"User chose to keep setup file '{target.name}'.")
    await state.ws_manager.broadcast("installer_resolved", {"file_path": str(target), "action": "keep"})
    return {"kept": True, "file_path": str(target), "was_pending": removed is not None, "log": log_entry}


@app.post("/api/cleaner/scan")
async def cleaner_scan(payload: CleanerScanRequest | None = None) -> dict[str, Any]:
    req = payload or CleanerScanRequest()
    summary = await asyncio.to_thread(
        scan_temp_folders,
        selected_paths=req.selected_paths,
        categories=req.categories,
        min_age_hours=req.min_age_hours,
    )
    categories = [
        {"id": c.id, "name": c.name, "description": c.description, "paths": c.paths}
        for c in get_preset_categories()
    ]
    return {**summary.to_dict(), "preset_categories": categories}


@app.post("/api/cleaner/clean")
async def cleaner_clean(payload: CleanerCleanRequest | None = None) -> dict[str, Any]:
    req = payload or CleanerCleanRequest()
    summary = await asyncio.to_thread(
        clean_temp_folders,
        selected_paths=req.selected_paths,
        categories=req.categories,
        min_age_hours=req.min_age_hours,
        remove_empty_dirs=req.remove_empty_dirs,
        dry_run=req.dry_run,
    )
    result = summary.to_dict()
    if not req.dry_run and result["freed_bytes"] > 0:
        state.storage_saved_bytes += int(result["freed_bytes"])
        state.auto_cleaned_count += int(result["removed_files"])
        log_entry = state.add_log(
            "temp_cleaned",
            f"Cleaned {result['removed_files']} temp file(s), freeing {result['freed_formatted']}.",
            result,
        )
        await state.ws_manager.broadcast("auto_cleaned_log", log_entry)
    return result


@app.post("/api/ai/chat")
async def ai_chat(payload: AIChatRequest) -> dict[str, Any]:
    ctx = payload.context or {}
    if payload.mode == "threat":
        return await asyncio.to_thread(state.ai.explain_threat, ctx, payload.language)
    if payload.mode == "installer":
        return await asyncio.to_thread(state.ai.explain_installation, ctx, payload.language)

    enriched_ctx = {
        "health_score": state.compute_health_score(),
        "storage_saved_formatted": format_bytes(state.storage_saved_bytes),
        "pending_threats_count": len(state.pending_threats),
        "pending_installers_count": len(state.pending_installers),
        **ctx,
    }
    return await asyncio.to_thread(
        state.ai.chat,
        payload.message,
        enriched_ctx,
        payload.language,
        payload.history,
    )


@app.post("/api/sandbox/setup")
async def setup_sandbox() -> dict[str, Any]:
    """Create SafeMate_Sandbox with safe dummy test files for UI popup & cleanup testing."""
    info = await asyncio.to_thread(_create_sandbox_environment)

    large_pdf = Path(info["files"]["large_infected_pdf"]["path"])
    installer_exe = Path(info["files"]["dummy_installer_exe"]["path"])

    threat_alert = {
        "action_required": "USER_CONFIRMATION",
        "status": "paused",
        "file_name": large_pdf.name,
        "full_path": str(large_pdf),
        **format_exact_size_mb_gb(large_pdf.stat().st_size),
        "threat_label": "Heuristic.PDF.AppendedEOFPayload",
        "detection_source": "heuristic",
        "sha256": compute_sha256(large_pdf),
        "can_disinfect": True,
        "disinfection_method": "eof_strip",
        "protection_reasons": ["size_gte_5mb", "protected_extension:.pdf"],
    }
    installer_alert = _build_sandbox_installer_alert(installer_exe)

    state.pending_threats[str(large_pdf)] = threat_alert
    state.pending_installers[str(installer_exe)] = installer_alert

    await state.ws_manager.broadcast("sandbox_ready", info)
    await state.ws_manager.broadcast("threat_popup", threat_alert)
    await state.ws_manager.broadcast("installer_popup", installer_alert)

    return {
        **info,
        "threat_popup": threat_alert,
        "installer_popup": installer_alert,
    }


def _create_sandbox_environment() -> dict[str, Any]:
    """Populate SafeMate_Sandbox with safe dummy files simulating threats, temp cache, and an installer."""
    temp_dir = SANDBOX_DIR / "temp_cache"
    installers_dir = SANDBOX_DIR / "installers"
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    temp_dir.mkdir(parents=True, exist_ok=True)
    installers_dir.mkdir(parents=True, exist_ok=True)

    large_pdf_path = SANDBOX_DIR / "Project_Report_Large_Infected.pdf"
    pdf_core = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"% " + (b"SAFEMATE_SAFE_PDF_PADDING_" * 220000) + b"\n"
        b"%%EOF\n"
    )
    large_pdf_path.write_bytes(pdf_core + b"\n" + _EICAR_STRING + b"\n")

    small_temp_path = temp_dir / "browser_cache_dummy.tmp"
    small_temp_path.write_bytes(b"SafeMate dummy temp cache bytes " * 1024)

    small_threat_path = SANDBOX_DIR / "small_test_threat.txt"
    small_threat_path.write_bytes(_EICAR_STRING)

    dummy_installer_path = installers_dir / "SafeMateDemo_Setup_x64.exe"
    padding_needed = max(0, (AUTO_DELETE_MAX_BYTES + 256 * 1024) - 64)
    dummy_installer_path.write_bytes(
        b"MZ" + (b"\x00" * 62) + b"Inno Setup Dummy Test Installer" + (b"\x00" * padding_needed)
    )

    return {
        "sandbox_dir": str(SANDBOX_DIR),
        "temp_dir": str(temp_dir),
        "installers_dir": str(installers_dir),
        "files": {
            "large_infected_pdf": {
                "path": str(large_pdf_path),
                "size_bytes": large_pdf_path.stat().st_size,
            },
            "small_temp_file": {
                "path": str(small_temp_path),
                "size_bytes": small_temp_path.stat().st_size,
            },
            "small_threat_file": {
                "path": str(small_threat_path),
                "size_bytes": small_threat_path.stat().st_size,
            },
            "dummy_installer_exe": {
                "path": str(dummy_installer_path),
                "size_bytes": dummy_installer_path.stat().st_size,
            },
        },
    }


def _build_sandbox_installer_alert(installer_path: Path) -> dict[str, Any]:
    size_bytes = installer_path.stat().st_size
    is_inst, reason = is_installer_file(installer_path)
    size_info = format_exact_size_mb_gb(size_bytes)
    size_str = f"{size_info['size_mb']:.2f} MB"
    app_name = "SafeMate Demo App"
    return {
        "app_name": app_name,
        "file_name": installer_path.name,
        "full_path": str(installer_path),
        "size_bytes": size_bytes,
        "size_formatted": size_str,
        "verified_installer": is_inst,
        "verification_reason": reason,
        "message": (
            f"You just installed {app_name}. The setup file "
            f"({installer_path.name}, {size_str}) is no longer needed. "
            "Would you like to ZIP/archive it to a backup folder to save space, "
            "or permanently DELETE it?"
        ),
        "options": ["zip", "delete", "keep"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
