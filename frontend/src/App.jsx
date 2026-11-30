import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  BotMessageSquare,
  Download,
  FlaskConical,
  HardDrive,
  LayoutDashboard,
  Minus,
  PackageCheck,
  Radar,
  RefreshCw,
  ScanSearch,
  Sparkles,
  Square,
  Trash2,
  Usb,
  X,
} from "lucide-react";
import AiChatView from "./components/AiChatView.jsx";
import {
  AllClearIllustration,
  CoreShieldReactor,
  SafeMateLogo,
} from "./components/BrandGraphics.jsx";
import DecisionModal from "./components/DecisionModal.jsx";
import ScannerView from "./components/ScannerView.jsx";
import ShieldsView from "./components/ShieldsView.jsx";
import { InstallerManagerView, JunkCleanerView } from "./components/StorageViews.jsx";

const API_BASE = "http://localhost:8000/api";
const WS_URL = "ws://localhost:8000/ws";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "scanner", label: "Smart Scanner", icon: ScanSearch },
  { id: "shields", label: "Real-Time Shields", icon: Radar },
  { id: "installers", label: "Installer Manager", icon: PackageCheck },
  { id: "cleaner", label: "Junk Cleaner", icon: Trash2 },
  { id: "chat", label: "SafeMate AI Chat", icon: BotMessageSquare },
];

async function apiRequest(endpoint, options = {}) {
  const response = await fetch(`${API_BASE}${endpoint}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || `Request failed (${response.status})`);
  }
  return response.json();
}

const api = {
  getStats: () => apiRequest("/dashboard/stats"),
  startScan: (mode, paths = []) =>
    apiRequest("/scan/start", {
      method: "POST",
      body: JSON.stringify({ mode, paths }),
    }),
  threatAction: (file_path, action) =>
    apiRequest("/threat/action", {
      method: "POST",
      body: JSON.stringify({ file_path, action }),
    }),
  installerAction: (file_path, action) =>
    apiRequest("/installer/action", {
      method: "POST",
      body: JSON.stringify({ file_path, action }),
    }),
  cleanerScan: (payload = {}) =>
    apiRequest("/cleaner/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cleanerClean: (payload = {}) =>
    apiRequest("/cleaner/clean", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  aiChat: (payload) =>
    apiRequest("/ai/chat", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  setupSandbox: () =>
    apiRequest("/sandbox/setup", {
      method: "POST",
    }),
};

function formatGB(bytes) {
  const gb = (Number(bytes) || 0) / (1024 * 1024 * 1024);
  if (gb === 0) return "0.00 GB";
  if (gb < 0.01) return `${gb.toFixed(4)} GB`;
  return `${gb.toFixed(2)} GB`;
}

function MicroSparkline({ points = [18, 26, 22, 34, 30, 44, 40], color = "#06B6D4" }) {
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const range = Math.max(1, max - min);
  const coords = points
    .map((v, idx) => {
      const x = (idx / Math.max(1, points.length - 1)) * 92 + 4;
      const y = 26 - ((v - min) / range) * 20;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");

  return (
    <svg viewBox="0 0 100 30" className="h-7 w-20 shrink-0" aria-hidden="true">
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={coords}
      />
    </svg>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [wsStatus, setWsStatus] = useState("connecting");
  const [backendOnline, setBackendOnline] = useState(true);
  const [toast, setToast] = useState(null);

  const [stats, setStats] = useState({
    health_score: 100,
    storage_saved_bytes: 0,
    storage_saved_formatted: "0 B",
    total_scans_completed: 0,
    auto_cleaned_count: 0,
    active_shields: {
      downloads_realtime_shield: true,
      usb_drive_shield: true,
      installer_cleanup_monitor: true,
      virustotal_lookup: false,
      ai_assistant_gemini: false,
    },
    pending_threats: [],
    pending_installers: [],
    recent_logs: [],
  });

  const [downloadShieldEnabled, setDownloadShieldEnabled] = useState(true);
  const [usbShieldEnabled, setUsbShieldEnabled] = useState(true);
  const [installerMonitorEnabled, setInstallerMonitorEnabled] = useState(true);

  const [scanRunning, setScanRunning] = useState(false);
  const [scanProgress, setScanProgress] = useState(null);
  const [lastScanResult, setLastScanResult] = useState(null);
  const [customPathsText, setCustomPathsText] = useState("");

  const [cleanerScanData, setCleanerScanData] = useState(null);
  const [selectedCleanerCategories, setSelectedCleanerCategories] = useState([]);
  const [cleanerBusy, setCleanerBusy] = useState(false);

  const [chatLanguage, setChatLanguage] = useState("both");
  const [chatInput, setChatInput] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [chatMessages, setChatMessages] = useState([
    {
      role: "assistant",
      reply:
        "Hello! I'm SafeMate AI. Ask me anything about detected threats, cleaning junk files, or managing installers in English or සිංහල.",
      source: "system",
    },
  ]);

  const [activeThreatModal, setActiveThreatModal] = useState(null);
  const [activeInstallerModal, setActiveInstallerModal] = useState(null);
  const [modalBusy, setModalBusy] = useState(false);

  const wsRef = useRef(null);

  const showToast = useCallback((message, tone = "info") => {
    setToast({ message, tone, id: Date.now() });
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const timer = setTimeout(() => setToast(null), 4500);
    return () => clearTimeout(timer);
  }, [toast]);

  const refreshStats = useCallback(async () => {
    try {
      const data = await api.getStats();
      setStats(data);
      setBackendOnline(true);
      if (data.active_shields) {
        setDownloadShieldEnabled(Boolean(data.active_shields.downloads_realtime_shield));
        setUsbShieldEnabled(Boolean(data.active_shields.usb_drive_shield));
        setInstallerMonitorEnabled(Boolean(data.active_shields.installer_cleanup_monitor));
      }
    } catch {
      setBackendOnline(false);
    }
  }, []);

  useEffect(() => {
    refreshStats();
  }, [refreshStats]);

  // Live WebSocket client connected to ws://localhost:8000/ws
  useEffect(() => {
    let cancelled = false;
    let reconnectTimer = null;
    let pingTimer = null;

    function connect() {
      if (cancelled) return;
      setWsStatus("connecting");
      const ws = new WebSocket(WS_URL);
      wsRef.current = ws;

      ws.onopen = () => {
        if (cancelled) return;
        setWsStatus("connected");
        setBackendOnline(true);
        pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
          }
        }, 25000);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === "pong") return;

          if (msg.type === "connected" && msg.data) {
            setStats((prev) => ({
              ...prev,
              health_score: msg.data.health_score ?? prev.health_score,
              pending_threats: msg.data.pending_threats ?? prev.pending_threats,
              pending_installers: msg.data.pending_installers ?? prev.pending_installers,
            }));
          } else if (msg.type === "scan_progress") {
            setScanProgress(msg.data);
          } else if (msg.type === "scan_complete") {
            setScanRunning(false);
            setScanProgress(null);
            setLastScanResult(msg.data);
            refreshStats();
          } else if (msg.type === "auto_cleaned_log") {
            setStats((prev) => ({
              ...prev,
              recent_logs: [msg.data, ...(prev.recent_logs || [])].slice(0, 20),
            }));
            refreshStats();
          } else if ((msg.type === "threat_popup" || msg.type === "threat_alert") && msg.data) {
            setActiveThreatModal(msg.data);
            refreshStats();
          } else if (
            (msg.type === "installer_popup" || msg.type === "installer_detected") &&
            msg.data
          ) {
            setActiveInstallerModal(msg.data);
            refreshStats();
          } else if (msg.type === "threat_resolved" || msg.type === "installer_resolved") {
            refreshStats();
          }
        } catch {
          // Ignore malformed payloads
        }
      };

      ws.onclose = () => {
        if (pingTimer) clearInterval(pingTimer);
        if (!cancelled) {
          setWsStatus("disconnected");
          reconnectTimer = setTimeout(connect, 3000);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    }

    connect();
    return () => {
      cancelled = true;
      if (pingTimer) clearInterval(pingTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (wsRef.current) wsRef.current.close();
    };
  }, [refreshStats]);

  const handleRunScan = async (mode) => {
    const customPaths = customPathsText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (mode === "custom" && customPaths.length === 0) {
      showToast("Enter or browse at least one folder path for Custom Scan.", "warn");
      return;
    }

    setScanRunning(true);
    setScanProgress({
      mode,
      files_scanned: 0,
      threats_detected: 0,
      current_file: "Starting SafeMate scanner...",
    });
    try {
      const result = await api.startScan(mode, customPaths);
      setLastScanResult(result);
      showToast(
        `${mode.toUpperCase()} scan complete: ${result.files_scanned} files scanned, ${result.threats_detected} threat(s) found.`,
        result.threats_detected > 0 ? "warn" : "success"
      );
      await refreshStats();
    } catch (err) {
      showToast(`Scan failed: ${err.message}`, "error");
    } finally {
      setScanRunning(false);
      setScanProgress(null);
    }
  };

  const handleBrowseCustomFolders = async () => {
    if (window.safemateElectron?.selectFolders) {
      const picked = await window.safemateElectron.selectFolders();
      if (picked && picked.length > 0) {
        setCustomPathsText(picked.join("\n"));
      }
    } else {
      showToast("Folder picker uses Electron dialog; enter paths directly in browser mode.", "info");
    }
  };

  const handleSandboxSetup = async () => {
    try {
      const res = await api.setupSandbox();
      showToast("SafeMate_Sandbox ready! Test threat & installer popups triggered.", "success");
      if (res.threat_popup) setActiveThreatModal(res.threat_popup);
      if (res.installer_popup) setActiveInstallerModal(res.installer_popup);
      await refreshStats();
    } catch (err) {
      showToast(`Sandbox setup failed: ${err.message}`, "error");
    }
  };

  const handleThreatDecision = async (filePath, action) => {
    setModalBusy(true);
    try {
      const res = await api.threatAction(filePath, action);
      if (action === "disinfect") {
        showToast(
          res.success
            ? `Cleaned virus from '${filePath.split(/[\\/]/).pop()}' and kept your file safe.`
            : res.message || "Could not clean virus from this file.",
          res.success ? "success" : "warn"
        );
      } else if (action === "delete") {
        showToast(
          res.deleted ? "Threat file permanently deleted." : res.error || "Delete failed.",
          res.deleted ? "success" : "error"
        );
      } else {
        showToast("Threat alert ignored.", "info");
      }
      setActiveThreatModal(null);
      await refreshStats();
    } catch (err) {
      showToast(`Action failed: ${err.message}`, "error");
    } finally {
      setModalBusy(false);
    }
  };

  const handleInstallerDecision = async (filePath, action) => {
    setModalBusy(true);
    try {
      const res = await api.installerAction(filePath, action);
      if (action === "zip") {
        showToast(
          res.success
            ? `Installer archived to SafeMate_Backups (saved ${res.space_saved_formatted}).`
            : res.error || "Archive failed.",
          res.success ? "success" : "error"
        );
      } else if (action === "delete") {
        showToast(
          res.success
            ? `Installer deleted (freed ${res.freed_formatted}).`
            : res.error || "Delete failed.",
          res.success ? "success" : "error"
        );
      } else {
        showToast("Setup file kept.", "info");
      }
      setActiveInstallerModal(null);
      await refreshStats();
    } catch (err) {
      showToast(`Installer action failed: ${err.message}`, "error");
    } finally {
      setModalBusy(false);
    }
  };

  const handleExplainItem = useCallback(async (mode, context) => {
    return api.aiChat({
      mode,
      language: "both",
      context,
    });
  }, []);

  const handleCleanerScan = async () => {
    setCleanerBusy(true);
    try {
      const payload =
        selectedCleanerCategories.length > 0 ? { categories: selectedCleanerCategories } : {};
      const res = await api.cleanerScan(payload);
      setCleanerScanData(res);
      if (selectedCleanerCategories.length === 0 && res.preset_categories) {
        setSelectedCleanerCategories(res.preset_categories.map((c) => c.id));
      }
      showToast(`Scan complete: ${res.reclaimable_formatted} ready to clean.`, "success");
    } catch (err) {
      showToast(`Cleaner scan failed: ${err.message}`, "error");
    } finally {
      setCleanerBusy(false);
    }
  };

  const handleCleanerClean = async () => {
    setCleanerBusy(true);
    try {
      const payload =
        selectedCleanerCategories.length > 0 ? { categories: selectedCleanerCategories } : {};
      const res = await api.cleanerClean(payload);
      showToast(
        `Cleaned ${res.removed_files} junk file(s), freeing ${res.freed_formatted}.`,
        "success"
      );
      await handleCleanerScan();
      await refreshStats();
    } catch (err) {
      showToast(`Cleaner failed: ${err.message}`, "error");
    } finally {
      setCleanerBusy(false);
    }
  };

  const handleToggleCleanerCategory = (categoryId) => {
    setSelectedCleanerCategories((prev) =>
      prev.includes(categoryId) ? prev.filter((id) => id !== categoryId) : [...prev, categoryId]
    );
  };

  const handleSendChat = async (e) => {
    e.preventDefault();
    const msg = chatInput.trim();
    if (!msg || chatBusy) return;

    const historySnapshot = chatMessages.slice(-6).map((m) => ({
      role: m.role,
      reply: m.reply,
    }));

    setChatMessages((prev) => [...prev, { role: "user", reply: msg }]);
    setChatInput("");
    setChatBusy(true);

    try {
      const res = await api.aiChat({
        mode: "chat",
        message: msg,
        language: chatLanguage,
        history: historySnapshot,
      });
      setChatMessages((prev) => [
        ...prev,
        { role: "assistant", reply: res.reply, source: res.source },
      ]);
    } catch (err) {
      setChatMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          reply: `Unable to reach SafeMate AI backend: ${err.message}`,
          source: "error",
        },
      ]);
    } finally {
      setChatBusy(false);
    }
  };

  const handleWindowControl = (action) => {
    if (window.safemateElectron?.windowControl) {
      window.safemateElectron.windowControl(action);
    } else if (action === "close") {
      showToast("Window controls run natively inside the Electron desktop app.", "info");
    }
  };

  const totalSavedGB = useMemo(
    () => formatGB(stats.storage_saved_bytes),
    [stats.storage_saved_bytes]
  );
  const pendingThreatCount = stats.pending_threats?.length || 0;
  const pendingInstallerCount = stats.pending_installers?.length || 0;

  const reactorStatus = scanRunning
    ? "scanning"
    : pendingThreatCount > 0
    ? "threat"
    : pendingInstallerCount > 0
    ? "installer"
    : "protected";

  const heroHeadline =
    reactorStatus === "scanning"
      ? "Smart Scan in Progress..."
      : reactorStatus === "threat"
      ? `${pendingThreatCount} Protected File${pendingThreatCount > 1 ? "s" : ""} Need Review`
      : reactorStatus === "installer"
      ? `${pendingInstallerCount} Leftover Setup${pendingInstallerCount > 1 ? "s" : ""} Ready to Clean`
      : "Your PC is Protected & Optimized";

  const heroSubline =
    reactorStatus === "scanning"
      ? scanProgress?.current_file || "Checking your files for viruses and unwanted risks..."
      : reactorStatus === "threat"
      ? "SafeMate paused deletion on large or important files so you can remove the virus or delete them safely."
      : reactorStatus === "installer"
      ? "Completed app installers were found in Downloads and can be zipped or deleted to free space."
      : "Real-Time Download Guard, USB Auto-Shield, and Junk Cleaner are actively protecting your PC.";

  const storageProgressPct = Math.min(
    100,
    Math.max(12, Math.round(((stats.storage_saved_bytes || 0) / (5 * 1024 * 1024 * 1024)) * 100))
  );

  return (
    <div className="flex h-screen w-full flex-col overflow-hidden bg-[#090D16] text-slate-100">
      {/* Custom Frameless Desktop Window Chrome (38px height) */}
      <header className="app-drag flex h-[38px] shrink-0 items-center justify-between border-b border-white/10 bg-[#070A12]/95 px-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <SafeMateLogo className="h-5 w-5" />
            <span className="text-xs font-bold tracking-wide text-white">SafeMate AI</span>
          </div>

          <div className="app-no-drag hidden items-center gap-2 rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-0.5 text-[11px] sm:inline-flex">
            <span
              className={`h-2 w-2 rounded-full ${
                backendOnline && wsStatus === "connected"
                  ? "bg-emerald-400 shadow-[0_0_8px_#10B981]"
                  : "bg-amber-400"
              }`}
            />
            <span className="font-medium text-slate-300">
              {backendOnline && wsStatus === "connected"
                ? "Engine Online • Real-Time Guard Active"
                : "Connecting to SafeMate..."}
            </span>
          </div>
        </div>

        <div className="app-no-drag flex items-center gap-2">
          <button
            type="button"
            onClick={handleSandboxSetup}
            className="inline-flex items-center gap-1.5 rounded-full border border-amber-400/35 bg-amber-500/15 px-3 py-0.5 text-[11px] font-semibold text-amber-200 transition hover:bg-amber-500/25"
          >
            <FlaskConical className="h-3 w-3 text-amber-300" />
            Safe Sandbox Test
          </button>

          <button
            type="button"
            onClick={refreshStats}
            title="Refresh Dashboard"
            className="rounded-md p-1 text-slate-400 transition hover:bg-white/10 hover:text-white"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>

          <div className="ml-1 flex items-center gap-0.5 border-l border-white/10 pl-2">
            <button
              type="button"
              onClick={() => handleWindowControl("minimize")}
              aria-label="Minimize window"
              className="rounded-md p-1.5 text-slate-400 transition hover:bg-white/10 hover:text-white"
            >
              <Minus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleWindowControl("maximize")}
              aria-label="Maximize window"
              className="rounded-md p-1.5 text-slate-400 transition hover:bg-white/10 hover:text-white"
            >
              <Square className="h-3 w-3" />
            </button>
            <button
              type="button"
              onClick={() => handleWindowControl("close")}
              aria-label="Close window"
              className="rounded-md p-1.5 text-slate-400 transition hover:bg-rose-500/80 hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      {/* Main Shell */}
      <div className="flex flex-1 gap-4 overflow-hidden p-4">
        {/* Floating Glassmorphism Sidebar */}
        <aside className="bento-card flex w-64 shrink-0 flex-col p-4">
          <div className="mb-5 flex items-center gap-3 px-2 pt-1">
            <SafeMateLogo className="h-10 w-10 shrink-0" />
            <div>
              <div className="text-sm font-extrabold text-white">SafeMate AI</div>
              <div className="text-[11px] text-cyan-300/80">Security &amp; Storage Suite</div>
            </div>
          </div>

          <nav className="flex-1 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              const badge =
                item.id === "scanner" && pendingThreatCount > 0
                  ? pendingThreatCount
                  : item.id === "installers" && pendingInstallerCount > 0
                  ? pendingInstallerCount
                  : 0;

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`relative flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors ${
                    isActive ? "text-white" : "text-slate-400 hover:text-slate-100"
                  }`}
                >
                  {isActive && (
                    <motion.div
                      layoutId="activeNavPill"
                      transition={{ type: "spring", stiffness: 360, damping: 30 }}
                      className="absolute inset-0 rounded-xl border border-cyan-400/35 bg-cyan-500/15 shadow-glowCyan"
                    />
                  )}
                  <span className="relative z-10 flex items-center gap-3">
                    <Icon className={`h-4 w-4 ${isActive ? "text-cyan-300" : "text-slate-400"}`} />
                    {item.label}
                  </span>
                  {badge > 0 && (
                    <span
                      className={`relative z-10 rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                        item.id === "scanner"
                          ? "border-rose-400/35 bg-rose-500/20 text-rose-200"
                          : "border-amber-400/35 bg-amber-500/20 text-amber-200"
                      }`}
                    >
                      {badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="mt-4 space-y-2.5 border-t border-white/10 pt-4">
            <button
              type="button"
              onClick={() => setActiveTab("chat")}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
            >
              <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
              Ask AI (EN / සිංහල)
            </button>
          </div>
        </aside>

        {/* Scrollable Workspace */}
        <main
          className={`flex-1 min-h-0 pr-1 ${
            activeTab === "chat" ? "flex flex-col overflow-hidden" : "overflow-y-auto"
          }`}
        >
          <AnimatePresence>
            {toast && (
              <motion.div
                initial={{ opacity: 0, y: -10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                className={`mb-4 flex items-center justify-between rounded-xl border px-4 py-3 text-xs font-medium backdrop-blur-md ${
                  toast.tone === "success"
                    ? "border-emerald-400/35 bg-emerald-500/15 text-emerald-200"
                    : toast.tone === "warn"
                    ? "border-amber-400/35 bg-amber-500/15 text-amber-200"
                    : toast.tone === "error"
                    ? "border-rose-400/35 bg-rose-500/15 text-rose-200"
                    : "border-cyan-400/35 bg-cyan-500/15 text-cyan-200"
                }`}
              >
                <span>{toast.message}</span>
                <button type="button" onClick={() => setToast(null)} className="opacity-75 hover:opacity-100">
                  <X className="h-4 w-4" />
                </button>
              </motion.div>
            )}
          </AnimatePresence>

          {activeTab === "dashboard" && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25 }}
              className="space-y-5"
            >
              {/* Hero Status Stage */}
              <div className="bento-card relative overflow-hidden p-7">
                <div className="flex flex-col items-center justify-between gap-8 lg:flex-row">
                  <div className="flex flex-col items-center gap-6 text-center sm:flex-row sm:text-left">
                    <CoreShieldReactor
                      status={reactorStatus}
                      score={stats.health_score}
                      className="h-44 w-44 shrink-0"
                    />
                    <div className="max-w-lg">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-semibold ${
                          reactorStatus === "threat"
                            ? "border-rose-400/35 bg-rose-500/15 text-rose-200"
                            : reactorStatus === "installer"
                            ? "border-amber-400/35 bg-amber-500/15 text-amber-200"
                            : reactorStatus === "scanning"
                            ? "border-cyan-400/35 bg-cyan-500/15 text-cyan-200"
                            : "border-emerald-400/35 bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        Health Score: {stats.health_score}/100
                      </span>
                      <h2 className="mt-3 text-2xl font-extrabold tracking-tight text-white sm:text-3xl">
                        {heroHeadline}
                      </h2>
                      <p className="mt-2 truncate text-xs leading-relaxed text-slate-400 sm:whitespace-normal">
                        {heroSubline}
                      </p>
                    </div>
                  </div>

                  {/* Main Gradient Smart Scan CTA */}
                  <div className="flex shrink-0 flex-col items-center gap-2.5 sm:items-end">
                    <motion.button
                      whileHover={{ scale: 1.03 }}
                      whileTap={{ scale: 0.97 }}
                      type="button"
                      disabled={scanRunning}
                      onClick={() => {
                        setActiveTab("scanner");
                        handleRunScan("quick");
                      }}
                      className="inline-flex items-center gap-2.5 rounded-2xl bg-gradient-to-r from-cyan-400 via-sky-400 to-emerald-400 px-8 py-4 text-sm font-extrabold text-slate-950 shadow-glowCyan transition hover:brightness-110 disabled:opacity-50"
                    >
                      <ScanSearch className="h-5 w-5" />
                      {scanRunning ? "Scanning..." : "Smart Scan"}
                    </motion.button>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveTab("cleaner");
                        handleCleanerScan();
                      }}
                      className="text-xs font-medium text-cyan-300 transition hover:text-cyan-200"
                    >
                      Or scan junk &amp; temp files &rarr;
                    </button>
                  </div>
                </div>
              </div>

              {/* 4 Interactive Bento Metric Cards */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
                {/* 1. Storage Reclaimed */}
                <div className="bento-card flex flex-col justify-between p-5">
                  <div className="flex items-start justify-between">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
                      <HardDrive className="h-5 w-5" />
                    </div>
                    <MicroSparkline points={[10, 16, 14, 24, 29, 36, 42]} color="#10B981" />
                  </div>
                  <div className="mt-4">
                    <div className="text-xs font-medium text-slate-400">Storage Reclaimed</div>
                    <div className="mt-1 text-2xl font-extrabold text-white">{totalSavedGB}</div>
                    <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400 transition-all duration-500"
                        style={{ width: `${storageProgressPct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 text-[11px] text-emerald-400">
                      {stats.storage_saved_formatted} freed
                    </div>
                  </div>
                </div>

                {/* 2. Real-Time Download Guard */}
                <div className="bento-card flex flex-col justify-between p-5">
                  <div className="flex items-start justify-between">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-500/15 text-cyan-300">
                      <Download className="h-5 w-5" />
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={downloadShieldEnabled}
                      onClick={() => {
                        const next = !downloadShieldEnabled;
                        setDownloadShieldEnabled(next);
                        showToast(`Real-Time Download Guard ${next ? "ON" : "OFF"}.`, "info");
                      }}
                      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
                        downloadShieldEnabled ? "bg-cyan-500" : "bg-slate-700"
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                          downloadShieldEnabled ? "translate-x-6" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                  <div className="mt-4 flex items-end justify-between">
                    <div>
                      <div className="text-xs font-medium text-slate-400">
                        Real-Time Download Guard
                      </div>
                      <div className="mt-1 text-2xl font-extrabold text-white">
                        {stats.auto_cleaned_count}{" "}
                        <span className="text-xs font-medium text-slate-400">cleaned</span>
                      </div>
                      <div className="mt-1 text-[11px] text-cyan-300">
                        {downloadShieldEnabled ? "Active • Watching Downloads" : "Paused"}
                      </div>
                    </div>
                    <MicroSparkline points={[12, 18, 15, 22, 27, 25, 34]} color="#06B6D4" />
                  </div>
                </div>

                {/* 3. USB Auto-Shield */}
                <div className="bento-card flex flex-col justify-between p-5">
                  <div className="flex items-start justify-between">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
                      <Usb className="h-5 w-5" />
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={usbShieldEnabled}
                      onClick={() => {
                        const next = !usbShieldEnabled;
                        setUsbShieldEnabled(next);
                        showToast(`USB Auto-Shield ${next ? "ON" : "OFF"}.`, "info");
                      }}
                      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
                        usbShieldEnabled ? "bg-emerald-500" : "bg-slate-700"
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                          usbShieldEnabled ? "translate-x-6" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                  <div className="mt-4 flex items-end justify-between">
                    <div>
                      <div className="text-xs font-medium text-slate-400">USB Auto-Shield</div>
                      <div className="mt-1 text-2xl font-extrabold text-white">
                        {usbShieldEnabled ? "Armed" : "Off"}
                      </div>
                      <div className="mt-1 text-[11px] text-emerald-400">
                        Auto-scans USB drives
                      </div>
                    </div>
                    <MicroSparkline points={[20, 20, 28, 22, 30, 32, 36]} color="#34D399" />
                  </div>
                </div>

                {/* 4. Smart Installer Watch */}
                <button
                  type="button"
                  onClick={() => setActiveTab("installers")}
                  className="bento-card flex flex-col justify-between p-5 text-left hover:border-amber-400/40"
                >
                  <div className="flex w-full items-start justify-between">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-amber-400/30 bg-amber-500/15 text-amber-300">
                      <PackageCheck className="h-5 w-5" />
                    </div>
                    <MicroSparkline points={[8, 14, 19, 16, 26, 24, 31]} color="#F59E0B" />
                  </div>
                  <div className="mt-4">
                    <div className="text-xs font-medium text-slate-400">Smart Installer Watch</div>
                    <div className="mt-1 text-2xl font-extrabold text-white">
                      {pendingInstallerCount}{" "}
                      <span className="text-xs font-medium text-amber-300">setup(s)</span>
                    </div>
                    <div className="mt-1 text-[11px] text-amber-300">
                      {pendingInstallerCount > 0
                        ? "Ready to Zip or Delete ->"
                        : "Monitoring .exe / .msi setups"}
                    </div>
                  </div>
                </button>
              </div>

              {/* Live Activity & Cleanup Log */}
              <div className="bento-card p-6">
                <div className="mb-4 flex items-center justify-between">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Activity className="h-4 w-4 text-cyan-300" />
                    Live Protection &amp; Cleanup Log
                  </h3>
                  <span className="text-[11px] text-slate-400">Real-Time Updates</span>
                </div>

                {!stats.recent_logs || stats.recent_logs.length === 0 ? (
                  <AllClearIllustration
                    title="Everything Looks Clean"
                    subtitle='Click "Smart Scan" or "Safe Sandbox Test" in the title bar to see live alerts and cleanup activity.'
                  />
                ) : (
                  <div className="max-h-52 space-y-2 overflow-y-auto pr-1">
                    {stats.recent_logs.map((entry, idx) => (
                      <div
                        key={`${entry.timestamp}-${idx}`}
                        className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#090D16]/75 px-4 py-2.5 text-xs"
                      >
                        <div className="flex items-center gap-3">
                          <span className="rounded-md border border-cyan-400/25 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                            {entry.category}
                          </span>
                          <span className="text-slate-200">{entry.message}</span>
                        </div>
                        <span className="shrink-0 text-[11px] text-slate-500">
                          {entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : ""}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </motion.div>
          )}

          {activeTab === "scanner" && (
            <ScannerView
              scanRunning={scanRunning}
              scanProgress={scanProgress}
              lastScanResult={lastScanResult}
              customPathsText={customPathsText}
              onCustomPathsChange={setCustomPathsText}
              onBrowseFolders={handleBrowseCustomFolders}
              onStartScan={handleRunScan}
              pendingThreats={stats.pending_threats || []}
              onReviewThreat={(item) => setActiveThreatModal(item)}
              onThreatAction={handleThreatDecision}
            />
          )}

          {activeTab === "shields" && (
            <ShieldsView
              downloadShieldEnabled={downloadShieldEnabled}
              usbShieldEnabled={usbShieldEnabled}
              installerMonitorEnabled={installerMonitorEnabled}
              onToggleDownloadShield={(val) => {
                setDownloadShieldEnabled(val);
                showToast(`Real-Time Download Guard ${val ? "ON" : "OFF"}.`, "info");
              }}
              onToggleUsbShield={(val) => {
                setUsbShieldEnabled(val);
                showToast(`USB Auto-Shield ${val ? "ON" : "OFF"}.`, "info");
              }}
              onToggleInstallerMonitor={(val) => {
                setInstallerMonitorEnabled(val);
                showToast(`Smart Installer Watch ${val ? "ON" : "OFF"}.`, "info");
              }}
              recentLogs={stats.recent_logs || []}
            />
          )}

          {activeTab === "installers" && (
            <InstallerManagerView
              pendingInstallers={stats.pending_installers || []}
              onInstallerAction={handleInstallerDecision}
              onReviewInstaller={(inst) => setActiveInstallerModal(inst)}
            />
          )}

          {activeTab === "cleaner" && (
            <JunkCleanerView
              cleanerScanData={cleanerScanData}
              selectedCategories={selectedCleanerCategories}
              cleanerBusy={cleanerBusy}
              pendingInstallersCount={pendingInstallerCount}
              onToggleCategory={handleToggleCleanerCategory}
              onScanCleaner={handleCleanerScan}
              onCleanJunk={handleCleanerClean}
              onOpenInstallers={() => setActiveTab("installers")}
            />
          )}

          {activeTab === "chat" && (
            <AiChatView
              messages={chatMessages}
              language={chatLanguage}
              input={chatInput}
              busy={chatBusy}
              geminiEnabled={Boolean(stats.active_shields?.ai_assistant_gemini)}
              onLanguageChange={setChatLanguage}
              onInputChange={setChatInput}
              onSend={handleSendChat}
            />
          )}
        </main>
      </div>

      {/* Interactive Decision Modal */}
      <DecisionModal
        threatAlert={activeThreatModal}
        installerAlert={activeThreatModal ? null : activeInstallerModal}
        busy={modalBusy}
        onThreatAction={handleThreatDecision}
        onInstallerAction={handleInstallerDecision}
        onExplain={handleExplainItem}
        onCloseThreat={() => setActiveThreatModal(null)}
        onCloseInstaller={() => setActiveInstallerModal(null)}
      />
    </div>
  );
}
