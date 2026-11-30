import React from "react";
import { motion } from "framer-motion";
import {
  CheckCircle2,
  FileWarning,
  FlaskConical,
  FolderOpen,
  HardDrive,
  RefreshCw,
  Trash2,
  Zap,
} from "lucide-react";
import { AllClearIllustration, AnimatedRadarGraphic } from "./BrandGraphics.jsx";

function ScanProgressRing({ percent, active }) {
  const radius = 26;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (percent / 100) * circumference;

  return (
    <div className="relative flex h-16 w-16 shrink-0 items-center justify-center">
      <svg className="h-full w-full -rotate-90" viewBox="0 0 64 64">
        <circle cx="32" cy="32" r={radius} fill="none" stroke="rgba(148,163,184,0.16)" strokeWidth="5" />
        <circle
          cx="32"
          cy="32"
          r={radius}
          fill="none"
          stroke="#06B6D4"
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-300"
        />
      </svg>
      <span className="absolute text-[11px] font-bold text-cyan-200">
        {active ? `${percent}%` : "100%"}
      </span>
    </div>
  );
}

export default function ScannerView({
  scanRunning,
  scanProgress,
  lastScanResult,
  customPathsText,
  onCustomPathsChange,
  onBrowseFolders,
  onStartScan,
  pendingThreats = [],
  onReviewThreat,
  onThreatAction,
}) {
  const scannedCount = scanProgress?.files_scanned || 0;
  const threatsDetected = scanProgress?.threats_detected || pendingThreats.length;
  const progressPercent = scanRunning
    ? Math.min(95, Math.max(15, (scannedCount % 100) || 18))
    : lastScanResult
    ? 100
    : 0;

  return (
    <div className="space-y-6">
      {/* Scanner Command Stage */}
      <div className="bento-card p-6">
        <div className="flex flex-col justify-between gap-6 md:flex-row md:items-center">
          <div className="flex items-center gap-5">
            <AnimatedRadarGraphic
              active={scanRunning}
              threats={threatsDetected}
              className="h-24 w-24 shrink-0"
            />
            <div>
              <div className="flex items-center gap-2.5">
                <h3 className="text-lg font-bold text-white">Smart Malware Scanner</h3>
                {scanRunning && (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-400/35 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-200">
                    <RefreshCw className="h-3 w-3 animate-spin" />
                    Live Scanning
                  </span>
                )}
              </div>
              <p className="mt-1 max-w-xl text-xs leading-relaxed text-slate-400">
                Small threats (&lt; 5 MB) are quarantined automatically. Large files (&ge; 5 MB) and
                important types (.exe, .zip, .rar, .iso, .docx, .pdf) pause so you can remove the
                virus or delete them safely.
              </p>
            </div>
          </div>

          {lastScanResult && !scanRunning && (
            <div className="flex items-center gap-4 rounded-xl border border-white/10 bg-[#090D16]/80 px-4 py-3 text-xs">
              <div>
                <div className="text-slate-400">Last Mode</div>
                <div className="font-semibold uppercase text-white">{lastScanResult.mode}</div>
              </div>
              <div className="h-7 w-px bg-white/10" />
              <div>
                <div className="text-slate-400">Scanned</div>
                <div className="font-semibold text-cyan-300">{lastScanResult.files_scanned}</div>
              </div>
              <div className="h-7 w-px bg-white/10" />
              <div>
                <div className="text-slate-400">Duration</div>
                <div className="font-semibold text-emerald-300">
                  {lastScanResult.duration_seconds}s
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Visual Mode Selector Cards */}
        <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <motion.button
            whileHover={{ y: -3 }}
            whileTap={{ scale: 0.98 }}
            type="button"
            disabled={scanRunning}
            onClick={() => onStartScan("quick")}
            className="hero-card p-4 text-left hover:border-emerald-400/45 disabled:opacity-50"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
              <Zap className="h-5 w-5" />
            </div>
            <div className="mt-3 font-semibold text-white">Quick Scan</div>
            <div className="mt-0.5 text-xs text-slate-400">Downloads, Desktop &amp; Startup</div>
          </motion.button>

          <motion.button
            whileHover={{ y: -3 }}
            whileTap={{ scale: 0.98 }}
            type="button"
            disabled={scanRunning}
            onClick={() => onStartScan("full")}
            className="hero-card p-4 text-left hover:border-cyan-400/45 disabled:opacity-50"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-500/15 text-cyan-300">
              <HardDrive className="h-5 w-5" />
            </div>
            <div className="mt-3 font-semibold text-white">Deep System Scan</div>
            <div className="mt-0.5 text-xs text-slate-400">All local drives &amp; folders</div>
          </motion.button>

          <motion.button
            whileHover={{ y: -3 }}
            whileTap={{ scale: 0.98 }}
            type="button"
            disabled={scanRunning}
            onClick={() => onStartScan("custom")}
            className="hero-card p-4 text-left hover:border-sky-400/45 disabled:opacity-50"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-400/30 bg-sky-500/15 text-sky-300">
              <FolderOpen className="h-5 w-5" />
            </div>
            <div className="mt-3 font-semibold text-white">Custom Folder</div>
            <div className="mt-0.5 text-xs text-slate-400">Scan chosen paths below</div>
          </motion.button>

          <motion.button
            whileHover={{ y: -3 }}
            whileTap={{ scale: 0.98 }}
            type="button"
            disabled={scanRunning}
            onClick={() => onStartScan("sandbox")}
            className="hero-card p-4 text-left hover:border-amber-400/45 disabled:opacity-50"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-amber-400/30 bg-amber-500/15 text-amber-300">
              <FlaskConical className="h-5 w-5" />
            </div>
            <div className="mt-3 font-semibold text-white">Sandbox Test</div>
            <div className="mt-0.5 text-xs text-slate-400">Safe test in SafeMate_Sandbox</div>
          </motion.button>
        </div>

        {/* Custom Path Selector */}
        <div className="mt-5">
          <div className="mb-2 flex items-center justify-between">
            <label className="text-xs font-medium text-slate-300">
              Custom Folder Paths (one per line or comma-separated)
            </label>
            <button
              type="button"
              onClick={onBrowseFolders}
              className="text-xs font-semibold text-cyan-300 hover:text-cyan-200"
            >
              + Browse Folders
            </button>
          </div>
          <textarea
            rows={2}
            value={customPathsText}
            onChange={(e) => onCustomPathsChange(e.target.value)}
            placeholder="C:\Users\YourName\Documents\Projects"
            className="w-full rounded-xl border border-white/10 bg-[#090D16]/90 px-3.5 py-2.5 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-400/50 focus:outline-none"
          />
        </div>

        {/* Progress Ring & Live File Ticker */}
        {(scanRunning || scanProgress) && (
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            className="mt-5 flex items-center gap-4 rounded-2xl border border-cyan-400/30 bg-[#090D16]/90 p-4"
          >
            <ScanProgressRing percent={progressPercent} active={scanRunning} />
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-cyan-200">
                  {(scanProgress?.mode || "scan").toUpperCase()} Scan &bull; {scannedCount} files
                  checked
                </span>
                <span className="font-semibold text-amber-300">
                  {scanProgress?.threats_detected || 0} threat(s) found
                </span>
              </div>
              <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-cyan-400 via-sky-400 to-emerald-400 transition-all duration-300"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>
              <div className="mt-2 truncate font-mono text-[11px] text-slate-400">
                {scanProgress?.current_file || "Preparing scanner..."}
              </div>
            </div>
          </motion.div>
        )}
      </div>

      {/* Pending Protected Threats */}
      <div className="bento-card p-6">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">
            Paused Threats &amp; Instant Actions ({pendingThreats.length})
          </h3>
          {pendingThreats.length > 0 && (
            <span className="rounded-full border border-rose-400/30 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-200">
              Review Needed
            </span>
          )}
        </div>

        {pendingThreats.length === 0 ? (
          <AllClearIllustration
            title="Zero Pending Threats"
            subtitle="All scanned folders are clean. Any paused large or protected files appear here for your decision."
          />
        ) : (
          <div className="space-y-3">
            {pendingThreats.map((item) => (
              <div
                key={item.full_path}
                className="glass-card flex flex-col justify-between gap-4 border-rose-400/20 p-4 hover:border-rose-400/40 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <FileWarning className="h-4 w-4 text-rose-400" />
                    <span className="font-semibold text-white">{item.file_name}</span>
                    <span className="rounded-full border border-cyan-400/30 bg-cyan-500/15 px-2 py-0.5 text-[11px] font-semibold text-cyan-200">
                      {item.exact_size}
                    </span>
                    <span className="rounded-md border border-rose-400/30 bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-200">
                      {item.threat_label}
                    </span>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
                    {item.full_path}
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {item.can_disinfect && (
                    <button
                      type="button"
                      title="Removes malicious code while keeping your file safe"
                      onClick={() => onThreatAction(item.full_path, "disinfect")}
                      className="inline-flex items-center gap-1 rounded-xl border border-emerald-400/30 bg-emerald-500/20 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/30"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Clean Virus Only
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onThreatAction(item.full_path, "delete")}
                    className="inline-flex items-center gap-1 rounded-xl border border-rose-400/30 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/30"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </button>
                  <button
                    type="button"
                    onClick={() => onReviewThreat(item)}
                    className="rounded-xl border border-white/15 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-white/[0.08]"
                  >
                    Inspect
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
