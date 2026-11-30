import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Archive,
  CheckCircle2,
  FileArchive,
  FileCode2,
  FileSpreadsheet,
  FileText,
  FileWarning,
  FolderOpen,
  PackageCheck,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { SafeMateAvatar } from "./BrandGraphics.jsx";

function getFolderPath(fullPath) {
  if (!fullPath) return "Unknown folder";
  const sepIdx = Math.max(fullPath.lastIndexOf("\\"), fullPath.lastIndexOf("/"));
  return sepIdx > 0 ? fullPath.slice(0, sepIdx) : fullPath;
}

function getFileIcon(fileName = "", isThreatMode = true) {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".pdf") || lower.endsWith(".docx") || lower.endsWith(".doc")) {
    return FileText;
  }
  if (lower.endsWith(".zip") || lower.endsWith(".rar") || lower.endsWith(".iso")) {
    return FileArchive;
  }
  if (lower.endsWith(".exe") || lower.endsWith(".msi")) {
    return isThreatMode ? FileCode2 : PackageCheck;
  }
  if (lower.endsWith(".xlsx") || lower.endsWith(".csv")) {
    return FileSpreadsheet;
  }
  return FileWarning;
}

export default function DecisionModal({
  threatAlert,
  installerAlert,
  busy,
  onThreatAction,
  onInstallerAction,
  onExplain,
  onCloseThreat,
  onCloseInstaller,
}) {
  const isThreatMode = Boolean(threatAlert);
  const activeItem = threatAlert || installerAlert;

  const [explanation, setExplanation] = useState(null);
  const [explaining, setExplaining] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setExplanation(null);

    if (!activeItem || !onExplain) return undefined;

    async function fetchExplanation() {
      setExplaining(true);
      try {
        const res = await onExplain(isThreatMode ? "threat" : "installer", activeItem);
        if (!cancelled && res) {
          setExplanation(res);
        }
      } catch {
        // Fallback summary remains visible
      } finally {
        if (!cancelled) setExplaining(false);
      }
    }

    fetchExplanation();
    return () => {
      cancelled = true;
    };
  }, [activeItem, isThreatMode, onExplain]);

  const fileName = activeItem?.file_name || "Unknown file";
  const exactSize =
    activeItem?.exact_size || activeItem?.size_formatted || `${activeItem?.size_mb || 0} MB`;
  const folderPath = getFolderPath(activeItem?.full_path);
  const FileTypeIcon = getFileIcon(fileName, isThreatMode);

  const bannerClasses = isThreatMode
    ? "border-rose-500/35 bg-gradient-to-r from-rose-500/20 via-rose-500/10 to-transparent"
    : "border-amber-500/35 bg-gradient-to-r from-amber-500/20 via-amber-500/10 to-transparent";

  return (
    <AnimatePresence>
      {activeItem && (
        <motion.div
          key={activeItem.full_path || fileName}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#04070F]/80 p-4 backdrop-blur-md"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.92, y: 18 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.94, y: 12 }}
            transition={{ type: "spring", stiffness: 320, damping: 26 }}
            className={`bento-card w-full max-w-2xl overflow-hidden ${
              isThreatMode ? "border-rose-500/45" : "border-amber-500/45"
            }`}
          >
            {/* Color-Coded Header Banner */}
            <div className={`flex items-start justify-between gap-4 border-b px-6 py-4 ${bannerClasses}`}>
              <div className="flex items-center gap-3.5">
                <div
                  className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border ${
                    isThreatMode
                      ? "border-rose-400/40 bg-rose-500/20 text-rose-300"
                      : "border-amber-400/40 bg-amber-500/20 text-amber-300"
                  }`}
                >
                  {isThreatMode ? (
                    <ShieldAlert className="h-6 w-6" />
                  ) : (
                    <PackageCheck className="h-6 w-6" />
                  )}
                </div>
                <div>
                  <span
                    className={`inline-flex rounded-full border px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
                      isThreatMode
                        ? "border-rose-400/30 bg-rose-500/25 text-rose-200"
                        : "border-amber-400/30 bg-amber-500/25 text-amber-200"
                    }`}
                  >
                    {isThreatMode ? "Protected File Threat Alert" : "Completed Software Setup"}
                  </span>
                  <h3 className="mt-1 text-lg font-bold text-white">
                    {isThreatMode
                      ? "SafeMate AI Paused Deletion"
                      : `${activeItem.app_name || "Application"} Setup Complete`}
                  </h3>
                </div>
              </div>
              <button
                type="button"
                onClick={isThreatMode ? onCloseThreat : onCloseInstaller}
                className="rounded-lg p-1.5 text-slate-400 transition hover:bg-white/10 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="space-y-5 p-6">
              {/* Visual File Inspection Card */}
              <div className="flex flex-col gap-4 rounded-2xl border border-white/10 bg-[#090D16]/85 p-4 sm:flex-row sm:items-center">
                <div
                  className={`flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border ${
                    isThreatMode
                      ? "border-rose-400/30 bg-rose-500/10 text-rose-300"
                      : "border-amber-400/30 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  <FileTypeIcon className="h-8 w-8" />
                </div>

                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-sm font-bold text-white">{fileName}</span>
                    <span className="rounded-full border border-cyan-400/35 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-200">
                      {exactSize}
                    </span>
                    {isThreatMode && activeItem.threat_label && (
                      <span className="rounded-full border border-rose-400/35 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-200">
                        {activeItem.threat_label}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 text-xs text-slate-400">
                    <FolderOpen className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                    <span className="truncate font-mono text-[11px] text-slate-300">
                      {folderPath}
                    </span>
                  </div>

                  {isThreatMode ? (
                    <div className="text-[11px] text-slate-400">
                      Safe Cleaning:{" "}
                      <span
                        className={
                          activeItem.can_disinfect
                            ? "font-semibold text-emerald-300"
                            : "font-semibold text-slate-300"
                        }
                      >
                        {activeItem.can_disinfect
                          ? "Available — removes only the virus and keeps your file safe"
                          : "Not available for this file type"}
                      </span>
                    </div>
                  ) : (
                    <div className="text-[11px] text-emerald-300">
                      Verified Installer — safe to archive or remove
                    </div>
                  )}
                </div>
              </div>

              {/* SafeMate AI Holographic Avatar Advice Bubble */}
              <div className="flex items-start gap-3.5">
                <SafeMateAvatar
                  className="h-12 w-12 shrink-0"
                  alertTone={isThreatMode ? "crimson" : "amber"}
                />
                <div className="flex-1 rounded-2xl rounded-tl-sm border border-cyan-400/30 bg-cyan-500/[0.08] p-4">
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-200">
                      <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
                      SafeMate AI Advice (English &amp; සිංහල)
                    </span>
                    {explaining && (
                      <span className="text-[11px] text-cyan-300">Analyzing...</span>
                    )}
                  </div>
                  <p className="whitespace-pre-line text-xs leading-relaxed text-slate-200">
                    {explanation?.reply ||
                      activeItem.message ||
                      (isThreatMode
                        ? `SafeMate AI paused action on "${fileName}" (${exactSize}). Choose "Clean Virus Only" to remove the virus part and keep your file safe.`
                        : `You just installed ${activeItem.app_name}. The setup file (${fileName}, ${exactSize}) is no longer needed and can be archived or deleted to save space.`)}
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex flex-wrap items-center justify-end gap-3 border-t border-white/10 pt-4">
                {isThreatMode ? (
                  <>
                    {activeItem.can_disinfect && (
                      <div className="flex flex-col items-end">
                        <motion.button
                          whileHover={{ scale: 1.02 }}
                          whileTap={{ scale: 0.98 }}
                          type="button"
                          disabled={busy}
                          title="Removes malicious code while keeping your file safe"
                          onClick={() => onThreatAction(activeItem.full_path, "disinfect")}
                          className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-glowEmerald transition hover:bg-emerald-400 disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-4 w-4" />
                          Clean Virus Only
                        </motion.button>
                        <span className="mt-1 text-[10px] text-emerald-300/85">
                          Removes malicious code while keeping your file safe
                        </span>
                      </div>
                    )}
                    <motion.button
                      whileHover={{ scale: 1.02 }}
                      whileTap={{ scale: 0.98 }}
                      type="button"
                      disabled={busy}
                      onClick={() => onThreatAction(activeItem.full_path, "delete")}
                      className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-5 py-2.5 text-xs font-bold text-white transition hover:bg-rose-400 disabled:opacity-50"
                    >
                      <Trash2 className="h-4 w-4" />
                      Delete Permanently
                    </motion.button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onThreatAction(activeItem.full_path, "ignore")}
                      className="rounded-xl border border-white/15 bg-white/[0.03] px-4 py-2.5 text-xs font-semibold text-slate-300 transition hover:bg-white/[0.08] disabled:opacity-50"
                    >
                      Ignore
                    </button>
                  </>
                ) : (
                  <>
                    <motion.button
                      whileHover={{ scale: 1.02 }}
                      whileTap={{ scale: 0.98 }}
                      type="button"
                      disabled={busy}
                      onClick={() => onInstallerAction(activeItem.full_path, "zip")}
                      className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-glowCyan transition hover:bg-cyan-400 disabled:opacity-50"
                    >
                      <Archive className="h-4 w-4" />
                      Zip &amp; Archive Setup
                    </motion.button>
                    <motion.button
                      whileHover={{ scale: 1.02 }}
                      whileTap={{ scale: 0.98 }}
                      type="button"
                      disabled={busy}
                      onClick={() => onInstallerAction(activeItem.full_path, "delete")}
                      className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-amber-500 to-rose-500 px-5 py-2.5 text-xs font-bold text-white transition hover:brightness-110 disabled:opacity-50"
                    >
                      <Trash2 className="h-4 w-4" />
                      Delete Setup File
                    </motion.button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onInstallerAction(activeItem.full_path, "keep")}
                      className="rounded-xl border border-white/15 bg-white/[0.03] px-4 py-2.5 text-xs font-semibold text-slate-300 transition hover:bg-white/[0.08] disabled:opacity-50"
                    >
                      Keep Setup
                    </button>
                  </>
                )}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
