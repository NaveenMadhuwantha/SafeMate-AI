import React from "react";
import { motion } from "framer-motion";
import {
  Archive,
  Clock,
  FolderArchive,
  Globe,
  HardDrive,
  Lock,
  PackageCheck,
  RefreshCw,
  Sparkles,
  Trash2,
} from "lucide-react";
import { AllClearIllustration, ZipArchiveIllustration } from "./BrandGraphics.jsx";

function formatBytesSimple(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function getCategoryIcon(id) {
  if (id === "browser_caches") return Globe;
  if (id === "windows_update_cache" || id === "windows_temp") return HardDrive;
  if (id === "dev_caches") return FolderArchive;
  return Clock;
}

export function InstallerManagerView({
  pendingInstallers = [],
  onInstallerAction,
  onReviewInstaller,
}) {
  return (
    <div className="space-y-6">
      <div className="bento-card p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="flex items-center gap-4">
            <ZipArchiveIllustration className="h-14 w-14 shrink-0" />
            <div>
              <h3 className="text-lg font-bold text-white">
                Smart Installer Manager ({pendingInstallers.length})
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                Detects completed .exe, .msi &amp; .iso setup packages left in Downloads and lets
                you ZIP them into SafeMate_Backups or delete them to save space.
              </p>
            </div>
          </div>
          {pendingInstallers.length > 0 && (
            <span className="shrink-0 rounded-full border border-amber-400/30 bg-amber-500/15 px-3 py-1 text-[11px] font-semibold text-amber-200">
              {pendingInstallers.length} Ready to Optimize
            </span>
          )}
        </div>

        <div className="mt-6 space-y-3">
          {pendingInstallers.length === 0 ? (
            <AllClearIllustration
              title="No Leftover Installer Files"
              subtitle="When you finish installing desktop software, SafeMate AI automatically detects the setup file and alerts you here."
            />
          ) : (
            pendingInstallers.map((inst) => (
              <motion.div
                key={inst.full_path}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                className="glass-card flex flex-col justify-between gap-4 border-amber-400/25 p-4 hover:border-amber-400/45 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-amber-400/30 bg-amber-500/15 text-amber-300">
                      <PackageCheck className="h-4 w-4" />
                    </div>
                    <span className="font-semibold text-white">{inst.app_name}</span>
                    <span className="rounded-full border border-cyan-400/30 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-200">
                      {inst.size_formatted}
                    </span>
                  </div>
                  <div className="mt-2 text-xs font-medium text-slate-200">{inst.file_name}</div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                    {inst.full_path}
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onInstallerAction(inst.full_path, "zip")}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-cyan-400"
                  >
                    <Archive className="h-3.5 w-3.5" />
                    Zip &amp; Archive
                  </button>
                  <button
                    type="button"
                    onClick={() => onInstallerAction(inst.full_path, "delete")}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-rose-400/35 bg-rose-500/20 px-4 py-2 text-xs font-bold text-rose-200 transition hover:bg-rose-500/30"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete Setup
                  </button>
                  {onReviewInstaller && (
                    <button
                      type="button"
                      onClick={() => onReviewInstaller(inst)}
                      className="inline-flex items-center gap-1 rounded-xl border border-white/15 px-3 py-2 text-xs font-medium text-slate-300 transition hover:bg-white/[0.08]"
                    >
                      <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
                      AI Advice
                    </button>
                  )}
                </div>
              </motion.div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

export function JunkCleanerView({
  cleanerScanData,
  selectedCategories = [],
  cleanerBusy,
  pendingInstallersCount = 0,
  onToggleCategory,
  onScanCleaner,
  onCleanJunk,
  onOpenInstallers,
}) {
  const folderMap = new Map(
    (cleanerScanData?.folders || []).map((f) => [String(f.path).toLowerCase(), f])
  );
  const totalReclaimable = Math.max(1, cleanerScanData?.reclaimable_bytes || 0);

  return (
    <div className="space-y-6">
      <div className="bento-card p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <h3 className="text-lg font-bold text-white">Junk Cleaner &amp; Cache Optimizer</h3>
            <p className="mt-1 text-xs text-slate-400">
              Select Windows Temp, Browser Cache, or Leftover Setups and safely free up disk space
              while skipping files currently in use.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={cleanerBusy}
              onClick={onScanCleaner}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-400/35 bg-cyan-500/15 px-4 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <RefreshCw className={`h-4 w-4 ${cleanerBusy ? "animate-spin" : ""}`} />
              {cleanerBusy ? "Scanning..." : "Scan Space"}
            </button>
            <motion.button
              whileHover={{ scale: 1.02 }}
              whileTap={{ scale: 0.98 }}
              type="button"
              disabled={cleanerBusy || !cleanerScanData}
              onClick={onCleanJunk}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-glowEmerald transition hover:brightness-110 disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" />
              Clean &amp; Optimize
            </motion.button>
          </div>
        </div>

        {cleanerScanData ? (
          <div className="mt-6 space-y-5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="glass-card border-emerald-400/25 p-4">
                <div className="text-xs text-slate-400">Reclaimable Storage</div>
                <div className="mt-1 text-2xl font-bold text-emerald-400">
                  {cleanerScanData.reclaimable_formatted}
                </div>
              </div>
              <div className="glass-card p-4">
                <div className="text-xs text-slate-400">Safe Files to Clean</div>
                <div className="mt-1 text-2xl font-bold text-white">
                  {cleanerScanData.reclaimable_files}
                </div>
              </div>
              <div className="glass-card border-amber-400/20 p-4">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>In-Use Files (Skipped Safely)</span>
                  <Lock className="h-3.5 w-3.5 text-amber-300" />
                </div>
                <div className="mt-1 text-2xl font-bold text-amber-300">
                  {cleanerScanData.locked_files}
                </div>
              </div>
            </div>

            {cleanerScanData.preset_categories && (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {cleanerScanData.preset_categories.map((cat) => {
                  const checked = selectedCategories.includes(cat.id);
                  const Icon = getCategoryIcon(cat.id);
                  const catBytes = (cat.paths || []).reduce((acc, p) => {
                    const hit = folderMap.get(String(p).toLowerCase());
                    return acc + (hit?.reclaimable_bytes || 0);
                  }, 0);
                  const pct =
                    cleanerScanData.reclaimable_bytes > 0
                      ? Math.min(100, Math.round((catBytes / totalReclaimable) * 100))
                      : 0;

                  return (
                    <label
                      key={cat.id}
                      className={`glass-card flex cursor-pointer flex-col gap-3 p-4 hover:border-cyan-400/35 ${
                        checked ? "border-cyan-400/30 bg-cyan-500/[0.05]" : ""
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-3">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => onToggleCategory(cat.id)}
                            className="mt-1 accent-cyan-400"
                          />
                          <div>
                            <div className="flex items-center gap-2 text-sm font-semibold text-white">
                              <Icon className="h-4 w-4 text-cyan-300" />
                              {cat.name}
                            </div>
                            <div className="mt-0.5 text-xs text-slate-400">{cat.description}</div>
                          </div>
                        </div>
                        <span className="shrink-0 rounded-md bg-white/[0.06] px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                          {formatBytesSimple(catBytes)}
                        </span>
                      </div>

                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all duration-500"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </label>
                  );
                })}

                {onOpenInstallers && (
                  <button
                    type="button"
                    onClick={onOpenInstallers}
                    className="glass-card flex flex-col justify-between gap-3 border-amber-400/25 p-4 text-left hover:border-amber-400/45"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-3">
                        <PackageCheck className="mt-0.5 h-5 w-5 text-amber-300" />
                        <div>
                          <div className="text-sm font-semibold text-white">Leftover Setups</div>
                          <div className="mt-0.5 text-xs text-slate-400">
                            Completed installers ready to compress or remove
                          </div>
                        </div>
                      </div>
                      <span className="rounded-md bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-200">
                        {pendingInstallersCount} ready
                      </span>
                    </div>
                    <div className="text-[11px] font-medium text-amber-300">
                      Review Leftover Setups &rarr;
                    </div>
                  </button>
                )}
              </div>
            )}
          </div>
        ) : (
          <AllClearIllustration
            className="mt-6"
            title="Ready to Scan Temporary & Cache Storage"
            subtitle='Click "Scan Space" to measure Windows Temp, Browser Cache, and Package Caches before clicking "Clean & Optimize".'
          />
        )}
      </div>
    </div>
  );
}
