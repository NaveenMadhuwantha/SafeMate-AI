import React from "react";
import { Activity, Download, PackageCheck, ShieldCheck, Usb } from "lucide-react";
import {
  AllClearIllustration,
  UsbHardwareIllustration,
  ZipArchiveIllustration,
} from "./BrandGraphics.jsx";

function ShieldToggleCard({
  checked,
  onChange,
  label,
  description,
  icon: Icon,
  illustration,
  accent = "cyan",
}) {
  const activeBg =
    accent === "emerald"
      ? "bg-emerald-500"
      : accent === "amber"
      ? "bg-amber-500"
      : "bg-cyan-500";
  const badgeClasses = checked
    ? "border-emerald-400/30 bg-emerald-500/15 text-emerald-300"
    : "border-slate-600/40 bg-slate-800/70 text-slate-400";

  return (
    <div className="glass-card flex items-center justify-between gap-4 p-4 hover:border-white/20">
      <div className="flex items-center gap-3.5">
        {illustration ? (
          illustration
        ) : (
          <div
            className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-white/10 ${
              checked ? "bg-cyan-500/15 text-cyan-300" : "bg-slate-800/70 text-slate-400"
            }`}
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
        <div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold text-slate-100">{label}</span>
            <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${badgeClasses}`}>
              {checked ? "ON" : "OFF"}
            </span>
          </div>
          <div className="mt-0.5 text-xs text-slate-400">{description}</div>
        </div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
          checked ? activeBg : "bg-slate-700"
        }`}
      >
        <span
          className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
            checked ? "translate-x-6" : "translate-x-1"
          }`}
        />
      </button>
    </div>
  );
}

export default function ShieldsView({
  downloadShieldEnabled,
  usbShieldEnabled,
  installerMonitorEnabled,
  onToggleDownloadShield,
  onToggleUsbShield,
  onToggleInstallerMonitor,
  recentLogs = [],
}) {
  return (
    <div className="space-y-6">
      <div className="bento-card space-y-4 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-lg font-bold text-white">Real-Time Protection Shields</h3>
            <p className="mt-1 text-xs text-slate-400">
              Automatic background protection for browser downloads, USB drives, and newly installed
              apps.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-3 py-1 text-[11px] font-semibold text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            Real-Time Guard Active
          </span>
        </div>

        <ShieldToggleCard
          checked={downloadShieldEnabled}
          onChange={onToggleDownloadShield}
          label="Real-Time Download Guard"
          description="Checks finished downloads automatically and removes infected files inside .zip folders."
          icon={Download}
        />

        <ShieldToggleCard
          checked={usbShieldEnabled}
          onChange={onToggleUsbShield}
          label="USB Auto-Shield"
          description="Detects newly plugged-in USB pen drives and scans them immediately."
          icon={Usb}
          illustration={<UsbHardwareIllustration className="h-12 w-12 shrink-0" />}
          accent="emerald"
        />

        <ShieldToggleCard
          checked={installerMonitorEnabled}
          onChange={onToggleInstallerMonitor}
          label="Smart Installer Watch"
          description="Watches for finished app installs so you can ZIP or remove leftover setup files."
          icon={PackageCheck}
          illustration={<ZipArchiveIllustration className="h-12 w-12 shrink-0" />}
          accent="amber"
        />
      </div>

      {/* Live Feed */}
      <div className="bento-card p-6">
        <h3 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
          <Activity className="h-4 w-4 text-cyan-300" />
          Live Downloads &amp; USB Protection Feed
        </h3>
        {recentLogs.length === 0 ? (
          <AllClearIllustration
            title="Shields Listening Quietly"
            subtitle="Completed browser downloads, cleaned ZIP archives, and USB drive scans appear here in real time."
          />
        ) : (
          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {recentLogs.map((entry, idx) => (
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
    </div>
  );
}
