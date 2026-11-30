import React from "react";

/**
 * Compact SafeMate AI Glowing Shield Emblem for the top title bar and sidebar.
 */
export function SafeMateLogo({ className = "h-8 w-8" }) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="SafeMate AI Shield Emblem"
    >
      <defs>
        <linearGradient id="smLogoGrad" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#06B6D4" />
          <stop offset="52%" stopColor="#3B82F6" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
        <filter id="smLogoGlow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
      </defs>
      <path
        d="M32 5L11 13.5V29.5C11 43.2 19.9 55.2 32 59C44.1 55.2 53 43.2 53 29.5V13.5L32 5Z"
        fill="url(#smLogoGrad)"
        fillOpacity="0.22"
        stroke="url(#smLogoGrad)"
        strokeWidth="2.5"
        filter="url(#smLogoGlow)"
      />
      <path
        d="M32 11.5L16.5 17.8V29.4C16.5 39.8 23.1 49.1 32 52.3C40.9 49.1 47.5 39.8 47.5 29.4V17.8L32 11.5Z"
        fill="#090D16"
        fillOpacity="0.9"
        stroke="white"
        strokeOpacity="0.14"
        strokeWidth="1"
      />
      <path
        d="M23.5 31.5L29.5 37.5L41 24.5"
        stroke="#34D399"
        strokeWidth="3.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="44" cy="19" r="2.2" fill="#67E8F9" />
    </svg>
  );
}

/**
 * 3D-Style Glowing Core Shield Reactor that adapts dynamically to system state:
 * "protected" (Emerald Teal), "scanning" (Electric Cyan), "installer" (Amber Gold), "threat" (Crimson Coral).
 */
export function CoreShieldReactor({ status = "protected", score = 100, className = "h-44 w-44" }) {
  const palette = {
    protected: {
      primary: "#10B981",
      secondary: "#06B6D4",
      core: "#34D399",
      haloClass: "animate-pulse-halo",
      ringClass: "animate-spin-slow",
    },
    scanning: {
      primary: "#06B6D4",
      secondary: "#38BDF8",
      core: "#67E8F9",
      haloClass: "animate-pulse-halo-fast",
      ringClass: "animate-spin-fast",
    },
    installer: {
      primary: "#F59E0B",
      secondary: "#06B6D4",
      core: "#FBBF24",
      haloClass: "animate-pulse-halo",
      ringClass: "animate-spin-slow",
    },
    threat: {
      primary: "#F43F5E",
      secondary: "#FB7185",
      core: "#FDA4AF",
      haloClass: "animate-pulse-halo-fast",
      ringClass: "animate-spin-fast",
    },
  }[status] || {
    primary: "#10B981",
    secondary: "#06B6D4",
    core: "#34D399",
    haloClass: "animate-pulse-halo",
    ringClass: "animate-spin-slow",
  };

  return (
    <div className={`relative flex items-center justify-center ${className}`}>
      <svg
        viewBox="0 0 220 220"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="h-full w-full"
        aria-label="SafeMate Core Shield Reactor"
      >
        <defs>
          <radialGradient id="reactorAura" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={palette.primary} stopOpacity="0.34" />
            <stop offset="60%" stopColor={palette.secondary} stopOpacity="0.1" />
            <stop offset="100%" stopColor={palette.primary} stopOpacity="0" />
          </radialGradient>
          <linearGradient id="reactorShieldFace" x1="70" y1="48" x2="150" y2="172" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={palette.secondary} stopOpacity="0.32" />
            <stop offset="50%" stopColor="#111827" stopOpacity="0.94" />
            <stop offset="100%" stopColor={palette.primary} stopOpacity="0.36" />
          </linearGradient>
          <linearGradient id="reactorStroke" x1="66" y1="48" x2="154" y2="172" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={palette.core} />
            <stop offset="100%" stopColor={palette.secondary} />
          </linearGradient>
          <filter id="reactorGlow" x="-25%" y="-25%" width="150%" height="150%">
            <feGaussianBlur stdDeviation="5" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>

        {/* Outer Ambient Halo */}
        <circle cx="110" cy="110" r="98" fill="url(#reactorAura)" className={palette.haloClass} />

        {/* Orbital Energy Rings */}
        <g className={palette.ringClass}>
          <circle
            cx="110"
            cy="110"
            r="88"
            stroke={palette.primary}
            strokeOpacity="0.32"
            strokeWidth="1.5"
            strokeDasharray="18 10 6 10"
          />
          <circle cx="110" cy="22" r="3.5" fill={palette.core} />
          <circle cx="198" cy="110" r="2.5" fill={palette.secondary} />
        </g>

        <g className="animate-spin-reverse">
          <circle
            cx="110"
            cy="110"
            r="74"
            stroke={palette.secondary}
            strokeOpacity="0.28"
            strokeWidth="1.2"
            strokeDasharray="8 8"
          />
        </g>

        {/* 3D Layered Shield Core */}
        <path
          d="M110 46L65 64V104C65 136.5 84.3 163.7 110 174C135.7 163.7 155 136.5 155 104V64L110 46Z"
          fill="url(#reactorShieldFace)"
          stroke="url(#reactorStroke)"
          strokeWidth="2.8"
          filter="url(#reactorGlow)"
        />
        <path
          d="M110 56L74 70.5V103.5C74 130.2 89.4 152.8 110 161.8C130.6 152.8 146 130.2 146 103.5V70.5L110 56Z"
          fill="#090D16"
          fillOpacity="0.72"
          stroke="white"
          strokeOpacity="0.14"
        />

        {/* Score Readout Inside Shield */}
        <text
          x="110"
          y="112"
          textAnchor="middle"
          fill="#FFFFFF"
          fontSize="30"
          fontWeight="800"
          fontFamily="Inter, Segoe UI, sans-serif"
        >
          {score}
        </text>
        <text
          x="110"
          y="130"
          textAnchor="middle"
          fill={palette.core}
          fontSize="10"
          fontWeight="700"
          letterSpacing="1.6"
          fontFamily="Inter, Segoe UI, sans-serif"
        >
          / 100
        </text>
      </svg>
    </div>
  );
}

/**
 * Animated Sonar Radar Visual for Smart Scanner view.
 */
export function AnimatedRadarGraphic({ active = false, threats = 0, className = "h-28 w-28" }) {
  const accent = threats > 0 ? "#F43F5E" : active ? "#06B6D4" : "#10B981";
  return (
    <svg
      viewBox="0 0 120 120"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="Sonar Radar Graphic"
    >
      <defs>
        <radialGradient id="sonarBg" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={accent} stopOpacity="0.4" />
          <stop offset="100%" stopColor={accent} stopOpacity="0" />
        </radialGradient>
        <linearGradient id="sonarBeam" x1="60" y1="60" x2="106" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor={accent} stopOpacity="0.1" />
          <stop offset="100%" stopColor={accent} stopOpacity="0.95" />
        </linearGradient>
      </defs>

      <circle
        cx="60"
        cy="60"
        r="52"
        fill="url(#sonarBg)"
        stroke={accent}
        strokeOpacity="0.3"
        strokeWidth="1.5"
        className={active ? "animate-pulse-halo-fast" : ""}
      />
      <circle cx="60" cy="60" r="37" stroke={accent} strokeOpacity="0.22" strokeDasharray="4 4" />
      <circle cx="60" cy="60" r="22" stroke={accent} strokeOpacity="0.32" />
      <line x1="60" y1="8" x2="60" y2="112" stroke="white" strokeOpacity="0.08" />
      <line x1="8" y1="60" x2="112" y2="60" stroke="white" strokeOpacity="0.08" />

      <g className={active ? "animate-spin-fast" : "animate-spin-slow"}>
        <path d="M60 60 L60 8 A52 52 0 0 1 105 34 Z" fill={accent} fillOpacity="0.2" />
        <line
          x1="60"
          y1="60"
          x2="105"
          y2="34"
          stroke="url(#sonarBeam)"
          strokeWidth="2.5"
          strokeLinecap="round"
        />
      </g>

      <circle cx="60" cy="60" r="5" fill={accent} />
      <circle
        cx="84"
        cy="42"
        r="3.2"
        fill={threats > 0 ? "#F43F5E" : "#34D399"}
        fillOpacity={active || threats > 0 ? "0.95" : "0.45"}
      />
    </svg>
  );
}

/**
 * Custom SafeMate AI Holographic Avatar for AI Chat and Decision Popups.
 */
export function SafeMateAvatar({ className = "h-12 w-12", alertTone = "cyan" }) {
  const ring =
    alertTone === "crimson"
      ? "#F43F5E"
      : alertTone === "amber"
      ? "#F59E0B"
      : alertTone === "emerald"
      ? "#10B981"
      : "#06B6D4";

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="SafeMate AI Holographic Avatar"
    >
      <defs>
        <radialGradient id="holoAura" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={ring} stopOpacity="0.35" />
          <stop offset="100%" stopColor={ring} stopOpacity="0" />
        </radialGradient>
        <linearGradient id="holoVisor" x1="14" y1="16" x2="50" y2="48" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1E293B" />
          <stop offset="100%" stopColor="#090D16" />
        </linearGradient>
      </defs>

      <circle cx="32" cy="32" r="30" fill="url(#holoAura)" stroke={ring} strokeOpacity="0.45" strokeWidth="1.4" />
      <line x1="32" y1="9" x2="32" y2="16" stroke={ring} strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="32" cy="8" r="2.6" fill="#10B981" />
      <rect x="14" y="16" width="36" height="31" rx="12" fill="url(#holoVisor)" stroke={ring} strokeWidth="2" />
      <rect x="19" y="23" width="26" height="13" rx="6.5" fill="#050811" stroke="white" strokeOpacity="0.14" />
      <circle cx="26.5" cy="29.5" r="2.7" fill="#06B6D4" />
      <circle cx="37.5" cy="29.5" r="2.7" fill="#10B981" />
      <path d="M27 40.5C29.5 42.6 34.5 42.6 37 40.5" stroke="#67E8F9" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/**
 * Visual Hardware Illustration for USB Drive Auto-Scan card.
 */
export function UsbHardwareIllustration({ className = "h-14 w-14" }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" className={className}>
      <defs>
        <linearGradient id="usbBody" x1="16" y1="18" x2="48" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#10B981" stopOpacity="0.32" />
          <stop offset="100%" stopColor="#06B6D4" stopOpacity="0.18" />
        </linearGradient>
      </defs>
      <rect x="23" y="8" width="18" height="12" rx="2" fill="#1E293B" stroke="#34D399" strokeWidth="1.6" />
      <rect x="26.5" y="11" width="3.5" height="5" rx="0.8" fill="#67E8F9" />
      <rect x="34" y="11" width="3.5" height="5" rx="0.8" fill="#67E8F9" />
      <rect x="18" y="20" width="28" height="34" rx="7" fill="url(#usbBody)" stroke="#10B981" strokeWidth="2" />
      <path d="M27 37L31 41L38 33" stroke="#34D399" strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/**
 * Visual Storage Illustration for ZIP Archive Compression card.
 */
export function ZipArchiveIllustration({ className = "h-14 w-14" }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" className={className}>
      <defs>
        <linearGradient id="zipGrad" x1="12" y1="12" x2="52" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#F59E0B" stopOpacity="0.22" />
        </linearGradient>
      </defs>
      <rect x="12" y="12" width="40" height="40" rx="10" fill="url(#zipGrad)" stroke="#06B6D4" strokeWidth="2" />
      <rect x="29" y="12" width="6" height="24" fill="#090D16" stroke="#67E8F9" strokeWidth="1.2" />
      <line x1="29" y1="18" x2="35" y2="18" stroke="#F59E0B" strokeWidth="1.8" />
      <line x1="29" y1="24" x2="35" y2="24" stroke="#F59E0B" strokeWidth="1.8" />
      <line x1="29" y1="30" x2="35" y2="30" stroke="#F59E0B" strokeWidth="1.8" />
      <rect x="27" y="36" width="10" height="8" rx="2.5" fill="#F59E0B" />
    </svg>
  );
}

/**
 * Clean Empty-State & All-Clear Emerald Trophy / Shield Illustration.
 */
export function AllClearIllustration({
  title = "All Clear & Protected",
  subtitle = "No issues require your attention.",
  className = "",
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center rounded-2xl border border-emerald-400/20 bg-emerald-500/[0.04] px-6 py-8 text-center ${className}`}
    >
      <svg
        viewBox="0 0 96 96"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="h-20 w-20"
        aria-label="All Clear Illustration"
      >
        <defs>
          <linearGradient id="allClearGrad2" x1="18" y1="12" x2="78" y2="84" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#10B981" />
            <stop offset="100%" stopColor="#06B6D4" />
          </linearGradient>
        </defs>
        <circle
          cx="48"
          cy="48"
          r="42"
          fill="#10B981"
          fillOpacity="0.1"
          stroke="#10B981"
          strokeOpacity="0.26"
          strokeDasharray="5 4"
        />
        <path
          d="M48 14L23 24V43C23 59.5 33.7 74.2 48 79C62.3 74.2 73 59.5 73 43V24L48 14Z"
          fill="url(#allClearGrad2)"
          fillOpacity="0.22"
          stroke="url(#allClearGrad2)"
          strokeWidth="2.4"
        />
        <path
          d="M36 47.5L44.2 55.5L60.5 38.5"
          stroke="#34D399"
          strokeWidth="4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="72" cy="22" r="3" fill="#67E8F9" />
        <circle cx="22" cy="68" r="2.2" fill="#34D399" />
      </svg>
      <div className="mt-3 text-sm font-semibold text-emerald-300">{title}</div>
      <div className="mt-1 max-w-sm text-xs text-slate-400">{subtitle}</div>
    </div>
  );
}
