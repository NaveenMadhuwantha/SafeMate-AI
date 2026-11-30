import React, { useEffect, useRef } from "react";
import { motion } from "framer-motion";
import { Languages, Send, Sparkles } from "lucide-react";
import { SafeMateAvatar } from "./BrandGraphics.jsx";

const QUICK_PROMPTS = [
  "Explain all tabs and functions",
  "How is my PC right now?",
  "Why is my PC slow?",
  "How does Clean Virus Only work?",
  "මේ app එකේ tabs වලින් මොකද වෙන්නේ?",
  "මගේ USB pen drive එක safe ද?",
];

export default function AiChatView({
  messages = [],
  language,
  input,
  busy,
  geminiEnabled = false,
  onLanguageChange,
  onInputChange,
  onSend,
}) {
  const scrollContainerRef = useRef(null);
  const bottomAnchorRef = useRef(null);

  useEffect(() => {
    const container = scrollContainerRef.current;
    if (container) {
      container.scrollTo({
        top: container.scrollHeight,
        behavior: "smooth",
      });
    }
    bottomAnchorRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages, busy]);

  return (
    <div className="bento-card flex h-full min-h-0 flex-1 flex-col p-6">
      <div className="mb-4 flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3.5">
        <div className="flex items-center gap-3">
          <SafeMateAvatar className="h-11 w-11" />
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-base font-bold text-white">SafeMate AI Assistant</h3>
              <span className="inline-flex items-center gap-1 rounded-full border border-cyan-400/30 bg-cyan-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-cyan-200">
                <Sparkles className="h-3 w-3" />
                {geminiEnabled ? "Gemini + Offline" : "Bilingual Ready"}
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              Clear answers in English &amp; සිංහල about security alerts, virus cleaning, and
              storage space
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <Languages className="h-4 w-4 text-slate-400" />
          <select
            value={language}
            onChange={(e) => onLanguageChange(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#090D16] px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-400/50 focus:outline-none"
          >
            <option value="both">English + සිංහල</option>
            <option value="en">English Only</option>
            <option value="si">සිංහල Only</option>
          </select>
        </div>
      </div>

      {/* Quick Prompts */}
      <div className="mb-4 flex shrink-0 flex-wrap gap-2">
        {QUICK_PROMPTS.map((q) => (
          <button
            key={q}
            type="button"
            onClick={() => onInputChange(q)}
            className="rounded-full border border-white/10 bg-white/[0.03] px-3.5 py-1.5 text-[11px] font-medium text-slate-300 transition hover:border-cyan-400/40 hover:bg-cyan-500/10 hover:text-cyan-200"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Auto-Scrolling Messages Area */}
      <div ref={scrollContainerRef} className="min-h-0 flex-1 space-y-3.5 overflow-y-auto pr-2">
        {messages.map((msg, idx) => (
          <motion.div
            key={idx}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.2 }}
            className={`flex items-start gap-2.5 ${
              msg.role === "user" ? "justify-end" : "justify-start"
            }`}
          >
            {msg.role !== "user" && <SafeMateAvatar className="mt-0.5 h-8 w-8 shrink-0" />}
            <div
              className={`max-w-2xl whitespace-pre-line rounded-2xl px-4 py-3 text-sm leading-relaxed ${
                msg.role === "user"
                  ? "border border-cyan-400/35 bg-cyan-500/20 text-cyan-50"
                  : "border border-white/10 bg-[#090D16]/85 text-slate-200"
              }`}
            >
              {msg.reply}
            </div>
          </motion.div>
        ))}

        {busy && (
          <div className="flex items-start gap-2.5 justify-start">
            <SafeMateAvatar className="mt-0.5 h-8 w-8 shrink-0" />
            <div className="rounded-2xl border border-white/10 bg-[#090D16]/85 px-4 py-3 text-xs text-cyan-300">
              Thinking...
            </div>
          </div>
        )}

        <div ref={bottomAnchorRef} />
      </div>

      <form onSubmit={onSend} className="mt-4 flex shrink-0 gap-3">
        <input
          type="text"
          value={input}
          onChange={(e) => onInputChange(e.target.value)}
          placeholder="Ask SafeMate AI in English or සිංහල..."
          className="flex-1 rounded-xl border border-white/10 bg-[#090D16]/90 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-400/50 focus:outline-none"
        />
        <motion.button
          whileHover={{ scale: 1.02 }}
          whileTap={{ scale: 0.98 }}
          type="submit"
          disabled={busy}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-bold text-slate-950 shadow-glowCyan transition hover:bg-cyan-400 disabled:opacity-50"
        >
          <Send className="h-4 w-4" />
          {busy ? "Sending..." : "Send"}
        </motion.button>
      </form>
    </div>
  );
}
