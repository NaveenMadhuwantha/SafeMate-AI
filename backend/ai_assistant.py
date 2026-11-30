"""Bilingual (English & Sinhala) AI security and storage assistant for SafeMate AI."""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

try:
    from google import genai

    _HAS_GENAI = True
except ImportError:
    genai = None  # type: ignore[assignment]
    _HAS_GENAI = False

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = os.environ.get("SAFEMATE_GEMINI_MODEL", "gemini-2.5-flash")

_APP_KNOWLEDGE = """
SafeMate AI Tabs & Features:
1. Dashboard: Shows System Health Score (0-100), Storage Reclaimed, Real-Time Download Guard toggle, USB Auto-Shield toggle, Smart Installer Watch count, a one-click "Smart Scan" button, and Live Protection & Cleanup Log.
2. Smart Scanner: Lets you run Quick Scan (Downloads, Desktop, Startup), Deep System Scan (all local drives), Custom Folder Scan, or Sandbox Test. Small threats (< 5 MB) are auto-quarantined. Large files (>= 5 MB) or important files (.exe, .zip, .rar, .iso, .docx, .pdf) pause and ask you to choose "Clean Virus Only" (removes only the harmful code and keeps your file safe), "Delete Permanently", or "Ignore".
3. Real-Time Shields: Always-on background guards. Monitors Windows Downloads (ignoring incomplete .crdownload/.tmp files, sanitizing infected files inside .zip archives while keeping the safe zip), automatically scans newly plugged-in USB pen drives, and watches for newly installed apps.
4. Installer Manager: Detects leftover .exe/.msi/.iso setup files after you finish installing an app (ignoring standalone portable apps) and lets you "Zip & Archive Setup" into SafeMate_Backups or "Delete Setup File" to reclaim space.
5. Junk Cleaner: Scans Windows Temp, User Temp, Windows Update Cache, Browser Caches, and Package Caches while safely skipping files currently in use (locked), then cleans them in one click with "Clean & Optimize".
6. SafeMate AI Chat & Safe Sandbox Test: Bilingual assistant in English, Sinhala, and Singlish; "Safe Sandbox Test" in the top bar creates safe dummy test files in SafeMate_Sandbox so you can safely test threat and installer popups without touching real system files.
""".strip()


def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
    return any(kw in text for kw in keywords)


def _contains_word(text: str, words: tuple[str, ...]) -> bool:
    tokens = set(re.findall(r"[a-z0-9\u0D80-\u0DFF]+", text.lower()))
    return bool(tokens & set(words))


class SafeMateAIAssistant:
    """Provides friendly English & Sinhala explanations via Gemini API with smart offline fallback."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = DEFAULT_GEMINI_MODEL,
    ) -> None:
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        self.model = model
        self._client = None
        if _HAS_GENAI and self.api_key:
            try:
                self._client = genai.Client(api_key=self.api_key)
            except Exception as exc:
                logger.warning("Failed to initialize Gemini client; using offline fallback: %s", exc)
                self._client = None

    @property
    def gemini_enabled(self) -> bool:
        return self._client is not None

    def explain_threat(self, threat: dict[str, Any], language: str = "both") -> dict[str, Any]:
        """Explain a detected file threat in simple, friendly English and Sinhala."""
        file_name = str(threat.get("file_name", "Unknown file"))
        exact_size = str(threat.get("exact_size") or f"{threat.get('size_mb', 0)} MB")
        full_path = str(threat.get("full_path", "Unknown path"))
        threat_label = str(threat.get("threat_label", "Suspicious Threat"))
        can_disinfect = bool(threat.get("can_disinfect", False))
        disinfection_status = str(
            threat.get("disinfection_status")
            or (
                "Available — SafeMate can remove only the virus and keep your file safe"
                if can_disinfect
                else "Not available for this file type"
            )
        )

        fallback = self._offline_threat_explanation(
            file_name=file_name,
            exact_size=exact_size,
            full_path=full_path,
            threat_label=threat_label,
            can_disinfect=can_disinfect,
            disinfection_status=disinfection_status,
        )

        if self._client is not None:
            prompt = (
                "You are SafeMate AI, a warm, friendly Windows security and storage companion.\n"
                "Explain the detected file threat calmly and clearly for a regular user.\n"
                'Return valid JSON ONLY with keys "english" and "sinhala".\n'
                "Keep each explanation to 2-4 friendly sentences mentioning the file name, size, "
                "why it was paused, and whether 'Clean Virus Only' can save their file.\n\n"
                f"File Name: {file_name}\n"
                f"Size: {exact_size}\n"
                f"Path: {full_path}\n"
                f"Threat Label: {threat_label}\n"
                f"Can Clean Virus Only: {can_disinfect}\n"
                f"Status: {disinfection_status}\n"
            )
            ai_data = self._call_gemini_json(prompt)
            if ai_data:
                return self._format_bilingual_result(
                    english=ai_data.get("english", fallback["english"]),
                    sinhala=ai_data.get("sinhala", fallback["sinhala"]),
                    language=language,
                    source="gemini",
                )

        return self._format_bilingual_result(
            english=fallback["english"],
            sinhala=fallback["sinhala"],
            language=language,
            source="offline_fallback",
        )

    def explain_installation(
        self,
        installer_info: dict[str, Any],
        language: str = "both",
    ) -> dict[str, Any]:
        """Explain a completed software installation and setup-file cleanup options in EN & SI."""
        app_name = str(installer_info.get("app_name", "the application"))
        file_name = str(installer_info.get("file_name", "setup file"))
        size_formatted = str(
            installer_info.get("size_formatted")
            or installer_info.get("exact_size")
            or "unknown size"
        )
        full_path = str(installer_info.get("full_path", ""))

        fallback = self._offline_installation_explanation(
            app_name=app_name,
            file_name=file_name,
            size_formatted=size_formatted,
            full_path=full_path,
        )

        if self._client is not None:
            prompt = (
                "You are SafeMate AI, a warm, friendly Windows storage helper.\n"
                "The user just finished installing an app and still has the setup file on disk.\n"
                "Explain clearly that the app is already installed so the setup file isn't needed anymore, "
                "and explain their choices: Zip & Archive Setup into SafeMate_Backups or Delete Setup File.\n"
                'Return valid JSON ONLY with keys "english" and "sinhala".\n\n'
                f"App Name: {app_name}\n"
                f"Installer File: {file_name}\n"
                f"Installer Size: {size_formatted}\n"
                f"Path: {full_path}\n"
            )
            ai_data = self._call_gemini_json(prompt)
            if ai_data:
                return self._format_bilingual_result(
                    english=ai_data.get("english", fallback["english"]),
                    sinhala=ai_data.get("sinhala", fallback["sinhala"]),
                    language=language,
                    source="gemini",
                )

        return self._format_bilingual_result(
            english=fallback["english"],
            sinhala=fallback["sinhala"],
            language=language,
            source="offline_fallback",
        )

    def chat(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        language: str = "both",
        history: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Respond conversationally to user questions in English, Sinhala, or Singlish."""
        clean_msg = message.strip()
        if not clean_msg:
            return self._format_bilingual_result(
                english="Hey there! Ask me anything about SafeMate AI, your files, or freeing up space.",
                sinhala="ආයුබෝවන්! SafeMate AI ගැන හෝ ඔබේ පරිගණකයේ ආරක්ෂාව සහ ඉඩ ගැන ඕනෑම දෙයක් මගෙන් අහන්න.",
                language=language,
                source="offline_fallback",
            )

        if self._client is not None:
            ctx_block = json.dumps(context, ensure_ascii=False) if context else "{}"
            history_lines = []
            for item in (history or [])[-6:]:
                role = item.get("role", "user")
                text = str(item.get("reply", "")).strip()
                if text:
                    history_lines.append(f"{role.upper()}: {text[:400]}")
            history_block = "\n".join(history_lines)

            prompt = (
                "You are SafeMate AI, a warm, genuinely friendly, conversational Windows security and "
                "storage companion. Talk like a helpful friend—never robotic.\n"
                "The user may write in English, Sinhala Unicode, or Singlish (Romanized Sinhala like "
                "'mata meke tabs tika pahadili karanna'). Understand all three naturally!\n"
                "Answer the EXACT question the user asked using the SafeMate AI app knowledge and live "
                "system context below.\n"
                'Return valid JSON ONLY with keys "english" and "sinhala".\n\n'
                f"App Knowledge:\n{_APP_KNOWLEDGE}\n\n"
                f"Live System Context: {ctx_block}\n\n"
                f"Recent Chat:\n{history_block or '(new chat)'}\n\n"
                f"User Message: {clean_msg}\n"
            )
            ai_data = self._call_gemini_json(prompt)
            if ai_data:
                return self._format_bilingual_result(
                    english=ai_data.get("english", ""),
                    sinhala=ai_data.get("sinhala", ""),
                    language=language,
                    source="gemini",
                )

        fallback = self._offline_chat_response(clean_msg, context=context)
        return self._format_bilingual_result(
            english=fallback["english"],
            sinhala=fallback["sinhala"],
            language=language,
            source="offline_fallback",
        )

    def _call_gemini_json(self, prompt: str) -> dict[str, str] | None:
        if self._client is None:
            return None
        try:
            response = self._client.models.generate_content(
                model=self.model,
                contents=prompt,
            )
            raw_text = (getattr(response, "text", None) or "").strip()
            if not raw_text:
                return None

            if raw_text.startswith("```"):
                lines = raw_text.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].strip() == "```":
                    lines = lines[:-1]
                raw_text = "\n".join(lines).strip()

            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and ("english" in parsed or "sinhala" in parsed):
                return {
                    "english": str(parsed.get("english", "")).strip(),
                    "sinhala": str(parsed.get("sinhala", "")).strip(),
                }
        except Exception as exc:
            logger.warning("Gemini API call failed; falling back to offline assistant: %s", exc)
        return None

    @staticmethod
    def _format_bilingual_result(
        english: str,
        sinhala: str,
        language: str,
        source: str,
    ) -> dict[str, Any]:
        lang = (language or "both").lower()
        if lang == "en":
            reply = english
        elif lang == "si":
            reply = sinhala
        else:
            reply = f"{english}\n\n{sinhala}".strip()

        return {
            "source": source,
            "language": lang,
            "english": english,
            "sinhala": sinhala,
            "reply": reply,
        }

    @staticmethod
    def _offline_threat_explanation(
        file_name: str,
        exact_size: str,
        full_path: str,
        threat_label: str,
        can_disinfect: bool,
        disinfection_status: str,
    ) -> dict[str, str]:
        if can_disinfect:
            en_action = (
                "Good news: SafeMate AI can remove only the harmful code and keep your original file safe."
            )
            si_action = (
                "සුබ ආරංචියක්: SafeMate AI හට ඔබේ මුල් ගොනුව මකා නොදමා, එහි අඩංගු අහිතකර කොටස "
                "පමණක් ඉවත් කර ගොනුව ආරක්ෂිතව පිරිසිදු කරන්න පුළුවන්."
            )
        else:
            en_action = (
                "This file cannot be cleaned safely without deleting it, so permanent deletion is "
                "recommended unless you trust its source."
            )
            si_action = (
                "මෙම ගොනුවේ අහිතකර කොටස වෙන් කර ඉවත් කළ නොහැකි බැවින්, ඔබ විශ්වාස කරන "
                "මූලාශ්‍රයකින් නොවේ නම් එය ස්ථිරවම මකා දැමීම වඩාත් ආරක්ෂිතයි."
            )

        english = (
            f"SafeMate AI paused action on '{file_name}' ({exact_size}) at '{full_path}' because "
            f"it matched '{threat_label}'. {en_action}"
        )
        sinhala = (
            f"'{full_path}' හි පිහිටි '{file_name}' ({exact_size}) ගොනුව තුළ '{threat_label}' "
            f"අවදානමක් හමුවූ බැවින් SafeMate AI එය තාවකාලිකව නවතා ඇත. {si_action}"
        )
        return {"english": english, "sinhala": sinhala}

    @staticmethod
    def _offline_installation_explanation(
        app_name: str,
        file_name: str,
        size_formatted: str,
        full_path: str,
    ) -> dict[str, str]:
        english = (
            f"You have finished installing {app_name}, so the setup file '{file_name}' "
            f"({size_formatted}) at '{full_path}' is no longer needed. "
            "You can ZIP & archive it into SafeMate_Backups to save space, or delete it permanently."
        )
        sinhala = (
            f"ඔබ {app_name} මෘදුකාංගය සාර්ථකව install කර ඇති බැවින් '{file_name}' ({size_formatted}) "
            "setup ගොනුව තවදුරටත් අවශ්‍ය නැහැ. ඉඩ ඉතිරි කරගන්න එය SafeMate_Backups වෙත ZIP කර "
            "තබාගන්න හෝ ස්ථිරවම මකා දමන්න පුළුවන්."
        )
        return {"english": english, "sinhala": sinhala}

    @staticmethod
    def _offline_chat_response(message: str, context: dict[str, Any] | None = None) -> dict[str, str]:
        text = message.lower().strip()
        ctx = context or {}
        score = ctx.get("health_score", 100)
        saved = ctx.get("storage_saved_formatted", "0 B")
        pending_threats = int(ctx.get("pending_threats_count", 0) or 0)
        pending_installers = int(ctx.get("pending_installers_count", 0) or 0)

        # 1. Greetings / friendly small talk / identity (English + Singlish + Sinhala)
        if _contains_word(
            text,
            ("hi", "hello", "hey", "ayubowan", "kohomada", "kohomd", "khm", "mk", "morning", "evening"),
        ) and len(text.split()) <= 5:
            return {
                "english": (
                    f"Hey! I'm doing great and keeping an eye on your PC (Health Score: {score}/100). "
                    "What would you like help with today—explaining the tabs, scanning files, or freeing up space?"
                ),
                "sinhala": (
                    f"හලෝ! මම හොඳින් ඉන්නවා, ඔබේ පරිගණකයත් ආරක්ෂිතව බලාගෙන ඉන්නවා (Score: {score}/100). "
                    "අද මම ඔබට කොහොමද උදව් කරන්න ඕනේ? Tabs ගැන දැනගන්නද, Scan එකක් දාන්නද, නැත්නම් ඉඩ වැඩි කරගන්නද?"
                ),
            }

        if _contains_any(text, ("thank", "thx", "sthuthi", "stuti", "bohoma", "ela", "supiri")):
            return {
                "english": "You're very welcome! Anytime you need a hand with your files or PC safety, just ask me.",
                "sinhala": "ඔබටත් බොහොම ස්තූතියි! ඔබේ පරිගණකය හෝ ගොනු ගැන ඕනෑම වෙලාවක මගෙන් අහන්න.",
            }

        if _contains_any(text, ("who are you", "what are you", "kawda oya", "oyaa kawda", "oya kawda", "your name")):
            return {
                "english": (
                    "I'm SafeMate AI—your friendly PC security and cleanup buddy! I explain risky files "
                    "without scary jargon, help clean junk safely, and answer your questions in English and සිංහල."
                ),
                "sinhala": (
                    "මම SafeMate AI—ඔබේ පරිගණකයේ ආරක්ෂාව සහ ඉඩ ඉතිරි කිරීම බලාගන්නා මිතුරා! "
                    "අමාරු වචන නැතිව සරලව ගොනු ගැන පැහැදිලි කරලා උදව් කරනවා."
                ),
            }

        # 2. Tab-by-tab / app functions guide (English + Singlish + Sinhala)
        asking_about_tabs = _contains_any(
            text,
            (
                "tab",
                "function",
                "feature",
                "pahadili",
                "explain",
                "wena wenama",
                "monawada",
                "monawd",
                "mokkd",
                "mokakda",
                "wada karanne",
                "how does this work",
                "how to use",
                "menu",
                "sidebar",
                "වැඩ",
                "පැහැදිලි",
            ),
        )

        # Specific single-tab questions
        if asking_about_tabs and not _contains_any(text, ("wena wenama", "every tab", "all tab", "each tab", "tabs", "functions")):
            if "dashboard" in text:
                return {
                    "english": (
                        "The Dashboard is your home screen! It shows your live System Health Score, how much "
                        "storage you've saved, quick ON/OFF switches for Download Guard and USB Shield, a one-click "
                        "Smart Scan button, and your Live Activity Log."
                    ),
                    "sinhala": (
                        "Dashboard එක තමයි ප්‍රධාන තිරය. එතැන ඔබේ PC Health Score එක, ඉතිරි කළ ඉඩ ප්‍රමාණය, "
                        "Download සහ USB ආරක්ෂාව ON/OFF කිරීම, Smart Scan බොත්තම සහ අලුත්ම ක්‍රියාකාරකම් බලාගන්න පුළුවන්."
                    ),
                }
            if _contains_any(text, ("sandbox", "test mode")):
                return {
                    "english": (
                        "Safe Sandbox Test creates a harmless test folder (SafeMate_Sandbox) with dummy test files—"
                        "including a fake infected PDF and a dummy setup file—so you can safely try every popup and "
                        "button without risking any of your real files!"
                    ),
                    "sinhala": (
                        "Safe Sandbox Test එකෙන් ඔබේ ඇත්ත ගොනු වලට කිසිම හානියක් නොකර, වෙනම test folder එකක "
                        "අත්හදා බැලීමේ ගොනු හදලා popup සහ buttons වැඩ කරන විදිය බලන්න පුළුවන්."
                    ),
                }

        # Full tab-by-tab breakdown
        if asking_about_tabs or _contains_any(text, ("tab", "features", "guide", "help me use")):
            return {
                "english": (
                    "Sure! Here is what each tab in SafeMate AI does:\n"
                    "1. Dashboard — Shows your PC Health Score, storage saved, quick Download & USB shield toggles, and a one-click Smart Scan button.\n"
                    "2. Smart Scanner — Runs Quick, Deep System, Custom Folder, or Sandbox scans. Small threats (<5 MB) are cleaned automatically, while big/important files pause and ask you before deleting.\n"
                    "3. Real-Time Shields — Watches your Downloads folder (even removing bad files inside .zip downloads) and auto-scans USB pen drives as soon as you plug them in.\n"
                    "4. Installer Manager — Finds leftover .exe/.msi/.iso setup files after you install an app and lets you ZIP them to SafeMate_Backups or delete them.\n"
                    "5. Junk Cleaner — Safely removes Windows Temp and browser cache files while skipping files currently in use.\n"
                    "6. SafeMate AI Chat — That's me! Ask me anything anytime. (Tip: Try 'Safe Sandbox Test' at the top right to test popups safely!)"
                ),
                "sinhala": (
                    "අනිවාර්යයෙන්ම! SafeMate AI හි එක් එක් tab එකෙන් වෙන දේ සරලව මෙන්න:\n"
                    "1. Dashboard — ඔබේ PC Health Score එක, ඉතිරි කළ ඉඩ, Download/USB ආරක්ෂක toggles සහ Smart Scan බොත්තම මෙතැන තියෙනවා.\n"
                    "2. Smart Scanner — Quick, Full, Custom Folder හෝ Sandbox scan කරන්න පුළුවන්. 5 MB ට අඩු වෛරස් ඉබේම ඉවත් වෙන අතර, ලොකු/වැදගත් ගොනු මකන්න කලින් ඔබෙන් අහනවා ('Clean Virus Only' මගින් ගොනුව බේරාගන්නත් පුළුවන්).\n"
                    "3. Real-Time Shields — Downloads වලට එන ගොනු (ZIP ඇතුළත පවා) සහ USB pen drives ගැහුව ගමන්ම ස්වයංක්‍රීයව පරීක්ෂා කරනවා.\n"
                    "4. Installer Manager — අලුත් app එකක් install කළාට පස්සේ ඉතිරි වෙන setup ගොනු ZIP කරලා හෝ මකලා ඉඩ ඉතිරි කරනවා.\n"
                    "5. Junk Cleaner — Windows Temp සහ browser cache වැනි අනවශ්‍ය ගොනු ආරක්ෂිතව මකා ඉඩ නිදහස් කරනවා.\n"
                    "6. SafeMate AI Chat — ඕනෑම ප්‍රශ්නයක් සිංහලෙන් හෝ ඉංග්‍රීසියෙන් අහන්න තියෙන තැන. (උඩ තියෙන 'Safe Sandbox Test' එකෙන් බය නැතිව test කරලා බලන්නත් පුළුවන්!)"
                ),
            }

        # 3. Live PC status / health check
        if _contains_any(
            text,
            ("health", "score", "status", "how is my pc", "pc eka", "hodada", "honda", "summary", "report"),
        ):
            threat_note_en = (
                f"You currently have {pending_threats} paused file(s) waiting for your review."
                if pending_threats > 0
                else "No risky files are waiting for review right now."
            )
            threat_note_si = (
                f"දැනට ඔබේ තීරණය බලාපොරොත්තුවෙන් ගොනු {pending_threats} ක් තියෙනවා."
                if pending_threats > 0
                else "දැනට අවදානම් ගොනු කිසිවක් නැහැ."
            )
            inst_note_en = (
                f" There are also {pending_installers} leftover setup file(s) in Installer Manager."
                if pending_installers > 0
                else ""
            )
            inst_note_si = (
                f" Installer Manager තුළ ඉවත් කළ හැකි setup ගොනු {pending_installers} ක්ද ඇත."
                if pending_installers > 0
                else ""
            )
            return {
                "english": f"Your current System Health Score is {score}/100 and SafeMate AI has saved {saved} so far. {threat_note_en}{inst_note_en}",
                "sinhala": f"දැනට ඔබේ PC Health Score එක {score}/100 ක් වන අතර මේ වන විට {saved} ක ඉඩක් ඉතිරි කර ඇත. {threat_note_si}{inst_note_si}",
            }

        # 4. Storage, temp cleaner, slow PC (English + Singlish)
        if _contains_any(
            text,
            ("temp", "cache", "space", "storage", "clean", "disk", "slow", "junk", "ida", "hemin", "speed", "lag"),
        ):
            return {
                "english": (
                    "If your PC feels slow or low on space, head to the Junk Cleaner tab and click 'Scan Space' "
                    "then 'Clean & Optimize'. SafeMate skips files currently open in other apps so nothing breaks! "
                    "You can also check Installer Manager to ZIP or delete old setup files."
                ),
                "sinhala": (
                    "පරිගණකය slow නම් හෝ ඉඩ මදි නම් Junk Cleaner tab එකට ගිහින් 'Scan Space' ඔබලා "
                    "'Clean & Optimize' කරන්න. දැනට open කරලා තියෙන ගොනු ඉබේම මඟහරින නිසා කිසිම ප්‍රශ්නයක් "
                    "වෙන්නේ නැහැ. Installer Manager වලින් පරණ setup ගොනු ZIP කිරීම හෝ මැකීමත් කරන්න."
                ),
            }

        # 5. Virus protection, Clean Virus Only, large files
        if _contains_any(
            text,
            ("disinfect", "virus", "malware", "threat", "quarantine", "pdf", "docx", "exe", "zip", "safe", "baya", "clean virus"),
        ):
            return {
                "english": (
                    "SafeMate AI automatically quarantines small threats under 5 MB. For larger files (>= 5 MB) "
                    "or important types (.exe, .zip, .rar, .iso, .docx, .pdf), it pauses and asks you first. "
                    "When 'Clean Virus Only' is available, it strips only the harmful code and keeps your original file safe!"
                ),
                "sinhala": (
                    "5 MB ට අඩු අවදානම් ගොනු SafeMate AI මගින් ඉබේම Quarantine කරනවා. නමුත් 5 MB ට වැඩි ගොනු "
                    "හෝ .exe, .zip, .docx, .pdf වැනි වැදගත් ගොනු මකන්න කලින් ඔබෙන් අහනවා. 'Clean Virus Only' "
                    "තේරුවොත් ඔබේ මුල් ගොනුව නොමැකී නරක කොටස පමණක් ඉවත් වෙනවා!"
                ),
            }

        # 6. USB & Downloads Shields
        if _contains_any(text, ("usb", "pen", "drive", "flash", "download", "shield")):
            return {
                "english": (
                    "Real-Time Shields watch your Downloads folder and immediately scan files as soon as a download "
                    "finishes (even removing infected entries inside .zip archives while keeping the safe zip). "
                    "When you plug in a USB pen drive, USB Auto-Shield scans it right away!"
                ),
                "sinhala": (
                    "Real-Time Shields මගින් Download එකක් ඉවර වුණ ගමන්ම එය පරීක්ෂා කරනවා (.zip ගොනුවක් ඇතුළේ "
                    "නරක file එකක් තිබුණොත් ඒක විතරක් අයින් කරලා ඉතිරි ටික බේරලා දෙනවා). USB pen drive එකක් "
                    "ගැහුව ගමන්ම USB Auto-Shield එකෙන් එයත් ඉබේම scan කරනවා!"
                ),
            }

        # 7. Installer Manager / Backups
        if _contains_any(text, ("installer", "setup", "msi", "iso", "archive", "backup", "safemate_backups")):
            return {
                "english": (
                    "Whenever you finish installing an app, Installer Manager checks if the big .exe/.msi/.iso "
                    "setup file is still sitting in Downloads (while leaving standalone portable apps alone). "
                    "You can click 'Zip & Archive Setup' to compress it into SafeMate_Backups, or 'Delete Setup' to free all that space."
                ),
                "sinhala": (
                    "ඔබ අලුත් මෘදුකාංගයක් install කළාම Downloads වල ඉතිරි වෙන ලොකු .exe/.msi/.iso setup ගොනු "
                    "Installer Manager මගින් හඳුනාගන්නවා (portable apps වලට අත තියන්නේ නැහැ). ඒවා "
                    "SafeMate_Backups වෙත ZIP කරලා තබාගන්න හෝ මකලා ඉඩ නිදහස් කරගන්න පුළුවන්."
                ),
            }

        # 8. Friendly conversational fallback for any other question
        preview = clean_msg[:80] + ("..." if len(clean_msg) > 80 else "")
        return {
            "english": (
                f"I hear you on \"{preview}\"! Right now I'm running in built-in offline mode (no Gemini API key set), "
                "so I'm best at helping with SafeMate AI—like explaining any tab, checking your PC status "
                f"(currently {score}/100, {saved} saved), cleaning junk files, or explaining a virus/installer popup. "
                "Try asking \"Explain all tabs\" or \"How is my PC?\", or add GEMINI_API_KEY for full open-ended chat!"
            ),
            "sinhala": (
                f"ඔබ ඇසූ \"{preview}\" ගැන මට තේරුණා! දැනට මම offline helper mode එකෙන් වැඩ කරන නිසා (Gemini API key "
                f"එකක් දීලා නැති නිසා), SafeMate AI හි tabs පැහැදිලි කරන්න, PC status එක ({score}/100) බලන්න, "
                "junk ගොනු clean කරන්න හෝ virus/setup popups ගැන උදව් කරන්න මට පුළුවන්. \"tabs pahadili karanna\" "
                "වැනි දෙයක් අහලා බලන්න—නැත්නම් ඕනෑම open ප්‍රශ්නයකට GEMINI_API_KEY එකතු කරන්න!"
            ),
        }
