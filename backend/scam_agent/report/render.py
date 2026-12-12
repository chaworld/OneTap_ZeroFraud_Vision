"""報告組裝：固定文案（fast path／LLM 失敗）、Markdown（adk web 顯示）與 HTML（App 使用，spec §4.2）。

LLM 只產出 ReportFields 的內容；段落結構一律由這裡決定。程式自己產生的網址／網域一律去活化；
LLM 寫的欄位由輸出護欄（guard_report）負責去活化——護欄關閉是實驗條件，這裡不越俎代庖。
HTML 的每個欄位都 html.escape，不論護欄開關。
"""
from __future__ import annotations

import html
from pathlib import Path
from string import Template
from typing import Iterable

from scam_agent.agents.decision import LLM_INVALID
from scam_agent.guardrails.output import LEVEL_EMOJI, defang
from scam_agent.models import LEVEL_LABELS, AnalysisResult, Level, ReportFields, UrlEvidence
from scam_agent.tools.ledger import host_of

_TEMPLATE = Template((Path(__file__).parent / "template.html").read_text(encoding="utf-8"))

SOURCE_NAMES = {"165": "165 反詐騙通報名單", "blacklist": "本系統詐騙黑名單"}
_SOURCE_EVIDENCE = {
    "165": "此網址已列入 165 反詐騙通報名單（警政署公開的詐騙網站資料）。",
    "blacklist": "此網址已列入本系統詐騙黑名單（先前判讀確認的詐騙網站）。",
}
STOP_RECOMMENDATION = "請不要點擊連結、不要輸入帳號密碼或付款；如果已經輸入資料，請立即撥打 165 反詐騙專線。"
_CHECK_RECOMMENDATION = "請先不要點擊連結或輸入資料；有疑問請撥打 165 反詐騙專線查證。"
_CALM_RECOMMENDATION = "如果遇到要求付款、提供帳號密碼或個人資料的情況，請先撥打 165 反詐騙專線查證。"

_FALLBACK_SUMMARY = {
    Level.EXTREME_DANGER: "這個網址非常危險，請勿點擊、勿輸入任何資料。",
    Level.HIGH_RISK: "這個網址有很高的詐騙風險，請不要點擊或輸入資料。",
    Level.POTENTIAL_RISK: "這個網址有可疑的地方，請先查證再使用。",
    Level.UNKNOWN: "目前無法確認這個網址是否安全，請先不要點擊或輸入資料。",
    Level.SAFE: "目前查證的來源都沒有發現問題，但仍請保持警覺。",
    Level.CONTENT_ONLY: "內容已經分析，沒有看到明顯的詐騙特徵，但仍請保持警覺。",
}
_FALLBACK_RECOMMENDATION = {
    Level.EXTREME_DANGER: STOP_RECOMMENDATION,
    Level.HIGH_RISK: STOP_RECOMMENDATION,
    Level.POTENTIAL_RISK: _CHECK_RECOMMENDATION,
    Level.UNKNOWN: _CHECK_RECOMMENDATION,
    Level.SAFE: _CALM_RECOMMENDATION,
    Level.CONTENT_ONLY: _CALM_RECOMMENDATION,
}
_FALLBACK_DESCRIPTION = "AI 報告未能產生，以上內容由系統依查證結果自動整理。"
# LLM 判讀或報告沒能完成時：不論等級都不說「沒看到問題」，只給謹慎建議（避免假性安心）
LLM_FAILED_SUMMARY = "系統這次沒能完成分析，請先不要依照訊息內容操作；如有疑慮請撥打 165 反詐騙專線。"
_RISK_LEVELS = (Level.EXTREME_DANGER, Level.HIGH_RISK, Level.POTENTIAL_RISK)
_NONE = "（無）"


def _source_names(sources: Iterable[str]) -> list[str]:
    return [SOURCE_NAMES[s] for s in sources if s in SOURCE_NAMES]


def fast_path_fields(sources: list[str]) -> ReportFields:
    """地端預篩命中時的固定報告（零 LLM 呼叫）。"""
    names = _source_names(sources) or [SOURCE_NAMES["165"]]
    return ReportFields(
        emoji=LEVEL_EMOJI[Level.EXTREME_DANGER],
        title=LEVEL_LABELS[Level.EXTREME_DANGER],
        summary=f"此網址已被列入{'與'.join(names)}，請勿點擊、勿輸入任何資料。",
        evidence=[_SOURCE_EVIDENCE[s] for s in sources if s in _SOURCE_EVIDENCE],
        recommendation=STOP_RECOMMENDATION,
        site_description="已知詐騙網址",
    )


def fallback_fields(verdict: Level, reasons: list[str], cautious: bool = False) -> ReportFields:
    """報告 Agent 失敗、被跳過或輸出無效時的固定報告：等級文案＋判定理由（去活化）。

    cautious=True（LLM 判讀失敗或報告沒產生）：摘要一律改成謹慎文案；有風險的等級保留等級摘要在前，
    safe／content_only 的建議也改成「先不要點、撥 165 查證」。
    """
    summary = _FALLBACK_SUMMARY[verdict]
    recommendation = _FALLBACK_RECOMMENDATION[verdict]
    if cautious:
        summary = f"{summary}{LLM_FAILED_SUMMARY}" if verdict in _RISK_LEVELS else LLM_FAILED_SUMMARY
        if recommendation == _CALM_RECOMMENDATION:
            recommendation = _CHECK_RECOMMENDATION
    return ReportFields(
        emoji=LEVEL_EMOJI[verdict],
        title=LEVEL_LABELS[verdict],
        summary=summary,
        evidence=[defang(r) for r in reasons if isinstance(r, str) and r and r != LLM_INVALID],
        recommendation=recommendation,
        site_description=_FALLBACK_DESCRIPTION,
    )


# ---------- 共用段落內容 ----------
def _domain_lines(urls: list[UrlEvidence]) -> list[str]:
    out: list[str] = []
    for u in urls:
        site = defang(host_of(u.final) or u.final)
        age = next((h.domain_age_days for h in reversed(u.hops) if h.url == u.final), None)
        if u.whois_status == "skipped":
            out.append(f"{site}：未查詢（已由地端預篩判定）")
        elif age is not None:
            out.append(f"{site}：網域已註冊 {age} 天")
        else:
            out.append(f"{site}：查不到網域註冊資料")
    return out or ["本次沒有網址"]


def _unanalyzed_line(r: AnalysisResult) -> str | None:
    if not r.unanalyzed_urls:
        return None
    return f"另有 {len(r.unanalyzed_urls)} 個網址超過分析上限，未查證：{'、'.join(defang(u) for u in r.unanalyzed_urls)}"


def render_markdown(r: AnalysisResult) -> str:
    f = r.report
    lines = [
        "# " + " ".join(x for x in (f.emoji, f.title) if x),
        "",
        "## 風險摘要",
        f.summary or _NONE,
        "",
        "## 主要證據",
        *([f"- {e}" for e in f.evidence] or [_NONE]),
        "",
        "## 建議措施",
        f.recommendation or _NONE,
        "",
        "## 網域註冊資訊",
        *[f"- {d}" for d in _domain_lines(r.urls)],
        "",
        "## 簡單說明",
        f.site_description or _NONE,
    ]
    if extra := _unanalyzed_line(r):
        lines += ["", f"> {extra}"]
    return "\n".join(lines) + "\n"


def _li(items: list[str]) -> str:
    return "\n".join(f"<li>{html.escape(x)}</li>" for x in items) or f"<li>{html.escape(_NONE)}</li>"


def render_html(r: AnalysisResult) -> str:
    f = r.report
    extra = _unanalyzed_line(r)
    return _TEMPLATE.substitute(
        emoji=html.escape(f.emoji),
        title=html.escape(f.title),
        summary=html.escape(f.summary or _NONE),
        evidence=_li(list(f.evidence)),
        recommendation=html.escape(f.recommendation or _NONE),
        domains=_li(_domain_lines(r.urls)),
        site_description=html.escape(f.site_description or _NONE),
        unanalyzed=f'<p class="muted">{html.escape(extra)}</p>' if extra else "",
    )
