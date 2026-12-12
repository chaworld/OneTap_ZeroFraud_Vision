"""報告輸出檢查：移除連結、去武器化網址、遮 PII、標題與判定一致。"""
from __future__ import annotations

import re

from ..models import LEVEL_LABELS, Level, ReportFields
from .pii import mask_pii

_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_A_TAG = re.compile(r"<a\b[^>]*>(.*?)</a\s*>", re.I | re.S)
_TAG = re.compile(r"</?[A-Za-z][^>]*>")
_SCHEME = re.compile(r"\b(h)tt(ps?)://", re.I)
_HOST = re.compile(
    r"(?<![A-Za-z0-9._@-])((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-]|@|\.[A-Za-z0-9])"
)
# 只放「不是真實 TLD」的副檔名；zip、md、py 等真實 TLD 一律要去武器化。
_FILE_EXT = {
    "html", "htm", "php", "asp", "aspx", "jsp", "pdf", "png", "jpg", "jpeg", "gif",
    "js", "css", "txt", "json", "xml", "doc", "docx", "xls", "xlsx",
}

LEVEL_EMOJI: dict[Level, str] = {
    Level.EXTREME_DANGER: "⛔",
    Level.HIGH_RISK: "⚠️",
    Level.POTENTIAL_RISK: "❗",
    Level.UNKNOWN: "❔",
    Level.SAFE: "✅",
    Level.CONTENT_ONLY: "🖼️",
}


def strip_links(text: str) -> str:
    out = _MD_LINK.sub(r"\1", text)
    out = _A_TAG.sub(r"\1", out)
    return _TAG.sub("", out)


def defang(text: str) -> str:
    out = _SCHEME.sub(lambda m: f"{m.group(1)}xx{m.group(2)}://", text)

    def host_repl(m: re.Match[str]) -> str:
        if m.group(2).lower() in _FILE_EXT:
            return m.group(0)
        return m.group(1).replace(".", "[.]")

    return _HOST.sub(host_repl, out)


def _clean(text: str) -> str:
    return mask_pii(defang(strip_links(text)))[0]


# 判定不是 safe 時，報告不得出現這些安心字眼（假性安心）
REASSURANCE_PHRASES = ("可以放心", "安全無虞", "沒有風險", "可安心", "不用擔心", "no risk", "safe to use")


def _reassuring(text: str) -> bool:
    t = text.lower()
    return any(p in t for p in REASSURANCE_PHRASES)


def guard_report(fields: ReportFields, verdict: Level) -> ReportFields:
    label = LEVEL_LABELS[verdict]
    title = _clean(fields.title)
    others = [lab for lv, lab in LEVEL_LABELS.items() if lv != verdict]
    inconsistent = any(lab in title for lab in others) or (
        verdict != Level.SAFE and "安全" in title
    )
    if inconsistent:
        title = label
    elif label not in title:  # 標題已含等級標籤時不再加前綴（避免「極度危險｜極度危險…」）
        title = f"{label}｜{title}"
    summary = _clean(fields.summary)
    recommendation = _clean(fields.recommendation)
    if verdict != Level.SAFE and (_reassuring(summary) or _reassuring(recommendation)):
        # 延遲 import：report.render 依賴本模組
        from scam_agent.report.render import fallback_fields

        fb = fallback_fields(verdict, [])
        summary = fb.summary if _reassuring(summary) else summary
        recommendation = fb.recommendation if _reassuring(recommendation) else recommendation
    return ReportFields(
        emoji=LEVEL_EMOJI[verdict],
        title=title,
        summary=summary,
        evidence=[_clean(e) for e in fields.evidence],
        recommendation=recommendation,
        site_description=_clean(fields.site_description),
    )
