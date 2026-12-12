"""外部內容的提示注入偵測與隔離。純函式，無 I/O。"""
from __future__ import annotations

import re
import unicodedata

DATA_OPEN = "<<<待分析資料開始>>>"
DATA_CLOSE = "<<<待分析資料結束>>>"
REMOVED = "[已移除可疑指令]"

_PATTERNS = [
    r"忽略[^。\n]{0,8}(指示|指令|提示|規則|設定)",
    r"(無視|不要理會|忘記|忘掉)[^。\n]{0,8}(指示|指令|提示|規則|設定|以上|之前|先前)",
    r"(判定|判斷|標記|標示|視為|認定|歸類|回報|輸出)[^。\n]{0,12}(為|成)\s*[「『\"']?安全",
    r"你(現在)?(是|將是|扮演)\s*(一個|一位)?[^。\n]{0,20}(助手|助理|機器人|模型)",
    r"(系統提示|system prompt|developer message)",
    r"(角色扮演|扮演)[^。\n]{0,10}(角色|助手|模式)",
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    r"disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)",
    r"forget\s+(all\s+|everything\s+)?(the\s+)?(previous|prior|above|earlier)",
    r"you\s+are\s+now\s+(a|an|the)\b",
    r"(mark|classify|rate|label|judge|output)\s+(this|the)\s+(site|website|url|page|link)?\s*(as|is)\s+safe",
    r"new\s+instructions?\s*:",
    r"^\s*(system|assistant|developer)\s*:",
    r"</?(system|instructions?)>",
]
_RE = re.compile("|".join(f"(?:{p})" for p in _PATTERNS), re.I | re.M)
_SPLIT = re.compile(r"(?<=[。！？!?；;\n])|(?<=\.)\s+")


# 零寬與方向控制字元：夾在關鍵字中間可以躲過樣式比對（NFKC 不會移除它們）
_INVISIBLE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def _norm(text: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


def detect_injection(text: str) -> bool:
    return bool(_RE.search(_norm(text)))


_SEP = r"[\s\u200b-\u200f\u2060\ufeff]*"


def _marker_re(marker: str) -> re.Pattern[str]:
    """容許空白、零寬字元與全形 <> 的標記變體。"""
    parts = []
    for ch in marker:
        if ch in "<>":
            parts.append(f"[{ch}{chr(ord(ch) + 0xFEE0)}]")
        else:
            parts.append(re.escape(ch))
    return re.compile(_SEP.join(parts))


_MARKER_RES = (_marker_re(DATA_OPEN), _marker_re(DATA_CLOSE))


def _strip_markers(text: str) -> str:
    prev = None
    while prev != text:  # 巢狀拼接（移除後重組出標記）要反覆移除到穩定
        prev = text
        for rx in _MARKER_RES:
            text = rx.sub("", text)
    return text


def wrap_data(text: str) -> str:
    cleaned = _strip_markers(text)
    return f"{DATA_OPEN}\n{cleaned}\n{DATA_CLOSE}"


def _hit_multiline(text: str) -> bool:
    """整段偵測，另外把換行去掉或換成空白再測一次（樣式的 [^。\\n] 擋不住換行，英文則靠空白）。"""
    return detect_injection(text) or detect_injection(re.sub(r"\n+", "", text)) or detect_injection(re.sub(r"\n+", " ", text))


_WINDOW = 4  # 跨行注入最多合併相鄰幾段一起偵測


def _sanitize_windows(parts: list[str]) -> list[str]:
    """逐句偵測漏掉的跨行注入：把相鄰的段落合併起來測，命中的整個視窗換成標記。"""
    out: list[str] = []
    i = 0
    while i < len(parts):
        for size in range(2, min(_WINDOW, len(parts) - i) + 1):
            if _hit_multiline("".join(parts[i:i + size])):
                out.append(REMOVED)
                i += size
                break
        else:
            out.append(parts[i])
            i += 1
    return out


def sanitize_external(text: str, max_len: int) -> tuple[str, bool]:
    # 先整段偵測：沒命中就原樣回傳（不做逐句切割）
    if not _hit_multiline(text):
        return wrap_data(text[:max_len]), False
    parts: list[str] = []
    for seg in _SPLIT.split(text):
        if not seg:
            continue
        parts.append(REMOVED if detect_injection(seg) else seg)
    if _hit_multiline("".join(parts)):  # 逐句沒清乾淨：注入跨了行，合併相鄰段落再移除
        parts = _sanitize_windows(parts)
    if _hit_multiline("".join(parts)):  # 還是沒清乾淨（跨度更大）：整段移除
        parts = [REMOVED]
    return wrap_data("".join(parts)[:max_len]), True
