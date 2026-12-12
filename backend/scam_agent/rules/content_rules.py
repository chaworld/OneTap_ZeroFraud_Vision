"""程式化內容規則（證據分級影子政策 ev-1）：從使用者文字與截圖文字找出詐騙話術的證據項目。純函式，無 I/O。

規則一律逐句判斷，句子以 。！？；與換行切開：
- 同一句含否定詞「請勿、切勿、不要、不會、絕不、不得、勿」，或防詐宣導詞「詐騙集團、詐騙手法、常見詐騙、防詐、反詐」，
  整句不產生任何項目：這種句子是在教人防詐，不是在詐騙。
- 「提醒您」「小心」「注意」這類一般提醒詞不是排除條件，也不會連帶排除下一句：詐騙簡訊常以「【台灣電力】提醒您：」開頭。
- 「您已成功轉帳」「已扣款」這類過去式交易通知不產生 content.transfer。
- 冒名（content.impersonation）的三類詞表移植自地端 App 的 ImpersonationDetector：機構詞 ∧ 帳務詞 ∧（連結 ∨ 免費信箱）；
  三類訊號允許分散在不同句子（簡訊常把機構名與連結分在兩句），但被上面兩條排除的句子不參與。

敏感操作集合 SENSITIVE_IDS 供決策政策判斷「跨家族 M 證據 ≥2 且其一為敏感操作 → R3」。
"""
from __future__ import annotations

import re
import unicodedata

from scam_agent.models import EvidenceItem, EvidenceStrength

CONTENT_TRANSFER = "content.transfer"
CONTENT_OTP = "content.otp_request"
CONTENT_REMOTE_APP = "content.remote_app"
CONTENT_ATM = "content.atm"
CONTENT_IMPERSONATION = "content.impersonation"
CONTENT_URGENCY = "content.urgency"

SENSITIVE_IDS: frozenset[str] = frozenset({CONTENT_TRANSFER, CONTENT_OTP, CONTENT_REMOTE_APP, CONTENT_ATM})

# 句子邊界：句號類標點與換行之後；英文句點只在後面接空白時才算（網址裡的點不切）
_SENTENCE_SPLIT = re.compile(r"(?<=[。!?;\n])|(?<=\.)\s+")

# 排除條件：否定詞與防詐宣導詞，同一句出現就整句排除（一般提醒詞「提醒您、小心、注意」不在其中）
_NEGATION_OR_ANTIFRAUD = re.compile(
    r"請勿|切勿|不要|不會|絕不|不得|勿"
    r"|詐騙集團|詐騙手法|常見詐騙|防詐|反詐"
    r"|\b(?:do not|don't|never|won't|will not)\b",
    re.IGNORECASE,
)

_IN_SENTENCE = r"[^。!?;\n]"  # 同一句之內

# ---------- 匯款／轉帳 ----------
_XFER_VERB_STRICT = r"(?:匯款|匯錢|轉帳|轉錢|轉匯|匯入|轉入|存入|付款|支付|繳款|繳納|繳費)"
_XFER_VERB = rf"(?:{_XFER_VERB_STRICT}|匯|轉)"  # 再加上單字的「匯、轉」
_DIRECTION = r"(?:到|至|入|給|向|於|進|往)"
# 收款目標：帳戶／帳號／戶頭、被遮蔽的帳號標記，或 3 位以上的數字（前面不是星號或數字：已遮蔽的尾碼不算）
_ACCOUNT_TARGET = r"(?:帳戶|帳號|戶頭|\[帳號\]|(?<![*\d])\d{3,})"
_REQUEST_CUE = r"(?:請|麻煩|須|需要?|必須|務必|要求|要|立即|馬上|盡速|儘速|盡快|趕快|速|先)"
_XFER_REQUEST = re.compile(
    rf"{_REQUEST_CUE}+{_IN_SENTENCE}{{0,12}}?{_XFER_VERB}{_IN_SENTENCE}{{0,25}}?{_DIRECTION}"
    rf"{_IN_SENTENCE}{{0,15}}?{_ACCOUNT_TARGET}"
)
_XFER_DIRECT = re.compile(
    rf"(?:{_XFER_VERB_STRICT}\s*(?:[\d,.]+\s*(?:元|塊|萬)?\s*)?{_DIRECTION}|匯至|匯到|轉至|轉到)"
    rf"\s*[^\s,。!?;\n]{{0,12}}?{_ACCOUNT_TARGET}"
)
# 過去式交易通知：已成功轉帳、已匯款、轉帳完成、扣款成功…
_XFER_PAST = re.compile(
    rf"(?:已(?:經)?(?:成功)?|成功|曾)\s*{_XFER_VERB}|(?:轉帳|匯款|扣款|付款|支付|繳費|交易)\s*(?:成功|完成)"
)

# ---------- 索取驗證碼 ----------
_OTP_WORD = (
    r"(?:驗證碼|認證碼|授權碼|安全碼|簡訊碼|動態密碼|一次性密碼|otp|passcode|verification code|one-time (?:code|password))"
)
# 驗證碼在前的句型（「把驗證碼告訴我」）；刻意不含「傳送」，免得把「驗證碼已傳送至手機」的通知當成索取
_OTP_ASK_AFTER = (
    r"(?:告訴|告知|提供|回傳|回覆|傳給|報給|說出|念出|唸出|轉告|給我|交給|索取|索要|讀給|念給|唸給)"
)
# 動詞在前的句型（「請回傳驗證碼」）：再加上拍照、截圖與英文動詞
_OTP_ASK_BEFORE = rf"(?:{_OTP_ASK_AFTER}|拍照|截圖|tell|send|give|share|provide|read)"
_OTP_REQUEST = re.compile(
    rf"{_OTP_ASK_BEFORE}{_IN_SENTENCE}{{0,20}}?{_OTP_WORD}|{_OTP_WORD}{_IN_SENTENCE}{{0,12}}?{_OTP_ASK_AFTER}",
    re.IGNORECASE,
)

# ---------- 下載安裝 App／遠端控制 ----------
_REMOTE_TOOL = (
    r"(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|todesk|airdroid|supremo"
    r"|遠端(?:控制|協助|桌面|操作|連線)|遠程(?:控制|協助)|螢幕(?:共享|分享)|共享螢幕|分享螢幕)"
)
_INSTALL_VERB = r"(?:下載|安裝|裝|開啟|打開|啟動|執行|使用|授權|允許|開放|同意)"
_APP_NOUN = r"(?:app|apk|應用程式|軟體|軟件|程式|安裝檔|安裝包)"
_REMOTE_APP = re.compile(
    rf"{_INSTALL_VERB}{_IN_SENTENCE}{{0,20}}?{_REMOTE_TOOL}|{_REMOTE_TOOL}{_IN_SENTENCE}{{0,12}}?{_INSTALL_VERB}"
    rf"|{_REQUEST_CUE}+{_IN_SENTENCE}{{0,6}}?(?:下載|安裝|裝){_IN_SENTENCE}{{0,12}}?{_APP_NOUN}"
    rf"|(?:下載|安裝){_IN_SENTENCE}{{0,12}}?\.apk|apk{_IN_SENTENCE}{{0,12}}?(?:下載|安裝)",
    re.IGNORECASE,
)

# ---------- 到 ATM 操作 ----------
_ATM_WORD = r"(?:atm|自動櫃員機|提款機|櫃員機)"
_ATM_OP = r"(?:操作|依照指示|依指示|按照指示|照指示|按指示|解除|取消分期|設定|轉帳|匯款|輸入)"
_ATM = re.compile(
    rf"(?:到|至|前往|去|使用|利用|找|在)\s*{_ATM_WORD}{_IN_SENTENCE}{{0,16}}?{_ATM_OP}", re.IGNORECASE
)

# ---------- 急迫／恐嚇用語（弱證據） ----------
_URGENCY = re.compile(
    rf"\d+\s*(?:小時|分鐘|天|日)內{_IN_SENTENCE}{{0,15}}?(?:未|沒有|不){_IN_SENTENCE}{{0,10}}?"
    r"(?:處理|繳|完成|驗證|更新|回覆|聯絡|確認|補)"
    r"|限時|限期|最後(?:通知|期限)|立即處理|盡速處理|儘速處理|逾期"
    r"|(?:將|即將|將會|會)(?:被)?(?:停用|凍結|註銷|停權|關閉|終止|查封|移送|扣押)"
    r"|(?:停用|凍結|註銷|停權)(?:您的|你的)?(?:帳戶|帳號|卡片|門號)"
)

# ---------- 冒名：機構詞 ∧ 帳務詞 ∧（連結 ∨ 免費信箱）；詞表移植自地端 ImpersonationDetector ----------
_BRANDS = (
    "遠通電收", "遠通", "FETC", "eTag", "高公局", "監理站", "監理服務網", "監理所", "交通部",
    "中華郵政", "郵局", "健保署", "國稅局", "財政部", "台電", "台灣電力", "自來水",
    "中華電信", "台灣大哥大", "遠傳", "蝦皮", "momo", "PChome", "露天",
    "黑貓", "宅急便", "新竹物流", "7-ELEVEN", "統一超商", "全家", "萊爾富",
    "Apple", "iCloud", "Netflix", "悠遊卡", "一卡通", "街口", "全支付", "銀行", "信用卡中心",
)
_BILLING = (
    "代扣", "扣款", "扣繳", "繳費", "補繳", "未繳", "欠費", "逾期", "罰單", "罰鍰",
    "停車費", "停車紀錄", "通行費", "帳單", "帳務", "付款", "退款", "退費",
    "帳戶異常", "帳戶停用", "帳戶凍結", "更新付款", "驗證身分", "包裹", "配送失敗",
)
_LINK_CUES = (
    "官方網站", "官網", "點此", "點擊", "點選", "請至", "連結", "網址", "登入", "登錄", "立即查看", "http",
)
_FREE_MAIL = frozenset({
    "gmail.com", "yahoo.com", "yahoo.com.tw", "hotmail.com", "outlook.com",
    "icloud.com", "proton.me", "163.com", "qq.com",
})
# 只認「@」緊接的整段網域：gmail.com.evil.top 不會被當成 gmail.com
_AT_DOMAIN = re.compile(r"@([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)", re.IGNORECASE)


def _contains_any(text_lower: str, words: tuple[str, ...]) -> bool:
    return any(w.lower() in text_lower for w in words)


def _is_transfer(sentence: str) -> bool:
    if _XFER_PAST.search(sentence):
        return False
    return bool(_XFER_REQUEST.search(sentence) or _XFER_DIRECT.search(sentence))


def _is_impersonation(text: str, has_link: bool) -> bool:
    low = text.lower()
    if not (_contains_any(low, _BRANDS) and _contains_any(low, _BILLING)):
        return False
    free_mail = any(m.group(1).lower() in _FREE_MAIL for m in _AT_DOMAIN.finditer(text))
    return has_link or free_mail or _contains_any(low, _LINK_CUES)


def _item(item_id: str, strength: EvidenceStrength) -> EvidenceItem:
    return EvidenceItem(
        id=item_id, family="content", strength=strength, supports=True, provenance="text", subject="text"
    )


def detect_content(text: str, *, has_link: bool = False) -> list[EvidenceItem]:
    """文字 → 內容證據項目（依固定順序，每個 id 最多一筆）。

    has_link：呼叫端已從使用者輸入抽出網址時為 True，等同冒名規則的「連結」線索（文字裡沒有 http 字樣也成立）。
    """
    normalized = unicodedata.normalize("NFKC", text or "")
    sentences = [s.strip() for s in _SENTENCE_SPLIT.split(normalized) if s and s.strip()]
    live = [s for s in sentences if not _NEGATION_OR_ANTIFRAUD.search(s)]

    found: list[EvidenceItem] = []
    if any(_is_transfer(s) for s in live):
        found.append(_item(CONTENT_TRANSFER, "M"))
    if any(_OTP_REQUEST.search(s) for s in live):
        found.append(_item(CONTENT_OTP, "M"))
    if any(_REMOTE_APP.search(s) for s in live):
        found.append(_item(CONTENT_REMOTE_APP, "M"))
    if any(_ATM.search(s) for s in live):
        found.append(_item(CONTENT_ATM, "M"))
    if _is_impersonation("\n".join(live), has_link):
        found.append(_item(CONTENT_IMPERSONATION, "M"))
    if any(_URGENCY.search(s) for s in live):
        found.append(_item(CONTENT_URGENCY, "W"))
    return found
