"""仿冒網域偵測：純函式，無 I/O。

偵測四種情況（命中一種就算）：
1. 主機名稱含 gov.tw／gov-tw 字樣，但實際上不在 .gov.tw 之下；
2. 與台灣品牌或機關的官方網域相似（先把易混淆字元正規化，再算編輯距離）；
3. 混用多種文字系統（例如拉丁字母夾雜西里爾字母）；
4. punycode（xn--）國際化網域。
官方網域本身與它的子網域一律不算。命中只代表「疑似仿冒」，不是外部情資：不計入黑名單的獨立來源。

5. 任何標籤（以「-」切開）含有品牌代號（官方網域的主標籤，至少 5 字、不含通用字 family），例如 ctbcbank-login.example.com：
   只給 potential，且排在以上各種之後（已命中 high 的維持 high）。

等級：以上四種為 high（高度風險）。例外：主標籤和官方網域完全相同、只差 TLD／後綴（shopee.sg、family.com）
可能是品牌在其他國家的合法網域，只給 potential（潛在風險）。
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

# 官方網域 → 白話名稱（用在理由文字）
OFFICIAL_DOMAINS: dict[str, str] = {
    "gov.tw": "政府機關",
    "post.gov.tw": "中華郵政",
    "mof.gov.tw": "財政部",
    "npa.gov.tw": "警政署",
    "165.npa.gov.tw": "165 反詐騙",
    "shopee.tw": "蝦皮",
    "momoshop.com.tw": "momo 購物網",
    "pchome.com.tw": "PChome",
    "line.me": "LINE",
    "cathaybk.com.tw": "國泰世華銀行",
    "ctbcbank.com": "中國信託銀行",
    "esunbank.com": "玉山銀行",
    "taiwanpay.com.tw": "台灣 Pay",
    "7-11.com.tw": "7-ELEVEN",
    "family.com.tw": "全家便利商店",
    "tcat.com.tw": "黑貓宅急便",
    "kerrytj.com": "嘉里大榮物流",
}

LookalikeKind = Literal["gov_tw", "brand", "same_name", "brand_in_label", "mixed_script", "punycode"]
LookalikeLevel = Literal["high", "potential"]

# 判斷「主標籤」用的兩段式後綴（其餘一律當單段 TLD）
_TWO_PART_SUFFIXES = frozenset({
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw", "co.uk", "co.jp", "com.cn", "com.hk",
    "com.sg", "co.id", "com.my", "com.ph", "co.th", "com.vn", "com.au",
})

MAX_DISTANCE = 2
# 官方網域去掉符號後太短時（line.me、gov.tw…），距離 1、2 會誤傷一大片正常網站（lime.me、fine.me…），
# 只收「正規化後完全相同」（例如 1ine.me、g0v.tw）
_SHORT_SKELETON = 8
_MIN_RUN_LEN = 4  # 單一標籤太短的不比對
_MIN_BRAND_TOKEN = 5  # brand_in_label：品牌代號（官方網域的主標籤）至少幾個字元才比對，避免 line、post 這類短字誤傷
_GENERIC_BRAND_TOKENS = frozenset({"family"})  # 夠長但太通用的英文字（family-photo.example.com 不該命中）
_SINGLE_LABEL_MAX_DISTANCE = 1  # 單一標籤沒有 TLD 資訊，容許的距離更小（shopee 不該被當成 shopee.tw）

# 易混淆字元 → 正規化後的字元（官方網域與待測主機用同一張表，所以對稱）
_CONFUSABLE = str.maketrans({
    "0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "@": "a", "$": "s",
    # 西里爾字母
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "l", "ѕ": "s",
    "ј": "j", "ԁ": "d", "һ": "h", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    # 希臘字母
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ι": "l", "κ": "k", "χ": "x", "υ": "y",
    # 其他常見的拉丁變體
    "ɡ": "g", "ı": "l", "ǀ": "l",
})
_SEPARATORS = str.maketrans("", "", ".-_")


@dataclass(frozen=True)
class LookalikeHit:
    kind: LookalikeKind
    official: str | None = None  # 被模仿的官方網域（brand／gov_tw 才有）
    name: str | None = None      # 被模仿的品牌或機關白話名稱

    @property
    def level(self) -> LookalikeLevel:
        # 單純的 punycode（例如合法的全中文 IDN）不像任何品牌時只算 potential；
        # 解碼後像品牌是 brand、文字系統混用是 mixed_script，這兩種仍是 high
        return "potential" if self.kind in ("same_name", "brand_in_label", "punycode") else "high"

    @property
    def reason(self) -> str:
        """給使用者看的理由。"""
        if self.kind == "same_name":
            return f"網址用了『{self.name}』的名稱，但不是台灣官方網域"
        if self.kind == "brand_in_label":
            return f"網址裡含有『{self.name}』的名稱，但不是官方網域"
        if self.kind == "gov_tw":
            return "網址假冒政府機關網域（gov.tw）"
        if self.kind == "brand":
            return f"網址模仿『{self.name}』官方網域"
        if self.kind == "mixed_script":
            return "網址混用多種文字系統，可能偽裝成其他網站"
        return "網址使用 punycode（xn--）國際化網域，可能偽裝成其他網站"


def _skeleton(text: str) -> str:
    """正規化：NFKC、小寫、易混淆字元對應、rn→m／vv→w、去掉分隔符號。"""
    s = unicodedata.normalize("NFKC", text).lower().translate(_CONFUSABLE)
    s = s.replace("rn", "m").replace("vv", "w")
    return s.translate(_SEPARATORS)


def edit_distance(a: str, b: str) -> int:
    """Levenshtein 編輯距離。"""
    if a == b:
        return 0
    if not a or not b:
        return max(len(a), len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _decode_labels(host: str) -> list[str]:
    """把 xn-- 標籤解回 Unicode；解不開就保留原樣。"""
    out: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return out


# gov.tw 要在標籤邊界上（前面是開頭、「.」或「-」，後面是「.」或結尾），gov.twitter.com 不算
_GOV_TW_TOKEN = re.compile(r"(?:^|[.\-])gov\.tw(?:\.|$)")


def _is_under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _script(ch: str) -> str | None:
    """字母所屬的文字系統（LATIN、CYRILLIC、GREEK、CJK…）；非字母回 None。"""
    if not ch.isalpha():
        return None
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:
        return None


def _mixed_script(labels: list[str]) -> bool:
    for label in labels:
        scripts = {s for s in map(_script, label) if s}
        if len(scripts) >= 2:
            return True
    return False


def main_label(host: str) -> str:
    """去掉後綴（com.tw、co.uk 這類兩段式或單段 TLD）後的最後一個標籤；沒有後綴可去就回最後一個標籤。"""
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_SUFFIXES:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


def _same_name_official(host: str) -> tuple[str, str] | None:
    """主標籤與某個（非政府機關）官方網域的主標籤完全相同，回傳 (官方網域, 名稱)。"""
    label = main_label(host)
    for official, name in OFFICIAL_DOMAINS.items():
        if _is_under(official, "gov.tw"):
            continue  # post／mof／npa 這類機關名稱太通用（post.com…），不比主標籤
        if main_label(official) == label:
            return official, name
    return None


def _brand_in_label(host: str) -> tuple[str, str] | None:
    """任何一個標籤用「-」切開後，有一段等於某個官方網域的主標籤（品牌代號），回傳 (官方網域, 簡稱)。

    例：ctbcbank-login-verify.example.com、shopee-tw-secure.example.com。
    主標籤短於 _MIN_BRAND_TOKEN 或屬於通用字（family）的不比，政府機關網域也不比。
    """
    segments = {seg for label in host.split(".") for seg in label.split("-") if seg}
    for official, name in OFFICIAL_DOMAINS.items():
        if _is_under(official, "gov.tw"):
            continue
        token = main_label(official)
        if len(token) >= _MIN_BRAND_TOKEN and token not in _GENERIC_BRAND_TOKENS and token in segments:
            return official, name.removesuffix("銀行")  # 『中國信託銀行』→『中國信託』
    return None


def _brand_match(labels: list[str]) -> tuple[str, str] | None:
    """取主機標籤的每一段連續子序列，與每個官方網域比對；回傳 (官方網域, 名稱)。"""
    best: tuple[int, str] | None = None
    n = len(labels)
    for i in range(n):
        for j in range(i + 1, n + 1):
            single = j - i == 1
            run = _skeleton(".".join(labels[i:j]))
            if len(run) < _MIN_RUN_LEN:
                continue
            for official in OFFICIAL_DOMAINS:
                target = _skeleton(official)
                limit = MAX_DISTANCE if len(target) >= _SHORT_SKELETON else 0
                if single:
                    limit = min(limit, _SINGLE_LABEL_MAX_DISTANCE)
                if abs(len(run) - len(target)) > limit:
                    continue
                d = edit_distance(run, target)
                if d <= limit and (best is None or d < best[0]):
                    best = (d, official)
    return None if best is None else (best[1], OFFICIAL_DOMAINS[best[1]])


def check_lookalike(host: str) -> LookalikeHit | None:
    """主機（小寫網域，可含 punycode）是否疑似仿冒；官方網域本身與其子網域不算。"""
    host = (host or "").strip().strip(".").lower()
    if not host or ":" in host:
        return None
    if all(part.isdigit() for part in host.split(".")):
        return None  # IPv4 位址不是網域
    if any(_is_under(host, official) for official in OFFICIAL_DOMAINS):
        return None

    if ("gov-tw" in host or _GOV_TW_TOKEN.search(host)) and not _is_under(host, "gov.tw"):
        return LookalikeHit("gov_tw", "gov.tw", OFFICIAL_DOMAINS["gov.tw"])

    labels = _decode_labels(host)
    same_name = _same_name_official(host)
    match = _brand_match(labels)
    if match is not None and not (same_name and same_name[0] == match[0]):
        return LookalikeHit("brand", match[0], match[1])
    if _mixed_script(labels):
        return LookalikeHit("mixed_script")
    if any(label.startswith("xn--") for label in host.split(".")):
        return LookalikeHit("punycode")
    if same_name is not None:
        return LookalikeHit("same_name", *same_name)
    in_label = _brand_in_label(host)
    if in_label is not None:
        return LookalikeHit("brand_in_label", *in_label)
    return None


def lookalike_reason(host: str) -> str | None:
    """沒有仿冒疑慮回 None，否則回理由文字。"""
    hit = check_lookalike(host)
    return None if hit is None else hit.reason


def lookalike_level(host: str) -> LookalikeLevel | None:
    """沒有仿冒疑慮回 None，否則回 high 或 potential。"""
    hit = check_lookalike(host)
    return None if hit is None else hit.level
