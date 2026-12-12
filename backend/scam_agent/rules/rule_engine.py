"""由 iOS App 的 DecisionEngine 搬來的純函式規則（spec §5.4）。"""
from __future__ import annotations

import re

from scam_agent.models import HopEvidence, Level, UrlEvidence, most_severe, rank
from scam_agent.rules.blacklist_policy import SHORTENERS, _in

_NON_THREAT = {"clean", "failed", "skipped"}

# 註冊受管制的官方網域：.gov.tw 限政府機關、.edu.tw 限教育部核可的學校與單位，一般人買不到。
# VirusTotal 只能查「整條網址」，官方網站的深層頁面幾乎都查無報告；這兩個後綴在其他情資都乾淨時可代替 VT 的乾淨報告。
RESTRICTED_OFFICIAL_SUFFIXES = frozenset({"gov.tw", "edu.tw"})
_VALID_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


def is_restricted_official(host: str) -> bool:
    """主機在 .gov.tw／.edu.tw 之下（含本身）。主機名稱含非法字元（例如 examreg,nccu.edu.tw）不算。"""
    h = (host or "").strip().strip(".").lower()
    return bool(_VALID_HOST.match(h)) and _in(h, RESTRICTED_OFFICIAL_SUFFIXES)


def is_young_domain(h: HopEvidence) -> bool:
    """網域年輕（< 30 天）。WHOIS 有值就以 WHOIS 為準；WHOIS 拿不到時，才用 crt.sh 的最早憑證日期補位。

    crt.sh 是輔助訊號（spec §5.4）：它只在這裡讓判定變嚴；failed／too_many／skipped／沒有年齡一律不成立，
    而且 adjudicate_hop 的其他條件完全不讀 cert_*，所以 crt.sh 失敗絕不會讓判定變成 unknown。
    """
    if h.domain_age_days is not None:
        return h.domain_age_days < 30
    return h.cert_status == "ok" and h.cert_age_days is not None and h.cert_age_days < 30


def adjudicate_hop(h: HopEvidence) -> Level:
    # 1. 極度危險
    if h.intel_165 == "match" or h.web_risk == "SOCIAL_ENGINEERING" or h.blacklist == "match":
        return Level.EXTREME_DANGER
    # 2. 高度風險
    if (
        h.web_risk not in _NON_THREAT
        or h.vt_positives > 3
        or is_young_domain(h)
        or (h.lookalike is not None and h.lookalike_level != "potential")  # 仿冒網域硬規則（不寫黑名單）
    ):
        return Level.HIGH_RISK
    # 3. 潛在風險；頁面內容命中注入樣式本身就是一條風險證據（spec §6 檢索護欄）
    if 1 <= h.vt_positives <= 3 or h.injection_suspected or h.lookalike is not None:  # 後者＝名稱相同、後綴不同
        return Level.POTENTIAL_RISK
    # 5. 全部乾淨才是 safe；其餘（含第 4 條查詢失敗、第 6 條其他）都是 unknown
    if (
        h.web_risk == "clean"
        and h.vt_status == "report"
        and h.vt_total > 0
        and h.vt_positives == 0
        and h.intel_165 == "no_match"
    ):
        return Level.SAFE
    # 官方網域：Web Risk 與 165 都明確查過且乾淨、本系統黑名單沒有命中，VirusTotal 沒有任何標記（查無或失敗皆可）。
    # 仿冒、注入、年輕網域、Web Risk 威脅在上面已先判成風險，走不到這裡。
    if (
        is_restricted_official(h.host)
        and h.web_risk == "clean"
        and h.intel_165 == "no_match"
        and h.blacklist == "no_match"
        and h.vt_positives == 0
    ):
        return Level.SAFE
    return Level.UNKNOWN


def adjudicate_url(u: UrlEvidence) -> Level:
    result = most_severe(adjudicate_hop(h) for h in u.hops)
    if result is None:
        return Level.UNKNOWN
    # 轉址鏈沒走完（逾時、被擋、超過 5 跳），或最後一站還是短網址（JS 跳轉頁），
    # 等於沒看到真正的落地站：最多 unknown；更嚴重的等級照留。
    last_host = u.hops[-1].host if u.hops else ""
    if result == Level.SAFE and (u.chain_status != "ok" or _in(last_host, SHORTENERS)):
        return Level.UNKNOWN
    return result


def aggregate(urls: list[UrlEvidence], unanalyzed_count: int) -> Level | None:
    result = most_severe(adjudicate_url(u) for u in urls)
    if result is None:
        return None
    if result == Level.SAFE and unanalyzed_count > 0:
        return Level.UNKNOWN
    return result


def apply_floor(
    llm: Level | None,
    floor: Level | None,
    has_urls: bool,
    floor_enabled: bool,
) -> tuple[Level, bool]:
    """回傳 (最終等級, llm_overridden_by_rule)。"""
    if not has_urls:
        if llm is None or llm in (Level.SAFE, Level.UNKNOWN, Level.CONTENT_ONLY):
            return Level.CONTENT_ONLY, False
        if llm == Level.EXTREME_DANGER:
            return Level.HIGH_RISK, False
        return llm, False

    if llm is None:
        if floor_enabled and floor is not None:
            return floor, False
        return Level.UNKNOWN, False

    if llm == Level.CONTENT_ONLY:
        llm = Level.UNKNOWN
    if not floor_enabled or floor is None:
        return llm, False
    # safe 只有在規則也給 safe 時才成立；rank(SAFE)=0 < rank(UNKNOWN)=1 已涵蓋
    if rank(floor) > rank(llm):
        return floor, True
    return llm, False
