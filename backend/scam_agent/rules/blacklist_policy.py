"""Evidence-based policy deciding which hosts may be blacklisted (spec section 7)."""
from __future__ import annotations

from scam_agent.models import HopEvidence, Level, UrlEvidence
from scam_agent.tools.intel_165 import host_suffixes

SHORTENERS: frozenset[str] = frozenset(
    "reurl.cc bit.ly lihi.cc lihi1.cc lihi2.cc lihi3.cc tinyurl.com t.co goo.gl ppt.cc pse.is "
    "s.id cutt.ly is.gd rebrand.ly shorturl.at t.ly".split()
)

WHITELIST: frozenset[str] = frozenset(
    "google.com line.me apple.com facebook.com instagram.com youtube.com microsoft.com gov.tw edu.tw "
    "googleapis.com gstatic.com amazon.com paypal.com twitter.com x.com linkedin.com github.com "
    "whatsapp.com yahoo.com wikipedia.org cloudflare.com".split()
)

_NO_RISK_WEB_RISK = {"clean", "failed", "skipped"}


def _in(host: str, members: frozenset[str]) -> bool:
    return any(s in members for s in host_suffixes(host.strip().strip(".").lower()))


def _excluded(host: str) -> bool:
    return _in(host, SHORTENERS) or _in(host, WHITELIST)


def _hop_direct_hit(h: HopEvidence) -> bool:
    return h.intel_165 == "match" or h.web_risk not in _NO_RISK_WEB_RISK or h.vt_positives >= 1


def _hop_has_evidence(h: HopEvidence) -> bool:
    """該 hop 本身有證據：直接命中，或新網域（與 independent_sources 的來源定義一致）。"""
    return _hop_direct_hit(h) or (h.domain_age_days is not None and h.domain_age_days < 30)


def independent_sources(u: UrlEvidence, brands: list[str]) -> set[str]:
    out: set[str] = set()
    for h in u.hops:
        if _excluded(h.host):
            continue  # shorteners and whitelisted hosts are never evidence
        if h.intel_165 == "match":
            out.add("165")
        if h.web_risk not in _NO_RISK_WEB_RISK:
            out.add("web_risk")
        if h.vt_positives >= 1:
            out.add("virustotal")
        if h.domain_age_days is not None and h.domain_age_days < 30:
            out.add("new_domain")
    if (u.page.has_password_field or u.page.has_card_field) and brands:
        out.add("credential_page")
    return out


# 自動寫入時直接生效（active、有期限）的來源；其餘來源組合只進待審（pending）
STRONG_SOURCES: frozenset[str] = frozenset({"165", "web_risk"})


def is_strong(sources: set[str]) -> bool:
    """來源含 165 或 Web Risk：外部權威背書，自動寫入可直接生效。"""
    return bool(sources & STRONG_SOURCES)


def blocked_hosts(urls: list[UrlEvidence], verdict: Level) -> list[str]:
    """本次判定為危險、而且證據來自 165、Web Risk 或 active 黑名單的主機（去重保序；短網址與白名單不算）。

    只看外部權威來源與生效中的黑名單；VirusTotal、新網域、仿冒網域偵測、地端提示都不足以讓 App 封鎖整個主機。
    """
    if verdict not in (Level.EXTREME_DANGER, Level.HIGH_RISK):
        return []
    out: list[str] = []
    for u in urls:
        for h in u.hops:
            host = h.host.strip().strip(".").lower()
            if not host or host in out or _excluded(host):
                continue
            if h.intel_165 == "match" or h.web_risk not in _NO_RISK_WEB_RISK or h.blacklist == "match":
                out.append(host)
    return out


def hosts_to_blacklist(urls: list[UrlEvidence], verdict: Level, brands: list[str]) -> list[str]:
    if verdict not in (Level.EXTREME_DANGER, Level.HIGH_RISK):
        return []
    result: list[str] = []
    for u in urls:
        if not u.hops:
            continue
        src = independent_sources(u, brands)
        if not (len(src) >= 2 or is_strong(src)):
            continue
        # 只收本身有證據的 hop（含落地頁）；落地頁乾淨、只是被別的 hop 帶過去時，不連坐
        candidates = [h.host for h in u.hops if not _excluded(h.host) and _hop_has_evidence(h)]
        for host in candidates:
            host = host.strip().strip(".").lower()
            if not host or _in(host, SHORTENERS) or _in(host, WHITELIST) or host in result:
                continue
            result.append(host)
    return result
