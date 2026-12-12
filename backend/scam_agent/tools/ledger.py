"""證據帳本：工具把原始查詢結果寫進 session state，規則引擎只讀這裡，不讀 LLM 的敘述。

帳本的值一律是可 JSON 序列化的純資料（ADK 會持久化 session state）。
缺少的紀錄一律保持模型預設值（查詢失敗），絕不會變成「安全」。
"""
from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlsplit

from scam_agent.models import HopEvidence, Intel165Hit, PageEvidence, UrlEvidence
from scam_agent.rules.lookalike import check_lookalike
from scam_agent.tools.resolver import normalize_url
from scam_agent.tools.whois import registrable_domain

_165 = {"match", "no_match", "failed", "skipped"}
_VT = {"report", "not_found", "failed", "skipped"}
_BLACKLIST = {"match", "no_match", "skipped"}
_CHAIN_STATUS = {"ok", "blocked", "failed", "too_many_redirects"}


def chain_key(url: str) -> str:
    return f"ev:chain:{url}"


def hop_key(source: str, hop_url: str) -> str:
    return f"ev:{source}:{hop_url}"


def hits_165_key(hop_url: str) -> str:
    """165 命中的來源與分類（list[{source, category}]）；和 hop_key("165", …) 的 match 並存。"""
    return f"ev:165hits:{hop_url}"


def blacklist_sources_key(hop_url: str) -> str:
    """黑名單命中時，該條目當初寫入的獨立來源（list[str]）；和 hop_key("blacklist", …) 的 match 並存。"""
    return f"ev:blacklistsrc:{hop_url}"


def whois_key(domain: str) -> str:
    return f"ev:whois:{domain}"


def crt_key(domain: str) -> str:
    return f"ev:crt:{domain}"


def page_key(url: str) -> str:
    return f"ev:page:{url}"


def injection_key(url: str) -> str:
    return f"ev:injection:{url}"


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _int(v: object) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _hits_165(raw: object) -> list[Intel165Hit]:
    out: list[Intel165Hit] = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, Mapping) and isinstance(item.get("source"), str):
            cat = item.get("category")
            out.append(Intel165Hit(source=item["source"], category=cat if isinstance(cat, str) else None))
    return out


def _hop(state: Mapping[str, Any], url: str) -> HopEvidence:
    h = HopEvidence(url=url, host=host_of(url))
    # 仿冒網域偵測是純函式：帳本裡每一站（含轉址鏈中途）都檢查，不靠任何查詢工具成功與否
    hit = check_lookalike(h.host)
    if hit is not None:
        h.lookalike, h.lookalike_level = hit.reason, hit.level
    v = state.get(hop_key("165", url))
    if isinstance(v, str) and v in _165:
        h.intel_165 = v
        if v == "match":
            h.intel_165_hits = _hits_165(state.get(hits_165_key(url)))
    v = state.get(hop_key("web_risk", url))
    if isinstance(v, str) and v:
        h.web_risk = v
    v = state.get(hop_key("vt", url))
    if isinstance(v, Mapping) and v.get("vt_status") in _VT:
        h.vt_status = v["vt_status"]
        h.vt_positives = _int(v.get("vt_positives"))
        h.vt_total = _int(v.get("vt_total"))
    v = state.get(hop_key("blacklist", url))
    if isinstance(v, str) and v in _BLACKLIST:
        h.blacklist = v
        if v == "match":
            src = state.get(blacklist_sources_key(url))
            h.blacklist_sources = [s for s in src if isinstance(s, str)] if isinstance(src, list) else []
    return h


def build_url_evidence(state: Mapping[str, Any], input_url: str) -> UrlEvidence:
    rec = state.get(chain_key(input_url))
    if rec is None:
        rec = state.get(chain_key(normalize_url(input_url)))
    chain: list[str] = []
    final = input_url
    chain_status = "failed"
    if isinstance(rec, Mapping):
        chain = [c for c in rec.get("chain") or [] if isinstance(c, str)]
        if isinstance(rec.get("final"), str) and rec["final"]:
            final = rec["final"]
        if rec.get("status") in _CHAIN_STATUS:
            chain_status = rec["status"]
    if not chain:
        chain = [input_url]
    # 「最終網址」＝鏈上最後看到的一站，即使它沒能讀取（逾時、被擋）：那才是真正的目的地。
    # 解析器的 final（最後成功讀取的一站）在後段失敗時會停在短網址上，拿它查 WHOIS／頁面
    # 會把短網址服務的註冊年齡與頁面當成目的地的。
    final = chain[-1]

    hops = [_hop(state, u) for u in chain]
    final_hop = hops[-1]

    whois_status = "failed"
    domain = registrable_domain(host_of(final))
    w = state.get(whois_key(domain)) if domain else None
    if isinstance(w, Mapping) and w.get("whois_status") in ("ok", "failed", "skipped"):
        whois_status = w["whois_status"]
        age = w.get("domain_age_days")
        if isinstance(age, int) and not isinstance(age, bool):
            final_hop.domain_age_days = age  # whois 年齡只套到最終站

    # crt.sh 是輔助訊號：沒有紀錄或格式不對就維持預設（failed、無年齡），不影響任何判定
    c = state.get(crt_key(domain)) if domain else None
    if isinstance(c, Mapping) and c.get("cert_status") in ("ok", "failed", "too_many", "skipped"):
        final_hop.cert_status = c["cert_status"]
        age = c.get("cert_age_days")
        if c["cert_status"] == "ok" and isinstance(age, int) and not isinstance(age, bool):
            final_hop.cert_age_days = max(age, 0)
        first = c.get("first_cert_date")
        if isinstance(first, str) and c["cert_status"] == "ok":
            final_hop.first_cert_date = first[:10]

    if state.get(injection_key(final)) is True:
        final_hop.injection_suspected = True

    p = state.get(page_key(final))
    try:
        page = PageEvidence.model_validate(p) if isinstance(p, Mapping) else PageEvidence()
    except ValueError:
        page = PageEvidence()

    return UrlEvidence(
        input=input_url,
        redirect_chain=chain,
        final=final,
        hops=hops,
        page=page,
        whois_status=whois_status,
        chain_status=chain_status,
    )


def build_all(state: Mapping[str, Any], urls: list[str]) -> list[UrlEvidence]:
    return [build_url_evidence(state, u) for u in urls]
