"""證據分級影子政策 ev-1：把帳本與文字轉成分級證據項目，再依政策給出 R0–R3／U。純函式，無 I/O。

影子模式：這裡的結果只寫進 AnalysisResult.shadow，舊的 6 級判定、規則地板、黑名單寫入與 API report 欄位完全不受影響。

強度：S 強（外部獨立來源）、M 中（可驗證事實，需要情境才構成詐騙）、W 弱、G 缺口（該有的證據沒有）。
政策（decide）只看 supports=True 的項目：
1. 任一 S → R3；M 項目橫跨 ≥2 個證據家族且其一為敏感操作 → R3；任一 M → R2；任一 W → R1；否則 R0。
2. LLM 只能抬高：舊 6 級 → R 對照後與證據等級取較高者；R3 要有效引用證據編號才算數，否則上限 R2。
3. 有缺口（G）而結果 ≤ R1 → U（無法判定）；結果 ≥ R2 則缺口不改變結果。
4. 反方審查（apply_critic）最多把「沒有任何 S 的 R3」降為 R2。
「查無惡意紀錄」不是反證：唯一的反證是最終站屬官方網域清單（url.official）。
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Literal

from scam_agent.models import (
    CriticOutput,
    EvidenceFamily,
    EvidenceItem,
    EvidenceStatus,
    EvidenceStrength,
    HopEvidence,
    Level,
    RLevel,
    ShadowAssessment,
    UrlEvidence,
    rank,
)
from scam_agent.rules.blacklist_policy import SHORTENERS, _in
from scam_agent.rules.content_rules import SENSITIVE_IDS, detect_content
from scam_agent.rules.lookalike import OFFICIAL_DOMAINS, _is_under

_R_RANK: dict[str, int] = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
_NO_THREAT = {"clean", "failed", "skipped"}  # 與 rule_engine 判定 HIGH 的 web_risk 條件同義：不在這裡的字串就是威脅類型
_DEFAULT_165_SOURCE = "moi_160055"  # 舊資料的 165 命中沒有來源時的預設（與 api._reasons_165 一致）
_YOUNG_DOMAIN_DAYS = 30
_VT_HIGH_POSITIVES = 4

_LEVEL_TO_R: dict[Level, RLevel] = {
    Level.EXTREME_DANGER: "R3",
    Level.HIGH_RISK: "R3",
    Level.POTENTIAL_RISK: "R2",
    Level.SAFE: "R0",
    Level.CONTENT_ONLY: "R0",
    Level.UNKNOWN: "U",
}
_STRENGTH_LABEL = {"S": "強", "M": "中", "W": "弱", "G": "缺口"}


def observed_now() -> str:
    """本次分析時間（UTC，ISO 8601，秒）；呼叫端把它傳進純函式。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def level_to_r(level: Level | str | None) -> RLevel | None:
    """舊 6 級 → R 等級；已經是 R 等級字串的原樣通過；LLM 失敗或無輸出（None）仍是 None。"""
    if level is None:
        return None
    if isinstance(level, Level):
        return _LEVEL_TO_R[level]
    return level if level in ("R0", "R1", "R2", "R3", "U") else None  # type: ignore[return-value]


# ---------- 證據項目 ----------
class _Collector:
    """以 (id, subject) 去重，保留第一次出現的順序。"""

    def __init__(self, observed_at: str):
        self.observed_at = observed_at
        self.items: dict[tuple[str, str], EvidenceItem] = {}

    def add(
        self, item_id: str, family: EvidenceFamily, strength: EvidenceStrength, provenance: str, subject: str,
        supports: bool = True,
    ) -> None:
        self.items.setdefault(
            (item_id, subject),
            EvidenceItem(
                id=item_id, family=family, strength=strength, supports=supports,
                provenance=provenance, subject=subject, observed_at=self.observed_at,
            ),
        )


def _hop_items(h: HopEvidence, c: _Collector) -> None:
    subject = h.host or h.url
    if h.intel_165 == "match":
        source = h.intel_165_hits[0].source if h.intel_165_hits else _DEFAULT_165_SOURCE
        c.add("url.165", "url_intel", "S", f"165:{source}", subject)
    if h.web_risk == "SOCIAL_ENGINEERING":
        c.add("url.web_risk.se", "url_intel", "S", "web_risk", subject)
    elif h.web_risk not in _NO_THREAT:
        c.add("url.web_risk.threat", "url_intel", "S", "web_risk", subject)
    if h.blacklist == "match":
        c.add("url.blacklist", "url_intel", "S", "blacklist:165" if "165" in h.blacklist_sources else "blacklist", subject)
    if h.vt_status == "report":
        if h.vt_positives >= _VT_HIGH_POSITIVES:
            c.add("url.vt.high", "url_intel", "M", "virustotal", subject)
        elif h.vt_positives >= 1:
            c.add("url.vt.low", "url_intel", "W", "virustotal", subject)
    if h.domain_age_days is not None:
        if h.domain_age_days < _YOUNG_DOMAIN_DAYS:
            c.add("domain.young.whois", "domain_attr", "M", "whois", subject)
    elif h.cert_status == "ok" and h.cert_age_days is not None and h.cert_age_days < _YOUNG_DOMAIN_DAYS:
        c.add("domain.young.crt", "domain_attr", "W", "crtsh", subject)
    if h.lookalike is not None:
        if h.lookalike_level == "potential":
            c.add("domain.lookalike.weak", "domain_attr", "W", "lookalike", subject)
        else:
            c.add("domain.lookalike", "domain_attr", "M", "lookalike", subject)
    if h.injection_suspected:
        c.add("page.injection", "page", "M", "page", subject)


def _is_official(host: str) -> bool:
    host = host.strip().strip(".").lower()
    return bool(host) and any(_is_under(host, official) for official in OFFICIAL_DOMAINS)


def _url_items(u: UrlEvidence, brands: list[str], c: _Collector) -> None:
    for h in u.hops:
        _hop_items(h, c)
    if not u.hops:
        c.add("coverage.chain", "coverage", "G", "chain", "")
        return
    final = u.hops[-1]
    subject = final.host or final.url
    if (u.page.has_password_field or u.page.has_card_field) and brands:
        c.add("page.credential", "page", "M", "page", subject)  # 條件與 blacklist_policy 的 credential_page 相同
    if _is_official(final.host) and u.chain_status == "ok":
        c.add("url.official", "url_intel", "M", "official_list", subject, supports=False)
    if u.chain_status != "ok" or _in(final.host, SHORTENERS):
        c.add("coverage.chain", "coverage", "G", "chain", subject)
    answered = sum(1 for status in (final.intel_165, final.web_risk, final.vt_status) if status != "failed")
    if answered < 2:
        c.add("coverage.intel", "coverage", "G", "intel", subject)
    if u.page.fetch_status != "ok" and answered < 3:
        c.add("coverage.page", "coverage", "G", "page", subject)  # 只進缺口清單，不影響等級


def collect_items(
    urls: list[UrlEvidence], text: str, observed_at: str, brands: list[str] | None = None
) -> list[EvidenceItem]:
    """帳本（逐站）＋文字 → 證據項目，以 (id, subject) 去重。

    brands：截圖裡被冒用的品牌；page.credential 與黑名單的 credential_page 同一個條件（密碼／卡號欄位且有品牌）。
    頁面不是反證：頁面正常、沒有密碼欄位時不產生任何 supports=False 的項目（反證只有 url.official）。
    """
    c = _Collector(observed_at)
    for u in urls:
        _url_items(u, brands or [], c)
    for item in detect_content(text, has_link=bool(urls)):
        c.add(item.id, item.family, item.strength, item.provenance, item.subject)
    return list(c.items.values())


# ---------- 決策 ----------
def evidence_level(items: Iterable[EvidenceItem]) -> Literal["R0", "R1", "R2", "R3"]:
    """只憑證據（不含 LLM）算出的等級；只看 supports=True 且不是缺口的項目。"""
    support = [i for i in items if i.supports and i.strength != "G"]
    if any(i.strength == "S" for i in support):
        return "R3"
    medium = [i for i in support if i.strength == "M"]
    if len({i.family for i in medium}) >= 2 and any(i.id in SENSITIVE_IDS for i in medium):
        return "R3"
    if medium:
        return "R2"
    if any(i.strength == "W" for i in support):
        return "R1"
    return "R0"


def _open_gaps(items: Iterable[EvidenceItem]) -> list[EvidenceItem]:
    """有效的缺口：官方網域（url.official）抵銷同一 subject 的 coverage.intel／coverage.page。"""
    items = list(items)
    official = {i.subject for i in items if i.id == "url.official"}
    return [
        i for i in items
        if i.strength == "G" and i.supports and not (i.id in ("coverage.intel", "coverage.page") and i.subject in official)
    ]


def decide(
    items: Iterable[EvidenceItem], llm_level: Level | str | None = None, llm_refs_valid: bool = False
) -> tuple[RLevel, EvidenceStatus]:
    """證據項目＋LLM 等級 → (R 等級, evidence_status)。

    llm_level 可傳舊 Level 或 R 等級字串；"U" 與 None（LLM 失敗）不參與。
    LLM 的 R3 只在 llm_refs_valid 為 True 時保留，否則降為 R2。
    """
    items = list(items)
    result: str = evidence_level(items)
    llm_r = level_to_r(llm_level)
    if llm_r in _R_RANK:
        cap = "R2" if llm_r == "R3" and not llm_refs_valid else llm_r
        if _R_RANK[cap] > _R_RANK[result]:
            result = cap
    if _R_RANK[result] <= 1 and _open_gaps(items):
        return "U", "undetermined"
    return result, "decided"  # type: ignore[return-value]


def build_shadow(
    items: list[EvidenceItem],
    llm_level: Level | str | None,
    llm_refs_valid: bool,
    *,
    fast_path: bool,
    observed_at: str,
    llm_incomplete: bool = False,
) -> ShadowAssessment:
    """加上 LLM 缺口後套用 decide。

    LLM 失敗（None）且不是 fast path 時加入 coverage.llm；fast path 沒有 LLM，不加。
    llm_incomplete：LLM 有輸出，但前一個 AI 步驟（看圖）沒完成或讀不出內容，判定是在沒看到完整內容下做的，同樣算缺口。
    """
    llm_r = level_to_r(llm_level)
    all_items = list(items)
    if (llm_r is None or llm_incomplete) and not fast_path:
        all_items.append(EvidenceItem(
            id="coverage.llm", family="llm", strength="G", supports=True, provenance="llm",
            subject="text", observed_at=observed_at,
        ))
    r_level, status = decide(all_items, llm_r, llm_refs_valid)
    return ShadowAssessment(
        r_level=r_level, evidence_status=status, evidence=all_items, llm_level=llm_r, llm_refs_valid=llm_refs_valid
    )


def apply_critic(shadow: ShadowAssessment, critic: CriticOutput | None) -> ShadowAssessment:
    """反方審查：只有 suggests_downgrade、r == R3 且沒有任何 S 項目時，改為 R2 並設 critic_applied；其餘等級一律不變。

    critic 本身（反證清單、補查建議）無論有沒有降級都記在 shadow.critic 供觀察。
    """
    if critic is None:
        return shadow
    update: dict[str, object] = {"critic": critic}
    if critic.suggests_downgrade and shadow.r_level == "R3" and not any(i.strength == "S" for i in shadow.evidence):
        update.update(r_level="R2", critic_applied=True)
    return shadow.model_copy(update=update)


def critic_needed(shadow: ShadowAssessment, verdict: Level) -> bool:
    """執行期閘門：影子 r ∈ {R2,R3}、舊 verdict ≥ POTENTIAL，或 LLM 等級與證據等級相差 ≥2 級，才值得花一次模型呼叫。"""
    if shadow.r_level in ("R2", "R3"):
        return True
    if rank(verdict) >= rank(Level.POTENTIAL_RISK):
        return True
    if shadow.llm_level in _R_RANK:
        return abs(_R_RANK[shadow.llm_level] - _R_RANK[evidence_level(shadow.evidence)]) >= 2
    return False


# ---------- LLM 引用證據（C10） ----------
def citable_items(items: Iterable[EvidenceItem]) -> list[EvidenceItem]:
    """可被引用的項目：supports=True 的，加上唯一的反證 url.official。"""
    return [i for i in items if i.supports or i.id == "url.official"]


def numbered_evidence(items: Iterable[EvidenceItem]) -> list[tuple[str, EvidenceItem]]:
    """依序編號 E1…En；決策提示、反方提示與引用驗證都用這一份，編號才會一致。"""
    return [(f"E{n}", item) for n, item in enumerate(citable_items(items), 1)]


def _plain(text: str) -> str:
    """列表裡的 subject 只留可顯示、不含空白的字元（網域名稱本來就不該有別的）。"""
    return "".join(ch for ch in text if ch.isprintable() and not ch.isspace())


def evidence_listing(items: Iterable[EvidenceItem]) -> str:
    """給 LLM 看的證據清單，一行一筆：[E1] url.165 bad.example 強。"""
    rows = numbered_evidence(items)
    if not rows:
        return "（本次沒有可引用的證據）"
    return "\n".join(
        " ".join(p for p in (f"[{code}]", item.id, _plain(item.subject), _STRENGTH_LABEL[item.strength]) if p)
        for code, item in rows
    )


def _ref_code(ref: str) -> str:
    return ref.strip().strip("[]").strip().upper()


def refs_valid(verdict: Level, refs: Iterable[str], items: Iterable[EvidenceItem]) -> bool:
    """LLM 的 R3 引用是否有效：判 extreme_danger／high_risk、evidence_refs 非空、每個編號都在本次清單，
    而且至少一個被引用的項目是 supports=True 的 S 或 M（只引用反證不算）。"""
    if verdict not in (Level.EXTREME_DANGER, Level.HIGH_RISK):
        return False
    refs = list(refs)
    if not refs:
        return False
    table = dict(numbered_evidence(items))
    cited: list[EvidenceItem] = []
    for ref in refs:
        item = table.get(_ref_code(ref))
        if item is None:
            return False
        cited.append(item)
    return any(i.supports and i.strength in ("S", "M") for i in cited)
