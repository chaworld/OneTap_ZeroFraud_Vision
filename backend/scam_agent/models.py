"""判定等級、證據模型與 session state 鍵名。"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Iterable, Literal

from pydantic import BaseModel, Field, field_validator


class Level(str, Enum):
    SAFE = "safe"
    CONTENT_ONLY = "content_only"
    UNKNOWN = "unknown"
    POTENTIAL_RISK = "potential_risk"
    HIGH_RISK = "high_risk"
    EXTREME_DANGER = "extreme_danger"


_RANK = {
    Level.SAFE: 0,
    Level.CONTENT_ONLY: 1,
    Level.UNKNOWN: 1,
    Level.POTENTIAL_RISK: 2,
    Level.HIGH_RISK: 3,
    Level.EXTREME_DANGER: 4,
}

LEVEL_LABELS: dict[Level, str] = {
    Level.EXTREME_DANGER: "極度危險",
    Level.HIGH_RISK: "高度風險",
    Level.POTENTIAL_RISK: "潛在風險",
    Level.UNKNOWN: "新或未知網站",
    Level.SAFE: "安全",
    Level.CONTENT_ONLY: "圖片內容分析",
}


def rank(level: Level) -> int:
    return _RANK[level]


def most_severe(levels: Iterable[Level]) -> Level | None:
    best: Level | None = None
    for lv in levels:
        if best is None or rank(lv) > rank(best):
            best = lv
    return best


class Intel165Hit(BaseModel):
    """165 名單的一筆命中：來源代號（moi_160055／moi_176455／moda_165027）與該來源的分類（網站性質或仿冒對象）。"""

    source: str
    category: str | None = None


class HopEvidence(BaseModel):
    """預設值刻意是 failed：工具沒被呼叫等同查詢失敗，不得變成安全。"""

    url: str
    host: str
    intel_165: Literal["match", "no_match", "failed", "skipped"] = "failed"
    intel_165_hits: list[Intel165Hit] = Field(default_factory=list)  # intel_165 為 match 時命中的來源；舊資料沒有這欄＝空
    web_risk: str = "failed"  # 威脅類型字串、"clean"、"failed" 或 "skipped"
    vt_status: Literal["report", "not_found", "failed", "skipped"] = "failed"
    vt_positives: int = 0
    vt_total: int = 0
    blacklist: Literal["match", "no_match", "skipped"] = "no_match"
    domain_age_days: int | None = None
    injection_suspected: bool = False
    # crt.sh 憑證透明度：輔助訊號。查詢失敗（預設值）不代表任何事，規則引擎絕不因它變成 unknown（spec §5.4 輔助訊號）
    cert_status: Literal["ok", "failed", "too_many", "skipped"] = "failed"
    cert_age_days: int | None = None  # 最早憑證 not_before 距今天數；too_many／failed 為 None
    first_cert_date: str | None = None  # ISO 日期
    # 仿冒網域偵測（rules/lookalike.py）：命中時是理由文字，沒命中是 None。不是外部情資，不算黑名單來源
    lookalike: str | None = None
    # 仿冒等級："potential"＝只是名稱相同、後綴不同（可能是品牌在他國的合法網域）；其餘（含 None）視為 high
    lookalike_level: Literal["high", "potential"] | None = None
    # 黑名單命中時，該條目當初寫入的獨立來源（evidence_json 的 sources，例如 ["165"]）；影子政策用它判斷是否與 165 同源
    blacklist_sources: list[str] = Field(default_factory=list)


class PageEvidence(BaseModel):
    title: str = ""
    has_password_field: bool = False
    has_card_field: bool = False
    form_action_hosts: list[str] = Field(default_factory=list)
    # blocked＝本系統安全檢查不允許連線；blocked_by_site＝網站的防機器人機制拒絕；empty＝讀到但沒有文字內容
    fetch_status: Literal["ok", "blocked", "blocked_by_site", "empty", "failed", "skipped"] = "failed"
    http_status: int | None = None
    content_type: str | None = None


class UrlEvidence(BaseModel):
    input: str
    redirect_chain: list[str]
    final: str
    hops: list[HopEvidence]
    page: PageEvidence
    whois_status: Literal["ok", "failed", "skipped"] = "failed"
    # 轉址鏈解析狀態（帳本的 chain 紀錄）：ok/blocked/failed/too_many_redirects；沒有紀錄＝failed
    chain_status: str = "failed"


class ImageFindings(BaseModel):
    ocr_summary: str = ""
    urls: list[str] = Field(default_factory=list)
    scam_tactics: list[str] = Field(default_factory=list)
    brands_mentioned: list[str] = Field(default_factory=list)


class DecisionOutput(BaseModel):
    verdict: Level
    confidence: Literal["high", "medium", "low"]
    reasons: list[str]
    # 判 extreme_danger／high_risk 時引用的證據編號（E1…）；只供影子政策驗證，不影響舊判定。
    # 格式不對一律當成沒有引用，不能讓這個選填欄位把原本合法的判定整份弄成無效
    evidence_refs: list[str] = Field(default_factory=list)

    @field_validator("evidence_refs", mode="before")
    @classmethod
    def _lenient_refs(cls, v: Any) -> list[str]:
        return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


class ReportFields(BaseModel):
    emoji: str
    title: str
    summary: str
    evidence: list[str]
    recommendation: str
    site_description: str


class SingleOutput(DecisionOutput):
    report: ReportFields


# ---------- 證據分級影子政策 ev-1（只寫進新欄位，不影響上面的 6 級判定） ----------
RLevel = Literal["R0", "R1", "R2", "R3", "U"]
EvidenceFamily = Literal["url_intel", "domain_attr", "page", "content", "coverage", "llm"]
EvidenceStrength = Literal["S", "M", "W", "G"]  # 強／中／弱／缺口
EvidenceStatus = Literal["decided", "undetermined"]


class EvidenceItem(BaseModel):
    id: str  # 證據項目代號，例如 url.165、domain.young.whois、content.transfer
    family: EvidenceFamily
    strength: EvidenceStrength
    supports: bool = True  # False＝反證
    provenance: str = ""  # 同源鍵
    subject: str = ""  # 網域，或 "text"
    observed_at: str = ""  # ISO 8601（本次分析時間）


class CriticOutput(BaseModel):
    counter_evidence: list[str] = Field(default_factory=list)
    missing_checks: list[str] = Field(default_factory=list)
    suggests_downgrade: bool = False


class ShadowAssessment(BaseModel):
    policy_version: Literal["ev-1"] = "ev-1"
    r_level: RLevel
    evidence_status: EvidenceStatus
    evidence: list[EvidenceItem] = Field(default_factory=list)
    llm_level: RLevel | None = None
    llm_refs_valid: bool = False
    critic: CriticOutput | None = None
    critic_applied: bool = False


class AnalysisResult(BaseModel):
    analysis_id: str
    verdict: Level
    confidence: str
    rule_floor: Level | None
    llm_overridden_by_rule: bool
    llm_failed: bool
    fast_path: bool
    urls: list[UrlEvidence]
    unanalyzed_urls: list[str]
    image_findings: ImageFindings | None
    reasons: list[str]
    report: ReportFields
    report_markdown: str
    report_html: str
    blacklist_action: Literal["written", "skipped_insufficient_evidence", "skipped_disabled"]
    blacklisted_hosts: list[str]
    # 分析建立時間（UTC），與 analyses 表的 created_at 同一個值；舊紀錄沒有這個欄位
    created_at: datetime | None = None
    # 這次判讀有沒有用到備援模型（SCAM_FALLBACK_MODEL）；由 runner 在跑完後填入，不在 analyses 紀錄裡
    fallback_used: bool = False
    # 證據分級影子政策（ev-1）的評估；只供觀察，不改動 verdict／report。舊紀錄與緊急備援結果沒有這個欄位
    shadow: ShadowAssessment | None = None


K_ANALYSIS_ID = "analysis_id"
K_MASKED_TEXT = "masked_text"
K_CANDIDATE_URLS = "candidate_urls"
K_TEXT_URLS = "text_urls"  # 來自使用者文字（不是截圖）的網址；只有截圖網址時不得判 safe
K_UNANALYZED = "unanalyzed_urls"
K_FAST_PATH = "fast_path"
K_FAST_PATH_SOURCES = "fast_path_sources"
K_PII_FOUND = "pii_found"
K_HAS_IMAGE = "has_image"
K_IMAGE_FINDINGS = "image_findings"
K_IMAGE_FAILED = "image_failed"  # 有圖但看圖的模型沒完成（例外或輸出壞掉）：不得當成「看過、沒問題」
K_IMAGE_UNREADABLE = "image_unreadable"  # 看圖模型有輸出，但讀不出可分析的內容：沒有網址時不得當成「內容正常」
K_RECON = "recon_results"  # url_recon_agent（LLM）依證據寫的分析摘要
K_INTEL = "intel_results"  # threat_intel_agent（LLM）依證據寫的分析摘要
K_RECON_EVIDENCE = "recon_evidence_status"  # 程式查證 recon_evidence 的完成訊息
K_INTEL_EVIDENCE = "intel_evidence_status"  # 程式查證 intel_evidence 的完成訊息
K_DECISION = "decision"
K_FINAL = "final_verdict"
K_REPORT_FIELDS = "report_fields"
K_SHADOW = "shadow_assessment"  # 決策步驟算出的影子評估（套用反方之前）；finalizer 套用 apply_critic 後寫進 AnalysisResult
K_CRITIC = "critic_output"  # critic_agent（LLM，預設關閉）的反方審查結果
K_SINGLE = "single_output"
K_CLIENT_HINTS = "client_hints"  # App 送來的未經驗證提示（ruleHits、localRisk）；只能讓判讀更謹慎
K_RESULT = "analysis_result"
