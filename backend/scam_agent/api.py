"""給 App 呼叫的 HTTP API（FastAPI）。

App 端的 CloudAnalysisService 把地端層的 EscalationContext 用 JSON 送到 POST /analyze，
這裡跑完整的多代理人判讀，回傳 App 的 CloudAnalysisResult 格式（report＝RiskReport）。

啟動：python -m scam_agent.api（預設 0.0.0.0:8080，可用 .env 的 SCAM_API_HOST／SCAM_API_PORT 改）。
同一時間最多分析 SCAM_MAX_CONCURRENCY 個請求（預設 1），其餘排隊；排超過 SCAM_MAX_QUEUE_WAIT_S 回 503。

存取保護：/analyze、/v1/analyze、/v1/feedback 都要帶 X-API-Key（SCAM_API_KEYS），缺少或錯誤回 401；
每個用戶端（金鑰＋IP）每分鐘最多 SCAM_RATE_LIMIT_PER_MIN 次，超過回 429（在排隊之前檢查）。/health 不需要驗證；
/health/ready（就緒檢查）要金鑰，限流計數與分析分開。
刻意不開 CORS（不給瀏覽器呼叫）：不加 CORSMiddleware。
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field, field_validator

from scam_agent import config as _config
from scam_agent.agents.decision import LLM_INVALID
from scam_agent.agents.intake import extract_urls
from scam_agent.agents.rate_limit import deadline_scope
from scam_agent.config import Settings, get_settings
from scam_agent.guardrails.output import defang, strip_links
from scam_agent.guardrails.pii import mask_pii
from scam_agent.models import (
    LEVEL_LABELS,
    AnalysisResult,
    EvidenceFamily,
    EvidenceStatus,
    EvidenceStrength,
    HopEvidence,
    Intel165Hit,
    Level,
    RLevel,
    ShadowAssessment,
)
from scam_agent.observability import RequestContextMiddleware, setup_access_log
from scam_agent.readiness import collect_checks, is_ready
from scam_agent.rules.blacklist_policy import blocked_hosts
from scam_agent.rules.rule_engine import is_young_domain
from scam_agent.runner import run_case
from scam_agent.security import (
    RATE_LIMITED_MESSAGE,
    UNAUTHORIZED_MESSAGE,
    AuthConfigError,
    ClientId,
    RateLimiter,
    auth_enforced,
    check_auth_config,
    client_hash,
    client_ip,
    match_key,
)
from scam_agent.storage.db import connect
from scam_agent.storage.retention import retention_loop
from scam_agent.tools import vpn_enroll
from scam_agent.tools.intel_165 import refresh_loop as intel_165_refresh_loop

log = logging.getLogger(__name__)

SUBJECT_LIMIT = 60  # 與 App 的 RiskReport.subjectLimit 相同


# ---------- 輸入：App 的 EscalationContext ----------
_SCHEME_PREFIX = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_HOST_PORT = re.compile(r"^[^:/?#\s]+:\d+(?:[/?#]|$)")


def _is_allowed_url(raw: str) -> bool:
    """只接受 http／https 網址，或不含 scheme 的網域（www.example.com、example.com/path、host:8080）。

    javascript:、data:、file:、vbscript:、ftp: 等不是網站，不該丟進查證流程。
    """
    v = raw.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in v):
        return False
    m = _SCHEME_PREFIX.match(v)
    if m is None:
        return True
    if v[m.end():].startswith("//"):
        return m.group(1).lower() in ("http", "https")
    return bool(_HOST_PORT.match(v))  # example.com:8080 長得像 scheme，但其實是網域加連接埠


_HINT_STR_MAX = 40
_MAX_RULE_HITS = 20


class RuleHit(BaseModel):
    """手機端規則命中（未經驗證的提示）。"""

    id: str
    category: str = ""
    severity: str = ""


def image_b64_limit(max_image_bytes: int) -> int:
    """解碼後 max_image_bytes 對應的 base64 字元數（與 decode_image 的粗估一致）。"""
    return (max_image_bytes // 3 + 2) * 4


_IMAGE_B64_FIELD_MAX = image_b64_limit(_config.DEFAULT_MAX_IMAGE_BYTES) * 4  # 靜態硬上限：預設值的 4 倍


class EscalationContext(BaseModel):
    """App 地端層送上來的內容。欄位名稱沿用 App 原本的寫法；沒列出的欄位會被接受但不使用。

    ruleHits、localRisk、injectionDetected 是未經驗證的用戶端提示：寬鬆解析（格式不對就當沒送，不擋請求），
    而且只能讓判讀更謹慎，不能降低風險、也不影響黑名單寫入。
    """

    model_config = ConfigDict(extra="allow")

    schemaVersion: int = Field(1, description="請求格式版本（給日後相容用）；預設 1")
    appVersion: str | None = Field(None, max_length=64, description="App 版本字串（僅供紀錄）")

    inputKind: Literal["url", "qr", "image", "text"] = Field(
        description="輸入種類：url（手動網址）、qr（QR Code）、image、text"
    )
    maskedText: str = Field(
        "", description="已在手機上遮蔽個資的文字；字元數上限 SCAM_MAX_TEXT_CHARS（預設 8000），超過回 422"
    )
    urls: list[str] = Field(
        default_factory=list,
        description="抽出的網址；只接受 http／https 或不含 scheme 的網域；個數上限 SCAM_MAX_REQUEST_URLS（預設 10），超過回 422",
    )
    imageBase64: str | None = Field(
        None,
        max_length=_IMAGE_B64_FIELD_MAX,  # 靜態上限（依預設 3 MB 估）；實際依設定的檢查在 _image_b64_within_limit
        description="原圖的 base64（JPEG、PNG、WebP 或 HEIC，解碼後上限見 SCAM_MAX_IMAGE_BYTES，預設 3 MB）；只有手機讀不出文字時才附"
    )

    ruleHits: list[RuleHit] = Field(default_factory=list, description="手機端規則命中（未經驗證的提示）")
    localRisk: Literal["low", "medium", "high"] | None = Field(None, description="手機端的風險判斷（未經驗證的提示）")
    injectionDetected: bool | None = Field(None, description="手機端偵測到內容含有操控 AI 的指令")

    @field_validator("imageBase64")
    @classmethod
    def _image_b64_within_limit(cls, v: str | None) -> str | None:
        # 依 SCAM_MAX_IMAGE_BYTES 的 base64 長度再加一點餘裕；剛好超過上限的仍交給 decode_image 回 413
        if v is not None and len(v) > image_b64_limit(get_settings().max_image_bytes) + 4096:
            raise ValueError("imageBase64 太長")
        return v

    @field_validator("maskedText")
    @classmethod
    def _text_within_limit(cls, v: str) -> str:
        limit = get_settings().max_text_chars
        if len(v) > limit:
            raise ValueError(f"maskedText 超過 {limit} 字元上限")
        return v

    @field_validator("ruleHits", mode="before")
    @classmethod
    def _lenient_rule_hits(cls, v: Any) -> list[dict[str, str]]:
        if not isinstance(v, list):
            return []
        hits: list[dict[str, str]] = []
        for item in v[:_MAX_RULE_HITS * 10]:  # 格式不對的略過；先限制掃描量，再留前 _MAX_RULE_HITS 筆
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                hits.append({k: str(item.get(k) or "")[:_HINT_STR_MAX] for k in ("id", "category", "severity")})
        return hits[:_MAX_RULE_HITS]

    @field_validator("localRisk", mode="before")
    @classmethod
    def _lenient_local_risk(cls, v: Any) -> str | None:
        return v if v in ("low", "medium", "high") else None

    @field_validator("injectionDetected", mode="before")
    @classmethod
    def _lenient_injection(cls, v: Any) -> bool | None:
        return v if isinstance(v, bool) else None

    @field_validator("urls")
    @classmethod
    def _urls_must_be_web(cls, v: list[str]) -> list[str]:
        limit = get_settings().max_request_urls
        if len(v) > limit:
            raise ValueError(f"urls 最多 {limit} 個")
        for u in v:
            if u.strip() and not _is_allowed_url(u):
                raise ValueError("urls 只接受 http、https 網址或不含 scheme 的網域")
        return v


# ---------- 輸出：App 的 CloudAnalysisResult ----------
ReasonKind = Literal["blacklist", "phrase", "domain", "url", "injection", "content", "reputation", "other"]


class Reason(BaseModel):
    kind: ReasonKind = Field(
        description="理由種類：blacklist（名單命中）、reputation（外部信譽標記）、domain（網域特徵）、"
        "injection（網頁含操控指令）、phrase（詐騙話術）、content（內容分析的文字理由）、url、other"
    )
    text: str


class RiskReport(BaseModel):
    id: str = Field(description="報告 ID（UUID）；同一次分析永遠相同")
    createdAt: str = Field(description="分析時間，ISO 8601、UTC，例如 2026-10-24T14:03:05Z")
    level: Literal["safe", "suspicious", "danger"]
    headline: str = Field(description="一句話結論")
    reasons: list[Reason]
    advice: list[str]
    noRecord: bool = Field(description="查無紀錄，介面要明說「不代表安全」")
    source: Literal["cloud"] = "cloud"
    subject: str = Field(description="被檢查的網址（已去活化）或內容摘要")


class ShadowEvidenceOut(BaseModel):
    id: str = Field(description="證據項目代號，例如 url.165、domain.young.whois、content.transfer")
    family: EvidenceFamily
    strength: EvidenceStrength = Field(description="S 強、M 中、W 弱、G 缺口")
    supports: bool = Field(description="false＝反證")
    provenance: str = Field(description="同源鍵")
    subject: str = Field(description="網域，或 text")
    observedAt: str = Field(description="本次分析時間，ISO 8601")


class ShadowCriticOut(BaseModel):
    counterEvidence: list[str]
    missingChecks: list[str]
    suggestsDowngrade: bool


class ShadowOut(BaseModel):
    """證據分級影子政策（ev-1）的評估；只供觀察與比對，不影響 report.level 與其他欄位。"""

    policyVersion: Literal["ev-1"]
    rLevel: RLevel = Field(description="R0 未發現明顯風險、R1 低度可疑、R2 中度風險、R3 高度風險、U 無法判定")
    evidenceStatus: EvidenceStatus
    evidence: list[ShadowEvidenceOut]
    llmLevel: RLevel | None = Field(description="LLM 判定換算成 R 等級；LLM 失敗或沒有輸出時為 null")
    llmRefsValid: bool = Field(description="LLM 判高風險時引用的證據編號是否有效")
    critic: ShadowCriticOut | None = Field(description="反方審查結果；沒開啟、沒觸發或失敗時為 null")
    criticApplied: bool = Field(description="反方審查是否把 R3 降為 R2")


class Detail(BaseModel):
    """後端原本的判定細節；App 用不到可以忽略。"""

    verdict: Level
    confidence: str
    analysisId: str
    llmFailed: bool
    fastPath: bool
    fallbackUsed: bool = Field(
        False, description="這次判讀有沒有改用備援模型（SCAM_FALLBACK_MODEL）才拿到回應；沒設備援或主模型正常時為 false"
    )
    shadow: ShadowOut | None = Field(
        None, description="證據分級影子政策（ev-1）的評估；只供觀察，舊欄位的判定不受影響。逾時回應或舊紀錄為 null"
    )


class AnalyzeResponse(BaseModel):
    report: RiskReport
    newBlacklistedURLs: list[str]
    blockedHosts: list[str] = Field(
        default_factory=list,
        description="本次判定為危險、而且證據來自 165、Google Web Risk 或生效中黑名單的主機；沒有就是 []",
    )
    historyKey: str
    detail: Detail


# ---------- 轉換 ----------
_LEVEL_MAP: dict[Level, tuple[str, bool]] = {
    Level.EXTREME_DANGER: ("danger", False),
    Level.HIGH_RISK: ("danger", False),
    Level.POTENTIAL_RISK: ("suspicious", False),
    Level.UNKNOWN: ("suspicious", True),
    Level.SAFE: ("safe", False),
    Level.CONTENT_ONLY: ("safe", False),
}


def to_frontend_level(verdict: Level) -> tuple[str, bool]:
    """後端 6 級 → App 的 3 級（safe／suspicious／danger）與查無紀錄標記。"""
    return _LEVEL_MAP[verdict]


def compose_text(masked_text: str, urls: list[str]) -> str:
    """App 抽出的網址若不在文字裡，附在後面，確保後端也會查證。"""
    lines = [masked_text.strip()] if masked_text.strip() else []
    lines += [u for u in urls if u and u not in masked_text]
    return "\n".join(lines)


def history_key(input_kind: str, urls: list[str]) -> str:
    """與 App 的歷史紀錄鍵一致：有網址用網址，否則用「圖片／文字內容分析」。"""
    if urls:
        return urls[0]
    return "圖片內容分析" if input_kind == "image" else "文字內容分析"


def subject(input_kind: str, masked_text: str, urls: list[str]) -> str:
    raw = defang(urls[0]) if urls else (masked_text or ("截圖" if input_kind == "image" else ""))
    line = " ".join(s.strip() for s in raw.splitlines() if s.strip())
    return line if len(line) <= SUBJECT_LIMIT else line[: SUBJECT_LIMIT - 1] + "…"


# 沒有可用的標題時，依「判定等級＋有無網址＋輸入類型」挑一句白話（不含等級名稱、驚嘆號與「AI」）。
# 沒有網址時不能出現「網站」：文字與截圖不一定跟網站有關。
_GENERIC_WITH_URL: dict[Level, str] = {
    Level.EXTREME_DANGER: "這是詐騙網站，立刻停止操作",
    Level.HIGH_RISK: "很可能是詐騙網站，不要點連結",
    Level.POTENTIAL_RISK: "這個網站有可疑之處，先查證",
    Level.UNKNOWN: "查不到這個網站的紀錄，先別點",
    Level.CONTENT_ONLY: "沒有發現明顯的詐騙特徵",
    Level.SAFE: "沒有發現這個網站的風險紀錄",
}
_GENERIC_NO_URL: dict[Level, str] = {
    Level.EXTREME_DANGER: "很可能是詐騙，不要照做",
    Level.HIGH_RISK: "很可能是詐騙，不要照做",
    Level.POTENTIAL_RISK: "內容有可疑之處，先查證再行動",
    Level.UNKNOWN: "無法確認這則內容，先別照做",
    Level.CONTENT_ONLY: "沒有發現明顯的詐騙特徵",
    Level.SAFE: "沒有發現明顯的詐騙特徵",
}
_GENERIC_IMAGE_NO_URL: dict[Level, str] = {
    Level.UNKNOWN: "無法確認這張圖片的內容，先別照做",
    Level.CONTENT_ONLY: "這張圖片沒有發現明顯的詐騙特徵",
}
_LEVEL_LABEL_TEXTS = frozenset(LEVEL_LABELS.values())
_EXCLAMATION = str.maketrans("", "", "!！")


def generic_headline(verdict: Level, has_urls: bool, input_kind: str) -> str:
    if has_urls:
        return _GENERIC_WITH_URL[verdict]
    if input_kind == "image" and verdict in _GENERIC_IMAGE_NO_URL:
        return _GENERIC_IMAGE_NO_URL[verdict]
    return _GENERIC_NO_URL[verdict]


def _headline(title: str, verdict: Level, has_urls: bool, input_kind: str) -> str:
    # 報告標題是「等級｜結論」；App 另外顯示等級，headline 只留結論
    text = title.split("｜", 1)[1] if "｜" in title else title
    text = text.translate(_EXCLAMATION).strip()
    # 標題就是等級標籤（固定文案或被護欄換掉）、是 fallback 標記或空白：等級標籤是為網址設計的，
    # 文字與截圖會變成「新或未知網站」這種對不上的字眼，改用通用句
    if not text or text in _LEVEL_LABEL_TEXTS or text == LLM_INVALID:
        return generic_headline(verdict, has_urls, input_kind)
    return text


# ---------- 理由 ----------
MAX_REASONS = 4
_KIND_ORDER: tuple[ReasonKind, ...] = ("blacklist", "reputation", "domain", "injection", "phrase")
NEW_DOMAIN_DAYS = 30


_TARGET_MAX_CHARS = 30  # 165027 的仿冒對象描述顯示上限


def _reason_165(hit: Intel165Hit) -> str:
    if hit.source == "moi_176455":
        return "網址已被刑事局依法聲請停止解析（165 涉詐網站）"
    if hit.source == "moda_165027":
        target = (hit.category or "").strip()[:_TARGET_MAX_CHARS]
        base = "網址在數位發展部停止解析的詐騙網址清單中"
        return f"{base}（仿冒：{defang(target)}）" if target else base
    return "網址在 165 詐騙網址名單中"  # moi_160055，以及舊資料沒有來源的命中


def _reasons_165(h: HopEvidence) -> list[str]:
    hits = h.intel_165_hits or [Intel165Hit(source="moi_160055")]
    return list(dict.fromkeys(_reason_165(hit) for hit in hits))


def structured_reasons(r: AnalysisResult) -> list[Reason]:
    """從查證結果與圖片話術產生帶種類的理由，依 kind 排序、去重。"""
    found: list[Reason] = []
    for u in r.urls:
        for h in u.hops:
            if h.intel_165 == "match":
                found += [Reason(kind="blacklist", text=t) for t in _reasons_165(h)]
            if h.blacklist == "match":
                found.append(Reason(kind="blacklist", text="網址在本系統的詐騙黑名單中"))
            if h.web_risk not in ("clean", "failed", "skipped"):
                found.append(Reason(kind="reputation", text="Google 安全瀏覽服務標記為有害網站"))
            if h.vt_positives > 0:
                found.append(Reason(kind="reputation", text=f"VirusTotal 有 {h.vt_positives} 家資安廠商標記為惡意"))
            if h.domain_age_days is not None and h.domain_age_days < NEW_DOMAIN_DAYS:
                found.append(Reason(kind="domain", text=f"網域註冊不到 {NEW_DOMAIN_DAYS} 天"))
            elif is_young_domain(h):
                # 只有 WHOIS 沒有年齡時才補憑證理由（與規則引擎一致）：WHOIS 已經說「註冊不到 30 天」就不再重複
                found.append(Reason(kind="domain", text=f"這個網站的 SSL 憑證 {h.cert_age_days} 天前才第一次申請"))
            if h.lookalike:
                found.append(Reason(kind="domain", text=h.lookalike))
            if h.injection_suspected:
                found.append(Reason(kind="injection", text="網頁內容含有疑似要操控分析結果的指令"))
    if r.image_findings:
        # 話術文字來自模型，照報告的規則去活化（報告中不得有可點擊的可疑網址）
        found += [Reason(kind="phrase", text=defang(t)) for t in r.image_findings.scam_tactics if t.strip()]
    ordered = sorted(found, key=lambda x: _KIND_ORDER.index(x.kind))  # type: ignore[arg-type]
    return list({(x.kind, x.text): x for x in ordered}.values())


def build_reasons(r: AnalysisResult) -> list[Reason]:
    """結構化理由在前，再補上報告的文字理由（kind=content），去重後最多 4 條。"""
    structured = structured_reasons(r)
    # report.evidence 已過護欄；退回 r.reasons 時是 LLM 原文，要先拿掉連結、去活化網址、遮蔽個資
    evidence = [e for e in r.report.evidence if e.strip()] or [
        mask_pii(defang(strip_links(x)))[0] for x in r.reasons if x.strip()
    ]
    # 地端預篩命中時，固定文案的證據與結構化理由是同一件事，不重複列
    content = [] if (r.fast_path and structured) else [Reason(kind="content", text=e) for e in evidence]
    merged: dict[str, Reason] = {}
    for reason in [*structured, *content]:
        merged.setdefault(reason.text, reason)
    return list(merged.values())[:MAX_REASONS]


# ---------- 報告 ID 與時間 ----------
_REPORT_ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "onetap-zerofraud-vision")


def report_id(analysis_id: str) -> str:
    """同一次分析永遠得到同一個 ID。"""
    return str(uuid.uuid5(_REPORT_ID_NAMESPACE, analysis_id))


def iso_utc(moment: datetime | None) -> str:
    """ISO 8601、UTC、秒為單位、以 Z 結尾；沒有時間的舊紀錄用現在。"""
    dt = (moment or datetime.now(timezone.utc))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- 地端提示：只能提高謹慎，不能降低 ----------
INJECTION_HINT_REASON = "手機端偵測到內容含有疑似要操控分析結果的指令"
LOCAL_HIGH_RISK_REASON = "手機端偵測到高風險跡象，建議再確認"
LOCAL_HIGH_RISK_ADVICE = "請先不要點擊連結或依照內容操作；有疑問請撥打 165 反詐騙專線查證。"
_LEADING_KINDS = ("blacklist", "reputation", "domain")


def _with_injection_reason(reasons: list[Reason]) -> list[Reason]:
    """確保有一條 kind=injection 的理由（已有就不重複）；受 MAX_REASONS 限制時擠掉最後一條。"""
    if any(x.kind == "injection" for x in reasons):
        return reasons
    new = Reason(kind="injection", text=INJECTION_HINT_REASON)
    at = next((i for i, x in enumerate(reasons) if x.kind not in _LEADING_KINDS), len(reasons))
    merged = [*reasons[:at], new, *reasons[at:]]
    while len(merged) > MAX_REASONS:
        del merged[max(i for i, x in enumerate(merged) if x is not new)]
    return merged


def apply_client_hints(resp: AnalyzeResponse, ctx: EscalationContext) -> AnalyzeResponse:
    """套用未經驗證的用戶端提示。只往更謹慎的方向改：
    injectionDetected → 補一條 injection 理由；localRisk=high 而雲端結果是 safe → 改成 suspicious。
    絕不把任何結果降級或改成 safe，也不碰黑名單。
    """
    report = resp.report
    if ctx.injectionDetected:
        report = report.model_copy(update={"reasons": _with_injection_reason(report.reasons)})
    if ctx.localRisk == "high" and report.level == "safe":
        has_urls = bool(extract_urls(compose_text(ctx.maskedText, ctx.urls)))
        report = report.model_copy(update={
            "level": "suspicious",
            "headline": generic_headline(Level.POTENTIAL_RISK, has_urls, ctx.inputKind),
            "reasons": [Reason(kind="other", text=LOCAL_HIGH_RISK_REASON), *report.reasons][:MAX_REASONS],
            "advice": [LOCAL_HIGH_RISK_ADVICE],
        })
    return resp if report is resp.report else resp.model_copy(update={"report": report})


def client_hints(ctx: EscalationContext) -> dict | None:
    """要交給決策 Agent 的提示（ruleHits、localRisk）；沒有就回 None。injectionDetected 只用在回應，不進 prompt。"""
    hints: dict[str, Any] = {}
    if ctx.ruleHits:
        hints["ruleHits"] = [h.model_dump() for h in ctx.ruleHits]
    if ctx.localRisk:
        hints["localRisk"] = ctx.localRisk
    return hints or None


def shadow_out(shadow: ShadowAssessment | None) -> ShadowOut | None:
    """內部的影子評估 → 對外的 camelCase 格式。"""
    if shadow is None:
        return None
    critic = shadow.critic
    return ShadowOut(
        policyVersion=shadow.policy_version,
        rLevel=shadow.r_level,
        evidenceStatus=shadow.evidence_status,
        evidence=[
            ShadowEvidenceOut(
                id=e.id, family=e.family, strength=e.strength, supports=e.supports,
                provenance=e.provenance, subject=e.subject, observedAt=e.observed_at,
            )
            for e in shadow.evidence
        ],
        llmLevel=shadow.llm_level,
        llmRefsValid=shadow.llm_refs_valid,
        critic=None if critic is None else ShadowCriticOut(
            counterEvidence=critic.counter_evidence, missingChecks=critic.missing_checks,
            suggestsDowngrade=critic.suggests_downgrade,
        ),
        criticApplied=shadow.critic_applied,
    )


def to_response(r: AnalysisResult, ctx: EscalationContext) -> AnalyzeResponse:
    level, no_record = to_frontend_level(r.verdict)
    advice = [r.report.recommendation] if r.report.recommendation.strip() else []
    has_urls = bool(r.urls or r.unanalyzed_urls)
    # 「沒有查到紀錄，不代表安全」講的是網址情資查無紀錄；沒有網址的文字／截圖沒有查過任何紀錄，不提醒
    no_record = no_record and has_urls
    resp = AnalyzeResponse(
        report=RiskReport(
            id=report_id(r.analysis_id),
            createdAt=iso_utc(r.created_at),
            level=level,
            headline=_headline(r.report.title, r.verdict, has_urls, ctx.inputKind),
            reasons=build_reasons(r),
            advice=advice,
            noRecord=no_record,
            subject=subject(ctx.inputKind, ctx.maskedText, ctx.urls),
        ),
        newBlacklistedURLs=r.blacklisted_hosts,
        blockedHosts=blocked_hosts(r.urls, r.verdict),
        historyKey=history_key(ctx.inputKind, ctx.urls),
        detail=Detail(
            verdict=r.verdict, confidence=r.confidence, analysisId=r.analysis_id,
            llmFailed=r.llm_failed, fastPath=r.fast_path, fallbackUsed=r.fallback_used,
            shadow=shadow_out(r.shadow),
        ),
    )
    return apply_client_hints(resp, ctx)


# ---------- 逾時 ----------
TIMEOUT_REASON = "分析逾時，無法確認是否安全"
TIMEOUT_ADVICE = "請先不要點擊連結或依照內容操作；有疑問請撥打 165 反詐騙專線查證。"


def timeout_response(ctx: EscalationContext, text: str) -> AnalyzeResponse:
    """整體期限到了：不回錯誤，回一份謹慎報告（未知，不是安全；spec §2）。

    分析被中途取消，所以不會有黑名單寫入，也沒有 analyses 紀錄。
    """
    analysis_id = str(uuid.uuid4())
    level, no_record = to_frontend_level(Level.UNKNOWN)
    has_urls = bool(extract_urls(text))
    no_record = no_record and has_urls  # 同 to_response：沒有網址就沒有「查無紀錄」可言
    resp = AnalyzeResponse(
        report=RiskReport(
            id=report_id(analysis_id),
            createdAt=iso_utc(None),
            level=level,
            headline=generic_headline(Level.UNKNOWN, has_urls, ctx.inputKind),
            reasons=[Reason(kind="content", text=TIMEOUT_REASON)],
            advice=[TIMEOUT_ADVICE],
            noRecord=no_record,
            subject=subject(ctx.inputKind, ctx.maskedText, ctx.urls),
        ),
        newBlacklistedURLs=[],
        blockedHosts=[],
        historyKey=history_key(ctx.inputKind, ctx.urls),
        detail=Detail(
            verdict=Level.UNKNOWN, confidence="low", analysisId=analysis_id, llmFailed=True, fastPath=False,
        ),
    )
    return apply_client_hints(resp, ctx)


# ---------- 圖片檢查 ----------
_HEIC_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis"}
_HEIF_BRANDS = {b"mif1", b"msf1", b"heif"}


def detect_image_mime(data: bytes) -> str | None:
    """用檔頭（magic bytes）判斷圖片格式；不是 JPEG、PNG、WebP、HEIC 就回 None。"""
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[4:8] == b"ftyp":
        brand = data[8:12]
        if brand in _HEIC_BRANDS:
            return "image/heic"
        if brand in _HEIF_BRANDS:
            return "image/heif"
    return None


def too_large_message(max_bytes: int) -> str:
    mb = max_bytes / (1024 * 1024)
    return f"圖片太大，請先縮小到 {mb:g} MB 以內"


def _too_large(path: str, max_bytes: int) -> HTTPException:
    log.warning("413 %s: 圖片太大", path)  # 只記原因，不記內容
    return HTTPException(413, too_large_message(max_bytes))


def decode_image(b64: str, max_bytes: int, path: str = "/analyze") -> tuple[bytes, str]:
    """base64 → (圖片位元組, mime)。格式錯回 400、太大回 413。"""
    # 先用字串長度粗估，太大的就不必解碼（base64 每 4 字元對應 3 位元組）
    if len(b64) > (max_bytes // 3 + 2) * 4:
        raise _too_large(path, max_bytes)
    try:
        data = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise _bad_request(path, "imageBase64 不是有效的 base64") from None
    if len(data) > max_bytes:
        raise _too_large(path, max_bytes)
    mime = detect_image_mime(data)
    if mime is None:
        raise _bad_request(path, "imageBase64 不是支援的圖片格式")
    return data, mime


def _bad_request(path: str, reason: str, detail: str | None = None) -> HTTPException:
    log.warning("400 %s: %s", path, reason)  # 只記原因，不記內容
    return HTTPException(400, detail or reason)


# ---------- App ----------
@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """啟動時清一次過期資料，之後每 6 小時在背景清一次（見 storage/retention.py）；另有 165 名單的背景更新；關閉時取消背景工作。"""
    tasks = [
        asyncio.create_task(retention_loop(), name="scam-retention"),
        # 165 名單：啟動時背景更新一次（不擋啟動、也不擋請求），之後每 60 分鐘檢查各來源是否到期
        asyncio.create_task(intel_165_refresh_loop(), name="scam-165-refresh"),
    ]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(
    lifespan=_lifespan,
    docs_url=None,  # /docs、/redoc、/openapi.json 由下方自訂路由提供，才能在執行期依 SCAM_DOCS_ENABLED 開關
    redoc_url=None,
    openapi_url=None,
    title="OneTap ZeroFraud Vision 雲端判讀 API",
    description="App 呼叫 POST /v1/analyze（舊路徑 /analyze 相容），"
    "送 EscalationContext、收 CloudAnalysisResult。所有判讀與回報端點都要 X-API-Key。刻意不開 CORS（不給瀏覽器呼叫）。",
)
app.state.model_factory = None  # 測試時換成假的 AI 模型


def _require_docs_enabled() -> None:
    # 關閉時與不存在的路徑一致：404 {"detail":"Not Found"}
    if not get_settings().docs_enabled:
        raise HTTPException(status_code=404, detail="Not Found")


@app.get("/openapi.json", include_in_schema=False)
def _openapi_json() -> JSONResponse:
    _require_docs_enabled()
    return JSONResponse(app.openapi())


@app.get("/docs", include_in_schema=False)
def _swagger_docs() -> HTMLResponse:
    _require_docs_enabled()
    return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} - Swagger UI")


@app.get("/redoc", include_in_schema=False)
def _redoc_docs() -> HTMLResponse:
    _require_docs_enabled()
    return get_redoc_html(openapi_url="/openapi.json", title=f"{app.title} - ReDoc")


class BodySizeLimitMiddleware:
    """純 ASGI：在讀完 body 之前先擋過大請求（Content-Length 超標直接 413；串流則邊收邊累計）。
    上限 = 圖片 base64 長度 + 256 KB（其餘欄位的餘裕）；/v1/line/webhook 也套同一個上限。"""

    EXTRA_BYTES = 256 * 1024

    def __init__(self, app, limit: Callable[[], int] | None = None) -> None:
        self.app = app
        self.limit = limit or (lambda: image_b64_limit(get_settings().max_image_bytes) + self.EXTRA_BYTES)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit()
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        await self._reject(scope, receive, send)
                        return
                except ValueError:
                    pass
                break
        seen = 0
        exceeded = False

        async def guarded_receive():
            nonlocal seen, exceeded
            if exceeded:
                return {"type": "http.request", "body": b"", "more_body": False}
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    exceeded = True  # 不再把後續內容交給應用程式
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def guarded_send(message):
            if not exceeded:  # 超標後應用程式的任何回應都丟掉，改回 413
                await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except Exception:
            if not exceeded:
                raise
        if exceeded:
            await self._reject(scope, receive, send)

    @staticmethod
    async def _reject(scope, receive, send) -> None:
        log.warning("413 %s: 請求內容超過上限", str(scope.get("path", ""))[:80])
        await JSONResponse({"detail": "請求內容太大"}, status_code=413)(scope, receive, send)


app.add_middleware(BodySizeLimitMiddleware)  # 先加＝較內層；RequestContextMiddleware 在外，仍會記 access log

# 請求 ID 與結構化 access log；trust_proxy 在每個請求才讀，與 guard() 的用戶端 IP 判斷一致
app.add_middleware(RequestContextMiddleware, trust_proxy=lambda: _security_settings().trust_proxy)


def _loc(loc: tuple) -> str:
    # 只取欄位位置（不含 "body" 前綴）；位置來自 schema 欄位名或 JSON 位置，不含輸入值
    parts = [str(x)[:40] for x in loc if x != "body"]
    return ".".join(parts) or "body"


@app.exception_handler(RequestValidationError)
async def _log_validation_error(request: Request, exc: RequestValidationError):
    """422：log 印出「哪個欄位、什麼錯」，絕不印輸入值（可能含使用者文字或圖片）；回應維持 FastAPI 預設格式。"""
    detail = "; ".join(f"{_loc(tuple(e.get('loc') or ()))} {e.get('type', '?')}" for e in exc.errors())
    log.warning("422 %s: %s", request.url.path, detail or "?")
    return await request_validation_exception_handler(request, exc)


@app.get("/health", summary="確認後端有開著（不需要金鑰）")
def health() -> dict[str, str]:
    return {"status": "ok"}


# ---------- 存取保護：金鑰驗證與速率限制 ----------
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="SCAM_API_KEYS 裡的任一把金鑰")
_rate_limiter = RateLimiter()
_security_cfg: Settings | None = None


def _security_settings() -> Settings:
    """驗證與限流用的設定：第一次用時讀行程的真實設定並固定下來。

    build_app 每次判讀都會 set_active_settings（切換行程內生效的設定）；金鑰與限流不該跟著被換掉，
    也不受測試替換 api.get_settings 的影響。
    """
    global _security_cfg
    if _security_cfg is None:
        _security_cfg = _config.get_settings()
    return _security_cfg


def reset_security_state() -> None:
    """清空速率限制的計數，並讓下一個請求重新讀驗證設定（測試用）。"""
    global _security_cfg
    _security_cfg = None
    _rate_limiter.reset()


def _unauthorized(request: Request) -> HTTPException:
    log.warning("401 %s: 金鑰缺少或錯誤", request.url.path)  # 只記原因，不記金鑰
    return HTTPException(401, UNAUTHORIZED_MESSAGE)


def guard(bucket: str) -> Callable[..., Awaitable[ClientId]]:
    """產生路由的 dependency：先驗證金鑰（401），再檢查該 bucket 的速率限制（429）。

    dependency 在路由函式之前執行，所以速率限制一定發生在排隊或佔用同時執行名額之前。
    用 async：計數表只在事件迴圈執行緒裡改，不需要鎖。
    analyze 與 feedback 用不同 bucket：計數分開。
    """

    async def dependency(request: Request, provided: str | None = Security(_api_key_header)) -> ClientId:
        settings = _security_settings()
        if auth_enforced(settings):
            key = match_key(provided, settings.api_keys)
            if key is None:
                raise _unauthorized(request)
        else:
            key = ""  # SCAM_AUTH_DISABLED=1：不驗證，仍照 IP 限流
        peer = request.client.host if request.client else None
        ip = client_ip(peer, request.headers.get("x-forwarded-for"), settings.trust_proxy)
        client = ClientId(key=key, ip=ip)
        retry_after = _rate_limiter.check(bucket, client, settings.rate_limit_per_min)
        if retry_after is not None:
            log.warning("429 %s: 超過速率限制", request.url.path)
            raise HTTPException(429, RATE_LIMITED_MESSAGE, headers={"Retry-After": str(retry_after)})
        return client

    return dependency


_gate: tuple[asyncio.AbstractEventLoop, int, asyncio.Semaphore] | None = None


def _concurrency_gate(limit: int) -> asyncio.Semaphore:
    """限制同時執行的判讀數。Semaphore 綁事件迴圈，所以迴圈或上限變了就重建（測試每個案例一個迴圈）。"""
    global _gate
    loop = asyncio.get_running_loop()
    if _gate is None or _gate[0] is not loop or _gate[1] != limit:
        _gate = (loop, limit, asyncio.Semaphore(limit))
    return _gate[2]


BUSY_MESSAGE = "伺服器忙碌，請稍後再試"
BUSY_RETRY_AFTER_S = 10  # 建議 App 隔幾秒再試（Retry-After 標頭）


async def _acquire_slot(gate: asyncio.Semaphore, max_wait_s: float) -> None:
    """排隊等名額；等太久就回 503，讓 App 知道是忙碌而不是分析失敗。這時什麼都還沒開始跑，不會寫任何紀錄。"""
    try:
        async with asyncio.timeout(max_wait_s):
            await gate.acquire()
    except TimeoutError:
        log.warning("analyze queue full: %s", TimeoutError.__name__)
        raise HTTPException(503, BUSY_MESSAGE, headers={"Retry-After": str(BUSY_RETRY_AFTER_S)}) from None


_ANALYZE_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"description": "沒有可分析的內容，或 imageBase64 不是有效的 base64／不是支援的圖片格式（JPEG、PNG、WebP、HEIC）"},
    401: {"description": "X-API-Key 缺少或錯誤；body 為 {\"detail\":\"未授權\"}"},
    413: {"description": "圖片解碼後超過 SCAM_MAX_IMAGE_BYTES（預設 3 MB）"},
    429: {
        "description": "超過每個用戶端的速率限制（SCAM_RATE_LIMIT_PER_MIN，預設每分鐘 10 次）；帶 Retry-After 標頭（整數秒）",
        "headers": {"Retry-After": {"description": "幾秒後可以再試", "schema": {"type": "integer"}}},
    },
    500: {"description": "分析失敗（不含細節）"},
    503: {
        "description": "伺服器忙碌：排隊超過 SCAM_MAX_QUEUE_WAIT_S（預設 15 秒）；帶 Retry-After 標頭（秒）",
        "headers": {"Retry-After": {"description": "建議幾秒後再試", "schema": {"type": "integer"}}},
    },
}


async def _run_analysis(
    ctx: EscalationContext, text: str, image: bytes | None, image_mime: str, settings: Settings
) -> AnalyzeResponse:
    """拿到圖片位元組與 ctx 之後的核心：併發閘、期限、run_case、逾時報告、轉成回應。
    忙碌拋 HTTPException(503)、失敗拋 HTTPException(500)。"""
    # 免費額度的模型同時多個請求會被 429；超過上限的請求在這裡排隊，排太久回 503
    gate = _concurrency_gate(settings.max_concurrency)
    await _acquire_slot(gate, settings.max_queue_wait_s)
    try:
        # 期限從拿到名額才開始算：排隊的時間不該讓一個才剛開始跑的請求立刻被判逾時。
        # 最壞總時間 = 排隊上限 + 整體期限（預設 15 + 100 = 115 秒），小於 App 端逾時 120 秒。
        deadline = asyncio.timeout(settings.request_deadline_s)
        try:
            with deadline_scope(settings.request_deadline_s):  # 模型遇到 429 時用來判斷還等不等得起
                async with deadline:
                    result = await run_case(
                        text, image_bytes=image, image_mime=image_mime,
                        settings=settings, model_factory=app.state.model_factory,
                        client_hints=client_hints(ctx),
                    )
        except TimeoutError:
            if not deadline.expired():
                raise  # 不是我們的期限，而是流程內部的逾時：照一般失敗處理
            log.warning("analyze deadline exceeded: %s", TimeoutError.__name__)
            return timeout_response(ctx, text)
    except Exception as e:
        # 例外訊息可能含使用者內容：只記型別、不回傳細節
        log.error("analyze failed: %s", type(e).__name__)
        raise HTTPException(500, "分析失敗，請稍後再試") from None
    finally:
        gate.release()
    return to_response(result, ctx)


async def _analyze(ctx: EscalationContext, request: Request) -> AnalyzeResponse:
    path = request.url.path
    settings = get_settings()
    image: bytes | None = None
    image_mime = "image/jpeg"
    if ctx.imageBase64:
        image, image_mime = decode_image(ctx.imageBase64, settings.max_image_bytes, path)
    text = compose_text(ctx.maskedText, ctx.urls)
    if not text and not image:
        raise _bad_request(path, "沒有可分析的內容", "沒有可分析的內容：maskedText、urls、imageBase64 至少要有一項")
    return await _run_analysis(ctx, text, image, image_mime, settings)


@app.post(
    "/v1/analyze",
    response_model=AnalyzeResponse,
    operation_id="analyze_v1",
    summary="分析一則可疑訊息或截圖（目前版本）",
    responses=_ANALYZE_RESPONSES,
)
async def analyze_v1(
    ctx: EscalationContext, request: Request, _client: ClientId = Depends(guard("analyze"))
) -> AnalyzeResponse:
    return await _analyze(ctx, request)


@app.post(
    "/analyze",
    response_model=AnalyzeResponse,
    operation_id="analyze_legacy",
    summary="分析一則可疑訊息或截圖（相容別名，行為與 /v1/analyze 相同）",
    responses=_ANALYZE_RESPONSES,
)
async def analyze(
    ctx: EscalationContext, request: Request, _client: ClientId = Depends(guard("analyze"))
) -> AnalyzeResponse:
    return await _analyze(ctx, request)


# ---------- 就緒檢查 ----------
@app.get(
    "/health/ready",
    summary="就緒檢查：資料庫、模型金鑰、165 名單、情資金鑰（要金鑰）",
    responses={
        401: _ANALYZE_RESPONSES[401],
        429: _ANALYZE_RESPONSES[429],
        503: {"description": "db 或 llm_key_configured 為 false（body 仍是同樣格式）"},
    },
)
async def health_ready(_client: ClientId = Depends(guard("ready"))) -> JSONResponse:
    """只回報「有沒有設定」，不輸出任何金鑰內容。限流計數（bucket ready）與分析、回報分開。"""
    checks = await asyncio.to_thread(collect_checks, get_settings())
    ready = is_ready(checks)
    return JSONResponse({"ready": ready, "checks": checks}, status_code=200 if ready else 503)


# ---------- 使用者回報 ----------
FEEDBACK_NOTE_MAX = 500


class FeedbackRequest(BaseModel):
    reportId: uuid.UUID = Field(description="要回報的報告 ID（RiskReport.id）")
    kind: Literal["false_positive", "false_negative", "other"] = Field(
        description="false_positive（誤報）、false_negative（漏報）、other"
    )
    note: str | None = Field(None, max_length=FEEDBACK_NOTE_MAX, description="補充說明，最多 500 字；存入前會先遮蔽個資")


class FeedbackResponse(BaseModel):
    status: Literal["received"] = "received"


def _store_feedback(db_path, report_id_: str, kind: str, note: str | None, client: str) -> None:
    conn = connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO feedback (report_id, kind, note, created_at, client_hash) VALUES (?, ?, ?, ?, ?)",
                (report_id_, kind, note, datetime.now(timezone.utc).isoformat(), client),
            )
    finally:
        conn.close()


@app.post(
    "/v1/feedback",
    status_code=202,
    response_model=FeedbackResponse,
    summary="回報誤報或漏報",
    responses={
        401: _ANALYZE_RESPONSES[401],
        429: _ANALYZE_RESPONSES[429],
        500: {"description": "儲存失敗（不含細節）"},
    },
)
async def feedback(body: FeedbackRequest, client: ClientId = Depends(guard("feedback"))) -> FeedbackResponse:
    note = mask_pii(body.note)[0] if body.note else None  # 使用者可能在說明裡貼了個資：先遮蔽再存
    try:
        await asyncio.to_thread(
            _store_feedback, get_settings().db_path, str(body.reportId), body.kind, note,
            client_hash(client.key, client.ip),
        )
    except Exception as e:
        log.error("feedback store failed: %s", type(e).__name__)
        raise HTTPException(500, "儲存失敗，請稍後再試") from None
    return FeedbackResponse()


# ---------- VPN 裝置註冊 ----------
# App 在手機上產生 WireGuard 金鑰，只送公鑰；私鑰不離開手機。
# 後端驗證 App（金鑰、限流）後，轉給 VPN 主機上的註冊服務（Unix socket），回傳連線設定。
_WG_PUBLIC_KEY = r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$"  # 32 位元組的標準 base64


class VpnDeviceRequest(BaseModel):
    deviceId: str = Field(
        pattern=r"^[A-Za-z0-9_-]{8,64}$",
        description="App 自己產生並保存的裝置 ID（建議 UUID）；同一支手機重新註冊時沿用，才會拿回同一個 VPN 位址",
    )
    publicKey: str = Field(pattern=_WG_PUBLIC_KEY, description="裝置的 WireGuard 公鑰（base64，44 字元）")


class VpnConfigResponse(BaseModel):
    address: str = Field(description="手機的 VPN 位址，例如 10.66.66.2/32")
    serverPublicKey: str = Field(description="VPN 伺服器的公鑰")
    endpoint: str = Field(description="VPN 伺服器位址與埠，例如 203.0.113.10:51820")
    dns: list[str] = Field(description="DNS 伺服器（AdGuard Home）")
    allowedIPs: list[str] = Field(description="要走 VPN 的網段（全部流量）")
    mtu: int
    persistentKeepalive: int = Field(description="保持連線的心跳間隔（秒）")


_VPN_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _ANALYZE_RESPONSES[401],
    429: _ANALYZE_RESPONSES[429],
    503: {"description": "VPN 註冊服務未啟用或暫時無法使用，或裝置數已達上限"},
}


@app.post(
    "/v1/vpn/register",
    response_model=VpnConfigResponse,
    summary="註冊（或換新金鑰）一台手機的 VPN，回傳連線設定",
    responses={
        **_VPN_RESPONSES,
        400: {"description": "公鑰格式不正確（註冊服務檢查）"},
        409: {"description": "這把公鑰已經被其他裝置使用"},
    },
)
async def vpn_register(body: VpnDeviceRequest, _client: ClientId = Depends(guard("vpn"))) -> VpnConfigResponse:
    """同一個 deviceId 再註冊：換掉舊公鑰、沿用原本的 VPN 位址（重裝 App、換金鑰都走這裡）。"""
    try:
        cfg = await vpn_enroll.register(_security_settings().vpn_enroll_socket, body.deviceId, body.publicKey)
    except vpn_enroll.VpnEnrollError as e:
        raise HTTPException(e.status, e.message) from None
    return VpnConfigResponse(**cfg)


@app.post(
    "/v1/vpn/unregister",
    status_code=204,
    summary="取消一台手機的 VPN（公鑰要對得上）",
    responses={**_VPN_RESPONSES, 404: {"description": "找不到這台裝置，或公鑰對不上"}},
)
async def vpn_unregister(body: VpnDeviceRequest, _client: ClientId = Depends(guard("vpn"))) -> None:
    """要帶目前的公鑰：只知道 deviceId 的人不能把別人的手機踢掉。"""
    try:
        await vpn_enroll.unregister(_security_settings().vpn_enroll_socket, body.deviceId, body.publicKey)
    except vpn_enroll.VpnEnrollError as e:
        raise HTTPException(e.status, e.message) from None


def tls_options(settings: Settings) -> dict[str, str]:
    """SCAM_SSL_CERTFILE 與 SCAM_SSL_KEYFILE 要一起設才啟用 HTTPS（直接由 uvicorn 提供 TLS）；都沒設回傳空字典。
    只設一個、或檔案不存在都直接報錯，避免誤以為有加密卻是明文。"""
    cert, key = settings.ssl_certfile, settings.ssl_keyfile
    if not cert and not key:
        return {}
    if not cert or not key:
        raise ValueError("SCAM_SSL_CERTFILE 與 SCAM_SSL_KEYFILE 必須一起設定")
    for name, path in (("SCAM_SSL_CERTFILE", cert), ("SCAM_SSL_KEYFILE", key)):
        if not os.path.isfile(path):
            raise ValueError(f"{name} 指定的檔案不存在")
    return {"ssl_certfile": cert, "ssl_keyfile": key}


def main() -> None:
    import uvicorn

    settings = get_settings()  # 先讀 .env，設定有錯就在啟動時報錯
    try:
        check_auth_config(settings)  # 沒有金鑰又沒明確停用驗證：直接報錯退出；停用時警告一次
    except AuthConfigError as e:
        raise SystemExit(f"啟動失敗：{e}") from None
    host = os.environ.get("SCAM_API_HOST") or "0.0.0.0"
    port = int(os.environ.get("SCAM_API_PORT") or 8080)
    try:
        tls = tls_options(settings)
    except ValueError as e:
        raise SystemExit(f"啟動失敗：{e}") from None
    setup_access_log()  # access log 一行一筆 JSON 輸出到 stdout
    uvicorn.run(app, host=host, port=port, **tls)


if __name__ == "__main__":
    main()
