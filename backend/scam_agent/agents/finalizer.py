"""finalizer：純程式的最後一步（無 LLM）。spec §4.2、§5.1 第 6 步、§7。

彙整最終判定與報告欄位 → 輸出護欄 → 黑名單回寫（唯一的寫入者）→ 組 AnalysisResult、
Markdown／HTML 報告 → 寫入 analyses 表 → 以 Markdown 作為使用者在 adk web 看到的最後一則訊息。
"""
from __future__ import annotations

import json
import logging
from dataclasses import fields as dc_fields
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Mapping

from google.adk.agents import BaseAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.events import Event, EventActions
from google.genai import types
from pydantic import ValidationError

from scam_agent.agents.critic import parse_critic
from scam_agent.agents.decision import LLM_INVALID, compute_shadow, finalize_decision
from scam_agent.config import Settings
from scam_agent.guardrails.output import defang, guard_report
from scam_agent.models import (
    K_ANALYSIS_ID,
    K_CANDIDATE_URLS,
    K_CLIENT_HINTS,
    K_CRITIC,
    K_DECISION,
    K_FAST_PATH,
    K_FAST_PATH_SOURCES,
    K_FINAL,
    K_IMAGE_FINDINGS,
    K_REPORT_FIELDS,
    K_RESULT,
    K_SHADOW,
    K_UNANALYZED,
    AnalysisResult,
    ImageFindings,
    Level,
    ReportFields,
    ShadowAssessment,
    UrlEvidence,
    rank,
)
from scam_agent.report.render import fallback_fields, fast_path_fields, render_html, render_markdown
from scam_agent.rules.blacklist_policy import hosts_to_blacklist, independent_sources, is_strong
from scam_agent.rules.evidence_policy import apply_critic
from scam_agent.rules.rule_engine import aggregate
from scam_agent.storage.db import connect
from scam_agent.tools.blacklist import expiry_after, write_entry
from scam_agent.tools.ledger import build_all, hop_key

log = logging.getLogger(__name__)

# analyses.settings_json 只放開關與模型名稱（不含金鑰、不含路徑）
_SETTINGS_FIELDS = tuple(
    f.name
    for f in dc_fields(Settings)
    if f.name in ("agent_mode", "rule_floor", "edge_precheck", "critic_enabled")
    or f.name.startswith("guard_")
    or f.name.startswith("model_")
)


def _str_list(v: Any) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def settings_summary(settings: Settings) -> dict[str, Any]:
    return {name: getattr(settings, name) for name in _SETTINGS_FIELDS}


# ---------- 判定 ----------
def _skip_unchecked(state: Mapping, urls: list[UrlEvidence]) -> list[UrlEvidence]:
    """fast path：intake 只把命中寫進帳本；沒有紀錄的來源都沒查，標為 skipped（不是 failed、更不是安全）。"""
    out: list[UrlEvidence] = []
    for u in urls:
        hops = [
            h.model_copy(update={
                "intel_165": h.intel_165 if hop_key("165", h.url) in state else "skipped",
                "blacklist": h.blacklist if hop_key("blacklist", h.url) in state else "skipped",
                "web_risk": "skipped",
                "vt_status": "skipped",
            })
            for h in u.hops
        ]
        page = u.page.model_copy(update={"fetch_status": "skipped"})
        out.append(u.model_copy(update={"hops": hops, "page": page, "whois_status": "skipped"}))
    return out


def _final_verdict(state: Mapping, settings: Settings) -> dict:
    final = state.get(K_FINAL)
    if isinstance(final, Mapping):
        return dict(final)
    # 決策步驟沒留下結果（被跳過或中途失敗）：視同 LLM 判讀失敗，由規則決定
    tmp = dict(state)
    tmp[K_DECISION] = None
    finalize_decision(tmp, settings)
    return dict(tmp[K_FINAL])


def _level(v: Any, default: Level | None) -> Level | None:
    try:
        return Level(v)
    except ValueError:
        return default


def _report_fields(raw: Any) -> ReportFields | None:
    try:
        if isinstance(raw, str):
            f = ReportFields.model_validate_json(raw)
        elif isinstance(raw, Mapping):
            f = ReportFields.model_validate(dict(raw))
        else:
            return None
    except ValidationError:
        return None
    return None if f.title == LLM_INVALID else f


def _image_findings(raw: Any) -> ImageFindings | None:
    if not isinstance(raw, Mapping) or not raw:
        return None
    try:
        return ImageFindings.model_validate(dict(raw))
    except ValidationError:
        return None


def _stored_shadow(raw: Any) -> ShadowAssessment | None:
    try:
        return ShadowAssessment.model_validate(dict(raw)) if isinstance(raw, Mapping) else None
    except ValidationError:
        return None


def _shadow_result(state: Mapping, urls: list[UrlEvidence], fast_path: bool) -> ShadowAssessment | None:
    """證據分級影子政策（ev-1）的最終評估：決策步驟算好的影子評估，套用反方審查（apply_critic）。

    fast path 沒有 LLM：直接由帳本算（不加 coverage.llm）。決策步驟沒留下影子評估時視同 LLM 判讀失敗重算。
    任何錯誤都只回 None：影子政策絕不能影響舊判定與報告。
    """
    try:
        if fast_path:
            return compute_shadow(state, urls, None, fast_path=True)
        shadow = _stored_shadow(state.get(K_SHADOW)) or compute_shadow(state, urls, None)
        return apply_critic(shadow, parse_critic(state.get(K_CRITIC)))
    except Exception as e:
        log.warning("shadow assessment skipped: %s", type(e).__name__)
        return None


# ---------- 黑名單 ----------
def _intake_recorded(u: UrlEvidence, host: str) -> bool:
    return any(h.host == host and h.blacklist == "match" for h in u.hops)


def write_blacklist(
    urls: list[UrlEvidence], verdict: Level, brands: list[str], analysis_id: str, fast_path: bool, settings: Settings
) -> list[str]:
    """依 §7 條件寫入；回傳已在黑名單中生效（新寫入或更新命中）的 host。

    來源含 165 或 Web Risk → active，有效期限 SCAM_BLACKLIST_TTL_DAYS 天；其他來源組合 → pending（待人工核准，
    不會命中、不算生效，也不會回傳）。evidence 只放去敏摘要：判定、來源名稱、analysis_id、去活化的最終網址。
    """
    done: list[str] = []
    try:
        conn = connect(settings.db_path)
    except Exception as e:
        log.warning("blacklist write skipped: %s", type(e).__name__)
        return done
    try:
        for u in urls:
            hosts = [h for h in hosts_to_blacklist([u], verdict, brands) if h not in done]
            if not hosts:
                continue
            sources = independent_sources(u, brands)
            strong = is_strong(sources)
            status = "active" if strong else "pending"
            expires_at = expiry_after(settings.blacklist_ttl_days) if strong else None
            evidence = {
                "verdict": verdict.value,
                "sources": sorted(sources),
                "analysis_id": analysis_id,
                "final_url": defang(u.final),
            }
            for host in hosts:
                if fast_path and _intake_recorded(u, host):
                    done.append(host)  # intake 已記過這次命中，不重複累加
                    continue
                if write_entry(
                    conn, host, verdict, evidence, analysis_id, status=status, expires_at=expires_at
                ) in ("written", "updated"):
                    done.append(host)
    except Exception as e:  # 黑名單失敗不能讓使用者拿不到報告
        log.warning("blacklist write failed: %s", type(e).__name__)
    finally:
        conn.close()
    return done


def save_analysis(result: AnalysisResult, settings: Settings) -> None:
    try:
        conn = connect(settings.db_path)
    except Exception as e:
        log.warning("analyses write skipped: %s", type(e).__name__)
        return
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO analyses (analysis_id, created_at, verdict, result_json, report_html, settings_json)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    result.analysis_id,
                    (result.created_at or datetime.now(timezone.utc)).isoformat(),
                    result.verdict.value,
                    result.model_dump_json(),
                    result.report_html,
                    json.dumps(settings_summary(settings), ensure_ascii=False),
                ),
            )
    except Exception as e:
        log.warning("analyses write failed: %s", type(e).__name__)
    finally:
        conn.close()


# ---------- 組裝 ----------
def finalize(state: Mapping, settings: Settings, analysis_id: str) -> AnalysisResult:
    fast_path = bool(state.get(K_FAST_PATH))
    unanalyzed = _str_list(state.get(K_UNANALYZED))
    urls = build_all(state, _str_list(state.get(K_CANDIDATE_URLS)))
    findings = _image_findings(state.get(K_IMAGE_FINDINGS))

    if fast_path:
        urls = _skip_unchecked(state, urls)
        verdict = Level.EXTREME_DANGER
        confidence = "high"
        floor = aggregate(urls, len(unanalyzed))
        overridden = llm_failed = False
        report = fast_path_fields(_str_list(state.get(K_FAST_PATH_SOURCES)))
        reasons = list(report.evidence)
    else:
        final = _final_verdict(state, settings)
        verdict = _level(final.get("verdict"), Level.UNKNOWN)
        confidence = final.get("confidence") if isinstance(final.get("confidence"), str) else "low"
        floor = _level(final.get("rule_floor"), None)
        overridden = bool(final.get("llm_overridden_by_rule"))
        llm_failed = bool(final.get("llm_failed"))
        reasons = _str_list(final.get("reasons"))
        # 報告沒產生，或任何一步 AI（看圖、決策）沒完成：一律用謹慎固定文案，不說「沒看到問題」。
        # 報告 LLM 只看到部分結果，寫出的安心文案會誤導，所以 llm_failed 時不採用它。
        # 圖片讀不出內容時同理：報告 LLM 沒有東西可寫，容易編出「內容正常」。
        skip_llm_report = llm_failed or bool(final.get("image_unreadable"))
        llm_report = None if skip_llm_report else _report_fields(state.get(K_REPORT_FIELDS))
        report = llm_report or fallback_fields(verdict, reasons, cautious=True)

    if settings.guard_output:
        # 固定文案的標題就是等級標籤，guard_report 不會再加前綴；內容欄位（理由可能來自 LLM）照樣清理
        report = guard_report(report, verdict)

    brands = findings.brands_mentioned if findings else []
    # 未經驗證的用戶端提示（ruleHits、localRisk）會進決策 LLM 的上下文，可能左右它的判定；
    # 有提示時，黑名單只看「證據推出的規則地板」，LLM 的判定不能成為寫入的依據。
    blacklist_verdict = verdict
    if state.get(K_CLIENT_HINTS) and not fast_path:
        basis = floor if floor is not None else Level.UNKNOWN
        blacklist_verdict = basis if rank(basis) < rank(verdict) else verdict
    hosts = write_blacklist(urls, blacklist_verdict, brands, analysis_id, fast_path, settings)

    result = AnalysisResult(
        analysis_id=analysis_id,
        verdict=verdict,
        confidence=confidence,
        rule_floor=floor,
        llm_overridden_by_rule=overridden,
        llm_failed=llm_failed,
        fast_path=fast_path,
        urls=urls,
        unanalyzed_urls=unanalyzed,
        image_findings=findings,
        reasons=reasons,
        report=report,
        report_markdown="",
        report_html="",
        blacklist_action="written" if hosts else "skipped_insufficient_evidence",
        blacklisted_hosts=hosts,
        created_at=datetime.now(timezone.utc),
        shadow=_shadow_result(state, urls, fast_path),
    )
    result = result.model_copy(update={"report_markdown": render_markdown(result), "report_html": render_html(result)})
    save_analysis(result, settings)
    return result


def emergency_result(state: Mapping, settings: Settings, analysis_id: str) -> AnalysisResult:
    """最後防線：finalize 中途出錯時仍要給使用者一份報告。

    能算出規則地板後的等級就用它，否則 unknown；不寫黑名單；報告用固定文案。
    """
    verdict, reasons, llm_failed = Level.UNKNOWN, [], True
    try:
        if state.get(K_FAST_PATH):
            verdict, llm_failed = Level.EXTREME_DANGER, False
        else:
            final = _final_verdict(state, settings)
            verdict = _level(final.get("verdict"), Level.UNKNOWN)
            reasons = _str_list(final.get("reasons"))
            llm_failed = bool(final.get("llm_failed"))
    except Exception as e:
        log.warning("finalizer fallback verdict failed: %s", type(e).__name__)
    report = fallback_fields(verdict, reasons, cautious=True)
    try:
        if settings.guard_output:
            report = guard_report(report, verdict)
    except Exception as e:
        log.warning("finalizer fallback guard failed: %s", type(e).__name__)
        report = fallback_fields(verdict, [], cautious=True)
    result = AnalysisResult(
        analysis_id=analysis_id,
        verdict=verdict,
        confidence="low",
        rule_floor=None,
        llm_overridden_by_rule=False,
        llm_failed=llm_failed,
        fast_path=bool(state.get(K_FAST_PATH)),
        urls=[],
        unanalyzed_urls=[],
        image_findings=None,
        reasons=list(report.evidence),
        report=report,
        report_markdown="",
        report_html="",
        blacklist_action="skipped_insufficient_evidence",
        blacklisted_hosts=[],
        created_at=datetime.now(timezone.utc),
    )
    result = result.model_copy(update={"report_markdown": render_markdown(result), "report_html": render_html(result)})
    save_analysis(result, settings)
    return result


class FinalizerAgent(BaseAgent):
    settings: Settings

    def __init__(self, *, settings: Settings, name: str = "finalizer", **kwargs: Any):
        super().__init__(name=name, settings=settings, **kwargs)

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = ctx.session.state
        analysis_id = state.get(K_ANALYSIS_ID) or ctx.invocation_id
        try:
            result = finalize(state, self.settings, analysis_id)
        except Exception as e:  # 最後防線：只記例外型別（訊息可能含使用者資料）
            log.error("finalizer failed, using fallback report: %s", type(e).__name__)
            result = emergency_result(state, self.settings, analysis_id)
        yield Event(
            author=self.name,
            invocation_id=ctx.invocation_id,
            branch=ctx.branch,
            content=types.Content(role="model", parts=[types.Part(text=result.report_markdown)]),
            actions=EventActions(state_delta={K_RESULT: result.model_dump(mode="json")}),
        )
