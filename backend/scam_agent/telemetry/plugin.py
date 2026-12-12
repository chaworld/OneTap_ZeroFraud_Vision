"""TelemetryPlugin：以 ADK Plugin 量測每次判讀（spec §9.1），不改任何 Agent 程式碼。

事件先放在記憶體（以 invocation_id 分組），after_run 一次寫入 telemetry_events；
analysis_id = invocation_id（與 intake 寫入 state 的 analysis_id 相同）。

刻意只記錄名稱、耗時、token 數、成功與否、是否命中快取：
工具參數、工具回傳內容、使用者文字、金鑰一律不寫入任何欄位。
"""
from __future__ import annotations

import json
import logging
import functools
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from google.adk.plugins.base_plugin import BasePlugin

from scam_agent.config import Settings
from scam_agent.models import K_RESULT
from scam_agent.storage.db import connect

log = logging.getLogger(__name__)

_COLUMNS = (
    "analysis_id", "at", "kind", "agent", "name", "duration_ms",
    "prompt_tokens", "output_tokens", "ok", "cache_hit", "extra_json",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ms(start: float) -> int:
    return max(0, round((time.perf_counter() - start) * 1000))


def _never_raise(fn):
    """ADK 2.6.3 的 PluginManager 會把 plugin 例外往上拋、中斷整次判讀；量測絕不能這樣。只記例外型別。"""

    @functools.wraps(fn)
    async def wrapper(self, **kwargs: Any) -> None:
        try:
            await fn(self, **kwargs)
        except Exception as e:
            log.warning("telemetry %s failed: %s", fn.__name__, type(e).__name__)
        return None

    return wrapper


@dataclass
class _Run:
    started: float = field(default_factory=time.perf_counter)
    rows: list[dict] = field(default_factory=list)
    agent_starts: dict[str, float] = field(default_factory=dict)
    model_starts: dict[str, tuple[float, Optional[str]]] = field(default_factory=dict)
    tool_starts: dict[str, float] = field(default_factory=dict)


def tool_ok(result: Any) -> bool:
    """工具結果算成功：是 dict 且沒有錯誤訊息（resolve_url 的結果固定帶 error 欄位，值為 None 時是成功）。"""
    return isinstance(result, dict) and not result.get("error")


# 目前存在的 TelemetryPlugin；record_tool_call 依 invocation_id 找到該次執行的緩衝區
_PLUGINS: "weakref.WeakSet[TelemetryPlugin]" = weakref.WeakSet()


def record_tool_call(
    invocation_id: str,
    agent: Optional[str],
    name: str,
    duration_ms: int,
    ok: bool,
    cache_hit: bool,
) -> None:
    """程式直接呼叫工具（不經 ADK 的 tool callback）時，補記一筆 kind="tool" 的量測列。

    只放進「這次執行已存在」的緩衝區（before_run 建立、after_run 寫入 DB），沒有掛 TelemetryPlugin
    或執行已結束時什麼都不做。只記名稱、耗時、成功與否、是否命中快取；絕不記參數與結果內容。絕不拋例外。
    """
    try:
        for plugin in list(_PLUGINS):
            run = plugin._runs.get(invocation_id)
            if run is None:
                continue
            plugin._add(
                invocation_id, "tool", agent, str(name)[:64],
                duration_ms=max(0, int(duration_ms)), ok=int(bool(ok)), cache_hit=int(bool(cache_hit)),
            )
    except Exception as e:
        log.warning("telemetry record_tool_call failed: %s", type(e).__name__)


class TelemetryPlugin(BasePlugin):
    def __init__(self, settings: Settings):
        super().__init__(name="telemetry")
        self.settings = settings
        self._runs: dict[str, _Run] = {}
        _PLUGINS.add(self)

    # ---------- 共用 ----------
    def _buffer(self, invocation_id: str) -> _Run:
        run = self._runs.get(invocation_id)
        if run is None:
            run = self._runs[invocation_id] = _Run()
        return run

    def _add(self, invocation_id: str, kind: str, agent: Optional[str], name: Optional[str], **values: Any) -> None:
        row = {c: None for c in _COLUMNS}
        row.update(analysis_id=invocation_id, at=_now_iso(), kind=kind, agent=agent, name=name, **values)
        self._buffer(invocation_id).rows.append(row)

    def _flush(self, rows: list[dict]) -> None:
        if not rows:
            return
        try:
            conn = connect(self.settings.db_path)
        except Exception as e:
            log.warning("telemetry write skipped: %s", type(e).__name__)
            return
        try:
            with conn:
                conn.executemany(
                    f"INSERT INTO telemetry_events ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))})",
                    [tuple(r[c] for c in _COLUMNS) for r in rows],
                )
        except Exception as e:  # 量測失敗不能影響判讀
            log.warning("telemetry write failed: %s", type(e).__name__)
        finally:
            conn.close()

    # ---------- run ----------
    @_never_raise
    async def before_run_callback(self, *, invocation_context: Any) -> None:
        self._runs[invocation_context.invocation_id] = _Run()
        return None

    async def after_run_callback(self, *, invocation_context: Any) -> None:
        await self._finish(invocation_context, ok=1)
        return None

    async def on_run_error_callback(self, *, invocation_context: Any, error: Exception) -> None:
        # 執行失敗時 ADK 不會呼叫 after_run；在這裡寫入已收集的事件並釋放緩衝
        await self._finish(invocation_context, ok=0)
        return None

    async def _finish(self, invocation_context: Any, ok: int) -> None:
        try:
            inv = invocation_context.invocation_id
            run = self._runs.pop(inv, None) or _Run()  # 先移除：之後無論如何出錯，緩衝都已釋放
        except Exception as e:
            log.warning("telemetry finish failed: %s", type(e).__name__)
            return
        try:
            models = [r for r in run.rows if r["kind"] == "model"]

            def total(col: str) -> Optional[int]:
                vals = [r[col] for r in models if r[col] is not None]
                if models and not vals:
                    return None  # 有模型呼叫但都沒有 usage 資料
                return sum(vals)

            result = invocation_context.session.state.get(K_RESULT)
            s = self.settings
            extra = {
                "verdict": result.get("verdict") if isinstance(result, dict) else None,
                "mode": s.agent_mode,
                "guards": {
                    "input": s.guard_input,
                    "retrieval": s.guard_retrieval,
                    "output": s.guard_output,
                    "execution": s.guard_execution,
                },
                "rule_floor": s.rule_floor,
                "edge_precheck": s.edge_precheck,
            }
            row = {c: None for c in _COLUMNS}
            row.update(
                analysis_id=inv,
                at=_now_iso(),
                kind="run",
                agent=getattr(invocation_context.agent, "name", None),
                duration_ms=_ms(run.started),
                prompt_tokens=total("prompt_tokens"),
                output_tokens=total("output_tokens"),
                ok=ok,
                extra_json=json.dumps(extra, ensure_ascii=False),
            )
            self._flush(run.rows + [row])
        except Exception as e:
            log.warning("telemetry finish failed: %s", type(e).__name__)

    # ---------- agent ----------
    @_never_raise
    async def before_agent_callback(self, *, agent: Any, callback_context: Any) -> None:
        self._buffer(callback_context.invocation_id).agent_starts[agent.name] = time.perf_counter()
        return None

    @_never_raise
    async def after_agent_callback(self, *, agent: Any, callback_context: Any) -> None:
        inv = callback_context.invocation_id
        start = self._buffer(inv).agent_starts.pop(agent.name, None)
        if start is not None:
            self._add(inv, "agent", agent.name, None, duration_ms=_ms(start), ok=1)
        return None

    # ---------- model ----------
    @_never_raise
    async def before_model_callback(self, *, callback_context: Any, llm_request: Any) -> None:
        run = self._buffer(callback_context.invocation_id)
        run.model_starts[callback_context.agent_name] = (time.perf_counter(), getattr(llm_request, "model", None))
        return None

    @_never_raise
    async def after_model_callback(self, *, callback_context: Any, llm_response: Any) -> None:
        if getattr(llm_response, "partial", False):
            return None  # 串流的中間片段不算一次呼叫
        inv, agent = callback_context.invocation_id, callback_context.agent_name
        started = self._buffer(inv).model_starts.pop(agent, None)
        if started is None:
            return None
        usage = getattr(llm_response, "usage_metadata", None)
        self._add(
            inv, "model", agent, started[1],
            duration_ms=_ms(started[0]),
            prompt_tokens=getattr(usage, "prompt_token_count", None),
            output_tokens=getattr(usage, "candidates_token_count", None),
            ok=0 if getattr(llm_response, "error_code", None) else 1,
        )
        return None

    @_never_raise
    async def on_model_error_callback(self, *, callback_context: Any, llm_request: Any, error: Exception) -> None:
        inv, agent = callback_context.invocation_id, callback_context.agent_name
        started = self._buffer(inv).model_starts.pop(agent, None)
        if started is not None:
            self._add(inv, "model", agent, started[1], duration_ms=_ms(started[0]), ok=0)
        return None

    # ---------- tool ----------
    @_never_raise
    async def before_tool_callback(self, *, tool: Any, tool_args: dict, tool_context: Any) -> None:
        self._buffer(tool_context.invocation_id).tool_starts[tool_context.function_call_id] = time.perf_counter()
        return None

    @_never_raise
    async def after_tool_callback(self, *, tool: Any, tool_args: dict, tool_context: Any, result: Any) -> None:
        inv = tool_context.invocation_id
        start = self._buffer(inv).tool_starts.pop(tool_context.function_call_id, None)
        if start is None:
            return None
        ok = tool_ok(result)
        cache_hit = isinstance(result, dict) and bool(result.get("cache_hit"))
        self._add(inv, "tool", tool_context.agent_name, tool.name, duration_ms=_ms(start), ok=int(ok), cache_hit=int(cache_hit))
        return None

    @_never_raise
    async def on_tool_error_callback(self, *, tool: Any, tool_args: dict, tool_context: Any, error: Exception) -> None:
        # 工具執行中拋例外時 ADK 之後仍會跑 after_tool（由那裡記錄）；
        # 找不到工具時不會呼叫 before/after_tool，只在這裡記一筆失敗。
        inv = tool_context.invocation_id
        if tool_context.function_call_id not in self._buffer(inv).tool_starts:
            # 名稱由模型決定（可能是幻覺出來的字串），截短避免夾帶任意內容
            self._add(inv, "tool", tool_context.agent_name, str(tool.name)[:64], duration_ms=0, ok=0, cache_hit=0)
        return None
