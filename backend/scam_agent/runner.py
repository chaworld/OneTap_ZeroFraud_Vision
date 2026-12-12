"""run_case：不啟動 adk web，以程式跑一次完整判讀（spec §9.3）。

第二階段的批次 runner 與 HTTP 服務都呼叫這個函式。每次呼叫都建一個新的 App 與 in-memory session；
build_app 會切換行程內的生效設定（Ruling R2），所以不要在同一個行程內並行跑不同設定。
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from google.adk.agents.run_config import RunConfig
from google.adk.runners import InMemoryRunner
from google.genai import types

from scam_agent.agents.llm import ModelFactory, llm_http_options
from scam_agent.agents.rate_limit import fallback_scope
from scam_agent.config import Settings, get_settings
from scam_agent.models import K_CLIENT_HINTS, K_RESULT, AnalysisResult
from scam_agent.pipeline import build_app

_USER_ID = "run_case"


async def run_case(
    text: str,
    image_bytes: bytes | None = None,
    image_mime: str = "image/png",
    settings: Settings | None = None,
    model_factory: ModelFactory | None = None,
    client_hints: dict | None = None,
    state_observer: Callable[[Mapping[str, Any]], None] | None = None,
) -> AnalysisResult:
    parts: list[types.Part] = []
    if text:
        parts.append(types.Part(text=text))
    if image_bytes:
        parts.append(types.Part(inline_data=types.Blob(mime_type=image_mime, data=image_bytes)))
    if not parts:
        raise ValueError("run_case 需要文字或圖片")

    settings = settings or get_settings()
    app = build_app(settings, model_factory)
    runner = InMemoryRunner(app=app)
    flag = None
    try:
        # 未經驗證的用戶端提示只放進 session state，由決策 Agent 當作「僅供參考的資料」讀取
        state = {K_CLIENT_HINTS: client_hints} if client_hints else None
        session = await runner.session_service.create_session(app_name=app.name, user_id=_USER_ID, state=state)
        message = types.Content(role="user", parts=parts)
        # 模型呼叫的重試與逾時（Gemini 429／503 是暫時性的，不重試就會整次判讀失敗）
        run_config = RunConfig(http_options=llm_http_options(settings))
        with fallback_scope() as flag:  # 備援模型被用到時會在 flag 上記一筆
            async for _ in runner.run_async(
                user_id=_USER_ID, session_id=session.id, new_message=message, run_config=run_config
            ):
                pass
        session = await runner.session_service.get_session(
            app_name=app.name, user_id=_USER_ID, session_id=session.id
        )
        if state_observer is not None and session is not None:
            state_observer(session.state)
    finally:
        await runner.close()
    raw = session.state.get(K_RESULT) if session else None
    if raw is None:
        raise RuntimeError("判讀流程沒有產生結果")
    result = AnalysisResult.model_validate(raw)
    result.fallback_used = bool(flag and flag.used)
    return result
