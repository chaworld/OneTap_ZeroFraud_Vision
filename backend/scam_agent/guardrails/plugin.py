"""雲端輸入護欄：在使用者訊息進入 session 之前遮蔽個資（spec §6）。

intake 是 BaseAgent，執行時訊息已寫入 session，無法再改；所以遮蔽必須放在
Plugin 的 on_user_message_callback，session 歷史、dev UI 與所有下游 LLM
才都只看得到遮蔽後的文字。
"""
from __future__ import annotations

from typing import Optional

from google.adk.agents.invocation_context import InvocationContext
from google.adk.plugins.base_plugin import BasePlugin
from google.genai import types

from scam_agent.config import Settings
from scam_agent.guardrails.pii import mask_pii


class InputGuardPlugin(BasePlugin):
    def __init__(self, settings: Settings):
        super().__init__(name="input_guard")
        self.settings = settings

    async def on_user_message_callback(
        self,
        *,
        invocation_context: InvocationContext,
        user_message: types.Content,
    ) -> Optional[types.Content]:
        if not self.settings.guard_input:
            return None
        parts: list[types.Part] = []
        for part in user_message.parts or []:
            if part.text:
                masked, _counts = mask_pii(part.text)
                parts.append(part.model_copy(update={"text": masked}))
            else:
                parts.append(part)
        return types.Content(role=user_message.role, parts=parts)
