"""組裝 multi／single 流程與 ADK App（spec §5.1、§9.1、§9.2）。

Ruling R2：工具與 callback 都用 config.get_settings() 讀設定，所以 build_root_agent／build_app
會先呼叫 config.set_active_settings(settings)。代價：同一個行程裡用不同設定建兩個 App 會互相干擾
（後建的設定生效）。批次實驗請一個行程只跑一組設定。
"""
from __future__ import annotations

from google.adk.agents import BaseAgent, SequentialAgent
from google.adk.apps import App

from scam_agent.agents.analysis import build_analysis
from scam_agent.agents.critic import build_critic
from scam_agent.agents.decision import build_decision
from scam_agent.agents.evidence import build_evidence
from scam_agent.agents.finalizer import FinalizerAgent
from scam_agent.agents.image_analyst import build_image_analyst
from scam_agent.agents.intake import IntakeAgent
from scam_agent.agents.llm import ModelFactory, default_model_factory
from scam_agent.agents.rate_limit import with_rate_limit
from scam_agent.agents.report import build_report
from scam_agent.agents.single import build_single
from scam_agent.config import Settings, set_active_settings
from scam_agent.guardrails.plugin import InputGuardPlugin
from scam_agent.telemetry.plugin import TelemetryPlugin

APP_NAME = "scam_agent"  # 必須與套件資料夾同名，adk web 才找得到


def build_root_agent(settings: Settings, model_factory: ModelFactory | None = None) -> BaseAgent:
    set_active_settings(settings)
    # 429（額度用完）依伺服器建議的時間等待，不走 HttpRetryOptions 的短間隔重試
    factory = with_rate_limit(
        model_factory or default_model_factory(settings), settings.llm_max_429_wait_s,
        fallback_model=settings.fallback_model,
    )
    intake = IntakeAgent(settings=settings)
    finalizer = FinalizerAgent(settings=settings)
    if settings.agent_mode == "single":
        return SequentialAgent(
            name="scam_pipeline_single",
            description="防詐判讀（single 模式）：程式先查證文字裡的網址，再由一個 LLM Agent 做完其餘分析。",
            # 查證由程式直接執行（同 multi）：文字裡的網址在這裡查；圖中網址由 add_urls_from_image 登記後立即查
            sub_agents=[intake, build_evidence(settings), build_single(settings, factory("single")), finalizer],
        )
    # 反方審查（影子政策 ev-1）預設關閉：關閉時不向 model factory 要 critic 角色，流程與以前完全相同
    critic = [build_critic(settings, factory("critic"))] if settings.critic_enabled else []
    return SequentialAgent(
        name="scam_pipeline",
        description="防詐判讀（multi 模式）：預篩 → 讀圖 → 程式查證 → 並行分析 → 判定＋規則地板 → 報告 → 彙整與回寫。",
        sub_agents=[
            intake,
            build_image_analyst(settings, factory("image")),
            build_evidence(settings),
            build_analysis(settings, factory),
            build_decision(settings, factory("decision")),
            *critic,
            build_report(settings, factory("report")),
            finalizer,
        ],
    )


def build_app(settings: Settings, model_factory: ModelFactory | None = None) -> App:
    """adk web 與 run_case 共用的 App；plugin 只有掛在 App 上 adk web 才會載入。"""
    root = build_root_agent(settings, model_factory)
    return App(
        name=APP_NAME,
        root_agent=root,
        plugins=[InputGuardPlugin(settings), TelemetryPlugin(settings)],
    )
