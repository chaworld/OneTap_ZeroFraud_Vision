"""adk web 的進入點：匯出 App（含 plugin）與 root_agent。

匯入時只建構物件：不連網、不開資料庫、不需要金鑰（模型字串到第一次呼叫時才解析）。
設定來自環境變數／專案根目錄的 .env；見 pipeline.py 關於「一個行程一組設定」的說明。
"""
from scam_agent.config import get_settings
from scam_agent.pipeline import build_app

app = build_app(get_settings())
root_agent = app.root_agent
