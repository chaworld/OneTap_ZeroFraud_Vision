"""台灣情境的 PII 遮蔽。純函式，無 I/O。"""
from __future__ import annotations

import re

PLACEHOLDER_KEYS = ("Email", "卡號", "身分證", "手機", "電話", "帳號")

# 緊接在 :// 之後的是網址的 userinfo（https://www.bank.com@evil.top/ 這種經典釣魚寫法），不是 Email；
# 遮掉會讓整個網址消失，真正的落地網域 evil.top 也就查不到了。
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])(?<!://)[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# 身分證第二碼 1／2；新式居留證（統一證號）第二碼 8／9
_TW_ID = re.compile(r"(?<![A-Za-z0-9])[A-Za-z][1289]\d{8}(?!\d)")
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_ACCOUNT = re.compile(
    r"((?:帳號|帳戶|戶頭|account)[^\d\n]{0,12}?)(?<!\d)(\d(?:[ -]?\d){9,15})(?!\d)", re.I
)
_MOBILE = re.compile(r"(?<![\d+])(?:\+?886[ -]?|0)9\d{2}[ -]?\d{3}[ -]?\d{3}(?!\d)")
_LANDLINE = re.compile(r"(?<![\d+])\(?0[2-8]\)?[ -]?\d{3,4}[ -]?\d{4}(?!\d)")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask_pii(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    def bump(key: str) -> None:
        counts[key] = counts.get(key, 0) + 1

    def sub_simple(pattern: re.Pattern[str], key: str, s: str) -> str:
        def repl(_m: re.Match[str]) -> str:
            bump(key)
            return f"[{key}]"
        return pattern.sub(repl, s)

    def card_repl(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            bump("卡號")
            return "[卡號]"
        return m.group(0)

    def account_repl(m: re.Match[str]) -> str:
        bump("帳號")
        return m.group(1) + "[帳號]"

    out = sub_simple(_EMAIL, "Email", text)
    out = sub_simple(_TW_ID, "身分證", out)
    out = _CARD.sub(card_repl, out)
    out = _ACCOUNT.sub(account_repl, out)
    out = sub_simple(_MOBILE, "手機", out)
    out = sub_simple(_LANDLINE, "電話", out)
    return out, counts


def count_placeholders(text: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for key in PLACEHOLDER_KEYS:
        n = text.count(f"[{key}]")
        if n:
            result[key] = n
    return result
