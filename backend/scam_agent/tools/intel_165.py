"""Taiwan 165 anti-fraud open-data scam host lists: download, per-source refresh, host-suffix lookup.

三個官方來源共用 intel_165 表（以 source 區分），各自有更新週期、更新時間與最後嘗試時間：
- moi_160055：165 假投資(博弈)網站（已於 2025-12-31 停止更新，30 天檢查一次）
- moi_176455：刑事局依法聲請停止解析的涉詐網域（CSV）
- moda_165027：數位發展部（原數產署）停止解析的詐騙網址清單（JSON）
資料授權：政府資料開放授權條款第 1 版（使用時需註明出處）。
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Callable, Literal
from urllib.parse import urlsplit

import httpx

from scam_agent.config import get_settings
from scam_agent.models import Intel165Hit
from scam_agent.storage.db import connect
from scam_agent.tools.http import api_client

log = logging.getLogger("scam_agent.intel_165")

SOURCE_MOI_160055 = "moi_160055"
SOURCE_MOI_176455 = "moi_176455"
SOURCE_MODA_165027 = "moda_165027"

# 政府資料開放平臺 nid=160055「165反詐騙諮詢專線_假投資(博弈)網站」的內政部 CSV。
# 舊的 quality.data.gov.tw/dq_download_json.php 端點已改回「此資料資源尚未檢測過」HTML。
DATASET_URL = (
    "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
    "033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download"
)
# data.gov.tw 官方中繼資料的 resourceDownloadUrl（2026-10 取得）；資料集 API 解析失敗時退回這裡
DATASET_URL_176455 = (
    "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
    "29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/E2DD99C7-DFE8-4504-8A28-B0779D6FB5E3/download"
)
DATASET_URL_165027 = "https://www-api.moda.gov.tw/OpenData/Files/16352"  # 只能用 GET，HEAD 會回 404
DATASET_API = "https://data.gov.tw/api/v2/rest/dataset/"  # result.distribution[].resourceDownloadUrl

_COL_URL, _COL_NAME, _COL_COUNT, _COL_END = "網址", "網站名稱", "件數", "統計結束日期"
_COL_DOMAIN, _COL_CATEGORY, _COL_MONTH = "網域", "網站性質", "民國年月"
_KEY_FAKE_URL, _KEY_DOMAIN, _KEY_TARGET = "偽冒網址", "網域名稱", "一頁式數位經濟詐騙網站"
_KEY_STOPPED, _KEY_REPORTED = "停止解析日期", "接獲通報日期"

_RETRY_AFTER = timedelta(hours=1)  # 下載失敗後的冷卻：離線時別讓每次 intake 都等下載逾時
_DOWNLOAD_TIMEOUT = 30.0  # httpx 的逾時是每次連線／讀取各自計算，10 MB 的檔案夠用
_API_TIMEOUT = 10.0
_MIN_KEEP_RATIO = 0.5  # 新筆數比上次少超過一半就視為異常，不覆蓋

_META_UPDATED = "165_updated_at"
_META_ATTEMPT = "165_last_attempt"
_META_CONFIRMED = "165_confirmed_at"  # 伺服器回 304（資料沒變）的時間
_META_ETAG = "165_etag"
_META_MODIFIED = "165_last_modified"

REFRESH_CHECK_INTERVAL_S = 3600.0  # 背景迴圈每隔多久檢查一次各來源是否到期

RefreshStatus = Literal["fresh", "refreshed", "not_modified", "download_failed"]


@dataclass(frozen=True)
class ParsedRows:
    rows: dict[str, tuple]  # host -> (site_name, report_count, last_report_date, site_category)
    skipped: int = 0  # host 無效而略過的列數


@dataclass(frozen=True)
class SourceSpec:
    id: str
    fallback_url: str
    fmt: str  # 資料集 API 的 resourceFormat：CSV／JSON
    max_age: timedelta
    parse: Callable[[bytes], ParsedRows]
    dataset_id: int | None = None  # None＝不查資料集 API，只用寫死的網址


@dataclass(frozen=True)
class RefreshResult:
    source: str
    status: RefreshStatus
    rows: int = 0
    skipped: int = 0
    previous_rows: int = 0


@dataclass(frozen=True)
class SourceStatus:
    source: str
    rows: int
    updated_at: str | None
    last_attempt: str | None


class Intel165Result(str):
    """check_165_host 的回傳值：本身就是 "match"／"no_match"／"failed" 字串（既有呼叫端照舊用 == 比較），並附上命中的來源。"""

    hits: tuple[Intel165Hit, ...]

    def __new__(cls, status: str, hits: tuple[Intel165Hit, ...] = ()):
        obj = super().__new__(cls, status)
        obj.hits = hits
        return obj

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(h.source for h in self.hits)


def host_suffixes(host: str) -> list[str]:
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


# ---------- host 正規化 ----------
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://")
_PATH_RE = re.compile(r"[/?#\\]")
_PORT_RE = re.compile(r":\d*$")
_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?$")
# 名單網域欄頭尾夾帶的雜訊：標點、各種引號、全形空白與零寬字元（只剝頭尾，不動 host 中間）
_EDGE_NOISE = (
    "?？;；,，、.。"
    "\"'`“”„‟‘’‚‛«»‹›「」『』"
    "\u3000\u00a0"
    "\u200b\u200c\u200d\u200e\u200f\u2060\u2066\u2067\u2068\u2069\ufeff\u00ad"
)


def normalize_host(raw: object) -> str | None:
    """名單裡各種髒寫法 -> 可比對的 host；無效回 None。

    轉小寫、去空白、剝除頭尾雜訊字元（? ; , . 引號、全形空白、零寬字元）、scheme、userinfo、連接埠、路徑與尾端的點，萬用字元 *. 與 www. 去掉，
    非 ASCII 轉 IDNA（punycode）。沒有點的列（裸 TLD 如 com、tw）會讓整個 TLD 都命中，一律視為無效。
    """
    if not isinstance(raw, str):
        return None
    s = "".join(raw.split()).lower().strip(_EDGE_NOISE)
    while m := _SCHEME_RE.match(s):
        s = s[m.end():]
    s = s.lstrip("/")
    s = _PATH_RE.split(s, 1)[0].rpartition("@")[2]
    s = _PORT_RE.sub("", s).strip(".")
    if s.startswith("*."):
        s = s[2:]  # 萬用字元列 *.evil.top 等同 evil.top（host_suffixes 已涵蓋子網域）
    if s.startswith("www."):
        s = s[4:]  # 名單多寫 www.x.y；存成 x.y 才能同時命中 x.y 與 www.x.y
    if not s:
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if "." not in s or len(s) > 253:
        return None
    return s if all(_LABEL_RE.match(label) for label in s.split(".")) else None


def _query_host(host: str) -> str:
    """查詢端的 host：與儲存端一致（小寫、去點、IDNA），但不剝 www.（host_suffixes 本來就會往上比）。"""
    host = host.strip().strip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def _to_int(v: object) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _clean(v: object) -> str | None:
    s = str(v).strip() if v is not None else ""
    return s or None


def _put(rows: dict[str, tuple], host: str, rec: tuple) -> None:
    """同一個 host 重複出現時留日期較新的一筆（日期相同或缺值則後者取代）。"""
    old = rows.get(host)
    if old is None or (rec[2] or "") >= (old[2] or ""):
        rows[host] = rec


# ---------- 各來源的解析 ----------
def parse_160055(content: bytes) -> ParsedRows:
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig", errors="replace")))
    if _COL_URL not in (reader.fieldnames or []):
        raise ValueError("不是預期的 CSV（例如回了 HTML 錯誤頁）")
    rows: dict[str, tuple] = {}
    skipped = 0
    for item in reader:
        host = normalize_host(item.get(_COL_URL))
        if host is None:
            skipped += 1
            continue
        _put(rows, host, (item.get(_COL_NAME), _to_int(item.get(_COL_COUNT)), item.get(_COL_END), None))
    return ParsedRows(rows, skipped)


def parse_176455(content: bytes) -> ParsedRows:
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig", errors="replace")))
    if reader.fieldnames is not None:
        reader.fieldnames = [(n or "").strip() for n in reader.fieldnames]
    if _COL_DOMAIN not in (reader.fieldnames or []):
        raise ValueError("不是預期的 CSV（缺少「網域」欄）")
    rows: dict[str, tuple] = {}
    skipped = 0
    for item in reader:
        host = normalize_host(item.get(_COL_DOMAIN))
        if host is None:
            skipped += 1
            continue
        _put(rows, host, (None, None, _clean(item.get(_COL_MONTH)), _clean(item.get(_COL_CATEGORY))))
    return ParsedRows(rows, skipped)


def parse_165027(content: bytes) -> ParsedRows:
    data = json.loads(content.decode("utf-8-sig", errors="replace"))
    if not isinstance(data, list):
        raise ValueError("不是預期的 JSON 陣列")
    rows: dict[str, tuple] = {}
    skipped = 0
    for item in data:
        if not isinstance(item, dict):
            skipped += 1
            continue
        # 「網域名稱」欄與偽冒網址的 host 常常不一致（誤植、www 前綴）：有偽冒網址就一律以它為準
        fake_url = _clean(item.get(_KEY_FAKE_URL))
        host = normalize_host(fake_url if fake_url else item.get(_KEY_DOMAIN))
        if host is None:
            skipped += 1
            continue
        date = _clean(item.get(_KEY_STOPPED)) or _clean(item.get(_KEY_REPORTED))
        _put(rows, host, (None, None, date, _clean(item.get(_KEY_TARGET))))
    return ParsedRows(rows, skipped)


SOURCES: dict[str, SourceSpec] = {
    # 160055 已停止更新：保留，檢查週期拉長；端點已凍結，不查資料集 API
    SOURCE_MOI_160055: SourceSpec(SOURCE_MOI_160055, DATASET_URL, "CSV", timedelta(days=30), parse_160055),
    SOURCE_MOI_176455: SourceSpec(
        SOURCE_MOI_176455, DATASET_URL_176455, "CSV", timedelta(hours=24), parse_176455, dataset_id=176455
    ),
    SOURCE_MODA_165027: SourceSpec(
        SOURCE_MODA_165027, DATASET_URL_165027, "JSON", timedelta(hours=24), parse_165027, dataset_id=165027
    ),
}
SOURCE_IDS: tuple[str, ...] = tuple(SOURCES)


# ---------- meta ----------
def _meta_key(base: str, source: str) -> str:
    return f"{base}:{source}"


def _get_meta(conn: sqlite3.Connection, base: str, source: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (_meta_key(base, source),)).fetchone()
    if row is None and source == SOURCE_MOI_160055:
        # 升級前的舊 key（沒有來源代號）只屬於 160055
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (base,)).fetchone()
    return row["value"] if row is not None else None


def _set_meta(conn: sqlite3.Connection, base: str, source: str, value: str | None) -> None:
    key = _meta_key(base, source)
    if value is None:
        conn.execute("DELETE FROM meta WHERE key = ?", (key,))
    else:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))


def _count(conn: sqlite3.Connection, source: str) -> int:
    return conn.execute("SELECT COUNT(*) FROM intel_165 WHERE source = ?", (source,)).fetchone()[0]


def _is_stale(conn: sqlite3.Connection, spec: SourceSpec, now: datetime) -> bool:
    if conn.execute("SELECT 1 FROM intel_165 WHERE source = ? LIMIT 1", (spec.id,)).fetchone() is None:
        return True
    raw = _get_meta(conn, _META_UPDATED, spec.id)
    if raw is None:
        return True
    # 到期看 max(updated_at, confirmed_at)：304 代表資料沒變，等同剛確認過一次
    stamps = [raw, _get_meta(conn, _META_CONFIRMED, spec.id)]
    try:
        newest = max(datetime.fromisoformat(s) for s in stamps if s)
        return now - newest > spec.max_age
    except ValueError:
        return True


def _attempted_recently(conn: sqlite3.Connection, source: str, now: datetime) -> bool:
    raw = _get_meta(conn, _META_ATTEMPT, source)
    if raw is None:
        return False
    try:
        return timedelta(0) <= now - datetime.fromisoformat(raw) < _RETRY_AFTER
    except (ValueError, TypeError):
        return False


def source_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """各來源的筆數（已知的三個來源一定有 key，沒資料是 0）。只有數字。"""
    counts = {s: 0 for s in SOURCE_IDS}
    for row in conn.execute("SELECT source, COUNT(*) AS n FROM intel_165 GROUP BY source"):
        counts[row["source"]] = row["n"]
    return counts


def source_status(conn: sqlite3.Connection) -> list[SourceStatus]:
    counts = source_counts(conn)
    return [
        SourceStatus(s, counts[s], _get_meta(conn, _META_UPDATED, s), _get_meta(conn, _META_ATTEMPT, s))
        for s in SOURCE_IDS
    ]


# ---------- 下載 ----------
class _TooLarge(Exception):
    pass


def _allowed_download_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "https" and (parts.hostname or "").endswith(".gov.tw")


async def _resolve_urls(client: httpx.AsyncClient, spec: SourceSpec) -> list[str]:
    """下載網址候選：先用 data.gov.tw 資料集 API 的 resourceDownloadUrl，解析失敗（或沒有可用的）退回寫死的網址。"""
    urls: list[str] = []
    if spec.dataset_id is not None:
        try:
            resp = await client.get(f"{DATASET_API}{spec.dataset_id}", timeout=_API_TIMEOUT)
            resp.raise_for_status()
            for dist in resp.json()["result"]["distribution"]:
                url = dist.get("resourceDownloadUrl")
                if str(dist.get("resourceFormat", "")).upper() == spec.fmt and _allowed_download_url(url):
                    urls.append(url)
        except Exception:
            urls = []
    if spec.fallback_url not in urls:
        urls.append(spec.fallback_url)
    return urls


async def _download(
    client: httpx.AsyncClient, url: str, headers: dict[str, str], max_bytes: int
) -> tuple[int, bytes, httpx.Headers]:
    async with client.stream("GET", url, headers=headers) as resp:
        if resp.status_code == 304:
            return 304, b"", resp.headers
        resp.raise_for_status()
        declared = resp.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_bytes:
            raise _TooLarge(url)
        buf = bytearray()
        async for chunk in resp.aiter_bytes():
            buf += chunk
            if len(buf) > max_bytes:
                raise _TooLarge(url)
        return resp.status_code, bytes(buf), resp.headers


def _iso(now: datetime) -> str:
    return now.astimezone(timezone.utc).isoformat()


# ---------- 更新 ----------
def _db_file_of(conn: sqlite3.Connection) -> str | None:
    for row in conn.execute("PRAGMA database_list"):
        if row[1] == "main":
            return row[2] or None
    return None


def _write_source_rows(conn: sqlite3.Connection, source: str, rows: dict, metas: list[tuple[str, str | None]]) -> None:
    with conn:  # 單一交易：刪除 + 插入 + meta
        conn.execute("DELETE FROM intel_165 WHERE source = ?", (source,))
        conn.executemany(
            "INSERT INTO intel_165 (host, source, site_name, report_count, last_report_date, site_category) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [(host, source, *rec) for host, rec in rows.items()],
        )
        for base, value in metas:
            _set_meta(conn, base, source, value)


def _replace_source_rows(db_file: str, source: str, rows: dict, metas: list[tuple[str, str | None]]) -> None:
    conn = connect(Path(db_file))
    try:
        _write_source_rows(conn, source, rows, metas)
    finally:
        conn.close()


async def refresh_source(
    conn: sqlite3.Connection,
    source: str,
    *,
    force: bool = False,
    now: datetime | None = None,
    max_bytes: int | None = None,
) -> RefreshResult:
    """更新單一來源。任何失敗都只影響這個來源，而且絕不刪除或清掉任何舊資料。"""
    spec = SOURCES[source]
    now = now or datetime.now(timezone.utc)
    previous = _count(conn, source)
    if not force:
        if not _is_stale(conn, spec, now):
            return RefreshResult(source, "fresh", previous_rows=previous)
        if _attempted_recently(conn, source, now):
            return RefreshResult(source, "download_failed", previous_rows=previous)
    with conn:
        _set_meta(conn, _META_ATTEMPT, source, _iso(now))
    if max_bytes is None:
        max_bytes = get_settings().intel_165_max_bytes

    headers: dict[str, str] = {}
    if not force and previous > 0:  # 沒有舊資料時 304 沒有意義：不送驗證標頭
        if etag := _get_meta(conn, _META_ETAG, source):
            headers["If-None-Match"] = etag
        if modified := _get_meta(conn, _META_MODIFIED, source):
            headers["If-Modified-Since"] = modified

    status, body, resp_headers = 0, b"", httpx.Headers()
    try:
        async with api_client(timeout=_DOWNLOAD_TIMEOUT, relaxed_x509=True) as client:
            for url in await _resolve_urls(client, spec):
                try:
                    status, body, resp_headers = await _download(client, url, headers, max_bytes)
                    break
                except Exception as e:
                    log.warning("165 來源 %s 下載失敗：%s", source, type(e).__name__)
            else:
                return RefreshResult(source, "download_failed", previous_rows=previous)
    except Exception as e:
        log.warning("165 來源 %s 下載失敗：%s", source, type(e).__name__)
        return RefreshResult(source, "download_failed", previous_rows=previous)

    if status == 304:
        # 伺服器說沒變：資料與 updated_at 都不動，只記下確認時間（最後嘗試時間上面已寫）
        if previous == 0:
            return RefreshResult(source, "download_failed", previous_rows=previous)
        with conn:
            _set_meta(conn, _META_CONFIRMED, source, _iso(now))
        return RefreshResult(source, "not_modified", previous_rows=previous)

    try:
        parsed = await asyncio.to_thread(spec.parse, body)
    except Exception as e:
        log.warning("165 來源 %s 解析失敗：%s", source, type(e).__name__)
        return RefreshResult(source, "download_failed", previous_rows=previous)

    n = len(parsed.rows)
    if n == 0 or (previous > 0 and n < previous * _MIN_KEEP_RATIO):
        # 官方檔案暫時是空的或突然少一大半：保留舊資料，不更新
        log.warning("165 來源 %s 筆數異常（解析 %d 筆、原有 %d 筆），不更新", source, n, previous)
        return RefreshResult(source, "download_failed", rows=n, skipped=parsed.skipped, previous_rows=previous)

    etag = resp_headers.get("etag")
    modified = resp_headers.get("last-modified")
    # 整表刪除＋批次寫入可能是十萬級資料：離開事件迴圈執行，避免卡住所有請求。
    # sqlite 連線不能跨執行緒用，所以在執行緒裡自己開連線（同一個 db 檔）。
    db_file = _db_file_of(conn)
    metas = [(_META_UPDATED, _iso(now)), (_META_ETAG, etag), (_META_MODIFIED, modified)]
    if db_file:
        await asyncio.to_thread(_replace_source_rows, db_file, source, parsed.rows, metas)
    else:  # :memory: 之類沒有檔案的資料庫只能用原連線
        _write_source_rows(conn, source, parsed.rows, metas)
    return RefreshResult(source, "refreshed", rows=n, skipped=parsed.skipped, previous_rows=previous)


async def refresh_all_165(
    conn: sqlite3.Connection,
    *,
    force: bool = False,
    now: datetime | None = None,
    sources: tuple[str, ...] | list[str] | None = None,
) -> dict[str, RefreshResult]:
    """更新指定（預設全部）來源；各來源並行下載，彼此失敗互不影響。"""
    chosen = list(sources) if sources else list(SOURCE_IDS)
    results = await asyncio.gather(*(refresh_source(conn, s, force=force, now=now) for s in chosen))
    return dict(zip(chosen, results))


async def refresh_loop(interval_s: float = REFRESH_CHECK_INTERVAL_S) -> None:
    """背景更新：啟動時先跑一次，之後每 interval_s 秒檢查各來源是否到期、到期才下載；被取消（API 關閉）時結束。

    下載只發生在這裡（與 intel_165_cli），判讀請求只讀現有資料，絕不等下載。
    """
    while True:
        try:
            conn = connect(get_settings().db_path)
            try:
                results = await refresh_all_165(conn)
            finally:
                conn.close()
            log.info("165 background refresh: %s", ", ".join(f"{s}={r.status}" for s, r in results.items()))
        except Exception as e:
            log.warning("165 background refresh failed: %s", type(e).__name__)
        await asyncio.sleep(interval_s)


async def refresh_165(
    conn: sqlite3.Connection,
    *,
    force: bool = False,
    now: datetime | None = None,
    source: str = SOURCE_MOI_160055,
) -> Literal["fresh", "refreshed", "download_failed"]:
    """單一來源（預設 160055）的更新，回傳簡化狀態。要更新全部來源請用 refresh_all_165。"""
    result = await refresh_source(conn, source, force=force, now=now)
    if result.status == "fresh":
        return "fresh"
    return "refreshed" if result.status in ("refreshed", "not_modified") else "download_failed"


# ---------- 比對 ----------
_MAX_NO_MATCH_AGE = timedelta(days=7)


def _all_sources_fresh(conn: sqlite3.Connection, now: datetime) -> bool:
    """三個來源都有資料，且最後成功更新（updated_at 與 304 確認時間取較新者）距今不超過 7 天。"""
    for source in SOURCE_IDS:
        if conn.execute("SELECT 1 FROM intel_165 WHERE source = ? LIMIT 1", (source,)).fetchone() is None:
            return False  # 用 LIMIT 1（走主鍵索引），不要 COUNT：每次 no_match 都會跑
        stamps = [_get_meta(conn, _META_UPDATED, source), _get_meta(conn, _META_CONFIRMED, source)]
        try:
            newest = max(datetime.fromisoformat(s) for s in stamps if s)
        except ValueError:
            return False  # 沒有時間紀錄或格式壞掉：當成過期
        if newest.tzinfo is None:
            newest = newest.replace(tzinfo=timezone.utc)
        if now - newest > _MAX_NO_MATCH_AGE:
            return False
    return True

def check_165_host(conn: sqlite3.Connection, host: str) -> Intel165Result:
    """host（含上層網域）是否在任何一個來源的名單裡。

    回傳值就是 "match"／"no_match"／"failed" 字串，並多一個 .hits：命中的來源與分類（依來源固定順序）。
    資料表完全沒有資料時回 "failed"（不能把沒資料當成安全）；查不到時，若有來源沒資料或超過 7 天沒更新也回 "failed"。
    """
    if conn.execute("SELECT 1 FROM intel_165 LIMIT 1").fetchone() is None:
        return Intel165Result("failed")
    suffixes = host_suffixes(_query_host(host))
    marks = ",".join("?" * len(suffixes))
    rows = conn.execute(f"SELECT source, site_category FROM intel_165 WHERE host IN ({marks})", suffixes).fetchall()
    if not rows:
        # 查不到不等於安全：三個來源要都有資料、而且都在 7 天內更新過，才敢說 no_match
        return Intel165Result("no_match" if _all_sources_fresh(conn, datetime.now(timezone.utc)) else "failed")
    best: dict[str, str | None] = {}
    for r in rows:
        if best.get(r["source"]) is None:
            best[r["source"]] = r["site_category"]
    order = {s: i for i, s in enumerate(SOURCE_IDS)}
    hits = tuple(Intel165Hit(source=s, category=c) for s, c in sorted(best.items(), key=lambda kv: order.get(kv[0], 99)))
    return Intel165Result("match", hits)
