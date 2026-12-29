"""Read-only configuration and queue observations, never a provider probe."""
from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime
import re
import sqlite3

from fastapi import APIRouter, Query, Request

from . import sol, local_analysis
from .model_dispatch import ModelMode, mode_configurations
from .v2_agent_analysis import _loopback
from .v2_common import data_dir, error

router = APIRouter(prefix="/models")
_PROJECT = re.compile(r"project_[0-9a-f]{32}\Z")
_QUEUE = frozenset({"queued", "running", "claimed", "validating"})
_TERMINAL = frozenset({"complete", "blocked", "cancelled", "expired"})


def _has_table(db: sqlite3.Connection, name: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _inline_state(db: sqlite3.Connection, scope: tuple) -> list[sqlite3.Row]:
    if not _has_table(db, "v2_analysis_jobs"):
        return []
    # Do not select input/output, paths, digests, free text, or job identities.
    return db.execute("""
        WITH scoped AS (
            SELECT CASE WHEN model=? THEN 'LOCAL_QWEN' WHEN model=? THEN 'CODEX_CLI'
                        WHEN model IS NULL THEN 'OFFLINE' END AS mode,
                   status, created_at, calls, cached, duration_ms, inference_ms
              FROM v2_analysis_jobs WHERE ? IS NULL OR project_id=?
        )
        SELECT mode, status, count(*) AS n, min(created_at) AS oldest,
               coalesce(sum(calls),0) AS attempts, coalesce(sum(cached),0) AS cache_hits,
               sum(duration_ms) AS duration_sum, count(duration_ms) AS duration_n,
               sum(inference_ms) AS inference_sum, count(inference_ms) AS inference_n,
               0 AS submissions
          FROM scoped GROUP BY mode,status
    """, (local_analysis.MODEL, sol.MODEL, *scope)).fetchall()


def _agent_state(db: sqlite3.Connection, scope: tuple, now: float) -> list[sqlite3.Row]:
    if not _has_table(db, "v2_agent_analysis_jobs"):
        return []
    # Report expiration as a read projection only, and never invent a finish
    # timestamp or an inference time for third-party operator work.
    return db.execute("""
        WITH scoped AS (
            SELECT CASE WHEN status IN ('queued','claimed') AND expires_at<=? THEN 'expired'
                        WHEN status='claimed' AND submitted_at IS NOT NULL THEN 'validating'
                        ELSE status END AS effective_status,
                   created_at, submitted_at,
                   CASE WHEN finished_at IS NOT NULL AND julianday(finished_at)>=julianday(created_at)
                        THEN round((julianday(finished_at)-julianday(created_at))*86400000) END AS elapsed
              FROM v2_agent_analysis_jobs WHERE ? IS NULL OR project_id=?
        )
        SELECT 'SOL_AGENT' AS mode, effective_status AS status, count(*) AS n, min(created_at) AS oldest,
               0 AS attempts, 0 AS cache_hits, sum(elapsed) AS duration_sum, count(elapsed) AS duration_n,
               NULL AS inference_sum, 0 AS inference_n, count(submitted_at) AS submissions
          FROM scoped GROUP BY effective_status
    """, (now, *scope)).fetchall()


def _age_ms(value: str, now: datetime) -> int | None:
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            return None
        return max(0, round((now - dt).total_seconds()*1000))
    except (TypeError, ValueError, OverflowError):
        return None


def _statistics(project_id: str | None, now: datetime) -> list[sqlite3.Row] | None:
    path = data_dir() / "upgrade.sqlite3"
    try:
        if path.is_symlink():
            return None
        if not path.exists():
            if project_id is not None:
                error(404, "PROJECT_NOT_FOUND", "项目不存在。")
            return []
        if not path.is_file():
            return None
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=.5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")  # consistent status/queue observation, including committed WAL
            if project_id is not None and (
                not _has_table(db, "v2_projects") or db.execute(
                    "SELECT 1 FROM v2_projects WHERE project_id=?", (project_id,)).fetchone() is None
            ):
                error(404, "PROJECT_NOT_FOUND", "项目不存在。")
            scope = (project_id, project_id)
            return _inline_state(db, scope) + _agent_state(db, scope, now.timestamp())
    except (OSError, sqlite3.Error):
        return None


def _counts(mode: str, rows: list[sqlite3.Row] | None, now: datetime) -> tuple[dict, dict]:
    zero = 0 if rows is not None else None
    queue = {key: zero for key in sorted(_QUEUE)}
    queue["oldest_active_age_ms"] = None
    statistics = {key: zero for key in sorted(_TERMINAL)}
    statistics.update(cached=zero, platform_attempts_recorded=zero, worker_submissions_received=zero,
                      external_model_calls=0 if mode in (ModelMode.LOCAL_QWEN, ModelMode.OFFLINE) else None,
                      duration_samples=zero, inference_samples=zero, mean_duration_ms=None, mean_inference_ms=None)
    if rows is not None:
        duration_total = inference_total = 0
        for row in rows:
            if row["mode"] != mode:
                continue
            status = row["status"]
            if status in _QUEUE:
                queue[status] = row["n"]
                age = _age_ms(row["oldest"], now)
                if age is not None:
                    queue["oldest_active_age_ms"] = max(queue["oldest_active_age_ms"] or 0, age)
            elif status in _TERMINAL:
                statistics[status] = row["n"]
            statistics["cached"] += row["cache_hits"]
            statistics["platform_attempts_recorded"] += row["attempts"]
            statistics["worker_submissions_received"] += row["submissions"]
            statistics["duration_samples"] += row["duration_n"]
            statistics["inference_samples"] += row["inference_n"]
            duration_total += row["duration_sum"] or 0
            inference_total += row["inference_sum"] or 0
        if statistics["duration_samples"]:
            statistics["mean_duration_ms"] = round(duration_total/statistics["duration_samples"])
        if statistics["inference_samples"]:
            statistics["mean_inference_ms"] = round(inference_total/statistics["inference_samples"])
    return queue, statistics


@router.get("/status")
def status(request: Request, project_id: str | None = Query(default=None, max_length=80)) -> dict:
    _loopback(request, code="MODEL_STATUS_LOOPBACK_ONLY", detail="模型状态仅允许可信本机回环查看。")
    if project_id is not None and not _PROJECT.fullmatch(project_id):
        error(404, "PROJECT_NOT_FOUND", "项目不存在。")
    now = datetime.now(UTC)
    rows = _statistics(project_id, now)
    modes = mode_configurations()
    for mode in modes:
        mode["queue"], mode["statistics"] = _counts(mode["mode"], rows, now)
    return {"schema_version": 1, "observed_at": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "project_id": project_id, "network_probe_performed": False, "statistics_available": rows is not None,
            "statistics_scope": "v2_advisory_jobs", "modes": modes,
            "limitations": ["配置状态不代表模型在线或已登录。",
                            "平台记录尝试数，不证明外部模型提供方实际执行次数。",
                            "Agent耗时仅为工单生命周期；收到提交不代表核实模型身份。",
                            "离线可执行确定性验收，并不模拟AI输出。"]}
