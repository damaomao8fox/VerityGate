"""Read-only, bounded v2 evidence timeline; no collection or model side effects."""
from fastapi import APIRouter, Query

from .runtime_events import MAX_EVENTS, runtime_timeline, get_observations

router = APIRouter()


@router.get("/runs/{run_id}/runtime-timeline")
def timeline(run_id: str, case_id: str | None = Query(default=None, max_length=120),
             limit: int = Query(default=350, ge=20, le=MAX_EVENTS)) -> dict:
    return runtime_timeline(run_id, case_id, limit)


@router.get("/runs/{run_id}/observations-v1")
def observations(run_id: str, case_id: str | None = Query(default=None, max_length=120),
                 limit: int = Query(default=MAX_EVENTS, ge=20, le=MAX_EVENTS)) -> dict:
    return get_observations(run_id,case_id,limit)
