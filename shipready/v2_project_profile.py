"""Operator-visible static inventory of one imported project revision."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from .project_profile import build_project_profile
from .execution_plan import build_execution_plan
from .v2_common import error
from .v2_projects import _reject_query, get_revision, snapshot_file_reader

router = APIRouter()


def get_project_profile(project_id: str, revision: str) -> dict[str, Any]:
    """Read the exact immutable revision; do not default to latest."""
    metadata = get_revision(project_id, revision)
    return build_project_profile(metadata, snapshot_file_reader(metadata))


@router.get("/projects/{project_id}/revisions/{revision}/profile")
def profile_route(project_id: str, revision: str, request: Request) -> dict[str, Any]:
    _reject_query(request)
    return get_project_profile(project_id, revision)


@router.get("/projects/{project_id}/revisions/{revision}/execution-plan")
def execution_plan_route(project_id: str, revision: str, request: Request, case_id: str,
                         case_version: int, lane: str | None=None, role_ref: str | None=None) -> dict[str, Any]:
    """Preview one fixed case/version, not an authorization or execution API."""
    from .v2_cases import get_case
    _reject_query(request, {"case_id","case_version","lane","role_ref"})
    if type(case_version) is not int or case_version < 1:
        error(422,"INVALID_EXECUTION_PLAN","预览需要明确的正整数用例版本。")
    metadata=get_revision(project_id,revision)
    case=get_case(case_id,case_version)
    if case.get("project_id")!=project_id:
        error(409,"CASE_PROJECT_MISMATCH","用例不属于本项目，不能预览。")
    # Profile is built only from the selected, verified snapshot (never a
    # live target). Its static hints cannot create authorization.
    try:
        profile=build_project_profile(metadata,snapshot_file_reader(metadata))
        return build_execution_plan(metadata,case,profile,requested_lane=lane,role_ref=role_ref)
    except ValueError:
        error(422,"INVALID_EXECUTION_PLAN","执行计划字段无效或绑定不一致。")
