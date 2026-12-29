"""Operator-visible static inventory of one imported project revision."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from .project_profile import build_project_profile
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
