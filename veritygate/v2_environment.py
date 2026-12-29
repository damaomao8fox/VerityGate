"""Read-only self-check API; explicit probes use the local CLI instead."""
from fastapi import APIRouter
from .environment_check import inspect_environment
router = APIRouter()

@router.get("/environment")
def environment():
    return inspect_environment()
