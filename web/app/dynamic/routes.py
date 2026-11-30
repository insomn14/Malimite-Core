"""REST routes for Dynamic Analysis. Mounted with the same API-key dependency as the rest of
the API (see web/app/main.py). Only the status endpoint exists in D0."""
from fastapi import APIRouter

from ..config import settings
from .models import DynamicStatus

router = APIRouter(prefix="/api/v1/dynamic", tags=["dynamic"])


@router.get("/status", response_model=DynamicStatus)
async def dynamic_status() -> DynamicStatus:
    # Runners and devices stay empty until runners can connect (D1). The UI uses this endpoint
    # to decide whether to show the Dynamic tab at all.
    return DynamicStatus(enabled=settings.dynamic_enabled)
