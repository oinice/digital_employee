"""Health check route."""

from __future__ import annotations

from fastapi import APIRouter, Request

from api.schemas import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    """Service health check endpoint."""
    app_state = request.app.state
    return HealthResponse(
        status="healthy",
        version="0.2.0",
        environment=app_state.environment_type if hasattr(app_state, "environment_type") else "unknown",
        model=app_state.model_name if hasattr(app_state, "model_name") else "unknown",
    )
