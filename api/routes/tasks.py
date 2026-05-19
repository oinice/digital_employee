"""Task execution routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request

from api.schemas import TaskRequest, TaskResponse, TaskStatus

router = APIRouter(prefix="/tasks", tags=["tasks"])


@router.post("/run", response_model=TaskResponse)
async def run_task(request: Request, body: TaskRequest) -> TaskResponse:
    """Run an AI agent task."""
    app_state = request.app.state
    if app_state.agent is None:
        raise HTTPException(status_code=503, detail="Agent not initialized")

    task_id = str(uuid.uuid4())[:8]

    try:
        result = app_state.agent.run(body.task)
        return TaskResponse(
            task_id=task_id,
            status=TaskStatus(result.get("status", "error")),
            task=body.task,
            result=result.get("result", "")[:5000],
            iterations=result.get("iterations", 0),
            tool_calls=result.get("tool_calls", 0),
            elapsed_seconds=result.get("elapsed_seconds", 0.0),
            errors=result.get("errors", 0),
        )
    except Exception as e:
        return TaskResponse(
            task_id=task_id,
            status=TaskStatus.ERROR,
            task=body.task,
            result=str(e),
            errors=1,
        )
