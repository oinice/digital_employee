"""Security audit routes."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request

from api.schemas import AuditRequest, AuditResponse

router = APIRouter(prefix="/security", tags=["security"])


@router.post("/audit", response_model=AuditResponse)
async def run_audit(request: Request, body: AuditRequest) -> AuditResponse:
    """Run an AI-driven security audit on a target project."""
    app_state = request.app.state

    project_path = str(Path(body.project_path).resolve())
    if not Path(project_path).exists():
        raise HTTPException(status_code=404, detail=f"Project path not found: {project_path}")
    if not Path(project_path).is_dir():
        raise HTTPException(status_code=400, detail=f"Not a directory: {project_path}")

    from digital_employee.environment.local import LocalEnvironment
    from digital_employee.security.project_auditor import ProjectAuditor

    audit_id = str(uuid.uuid4())[:8]
    audit_env = LocalEnvironment(work_dir=project_path)

    try:
        auditor = ProjectAuditor(
            project_path=project_path,
            env=audit_env,
            model_client=app_state.model_client,
            app_config=app_state.app_config,
            max_rounds=body.rounds,
        )
        report = auditor.audit()

        output_path = body.output_path
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = str(Path(project_path) / f"security_audit_{timestamp}.json")
        saved_path = auditor.save_report(report, output_path)

        return AuditResponse(
            audit_id=audit_id,
            status="success",
            project_path=project_path,
            total_findings=len(report.findings),
            high_count=report.high_count,
            medium_count=report.medium_count,
            low_count=report.low_count,
            report_path=saved_path,
        )
    except Exception as e:
        return AuditResponse(
            audit_id=audit_id,
            status="error",
            project_path=project_path,
            error=str(e),
        )
    finally:
        audit_env.cleanup()
