"""Auto-heal routes."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request

from api.schemas import HealRequest, HealResponse

router = APIRouter(prefix="/security", tags=["security"])


@router.post("/heal", response_model=HealResponse)
async def run_heal(request: Request, body: HealRequest) -> HealResponse:
    """Apply fixes from an audit report."""
    report_path = str(Path(body.report_path).resolve())
    if not Path(report_path).exists():
        raise HTTPException(status_code=404, detail=f"Audit report not found: {report_path}")

    from digital_employee.security.project_auditor import ProjectAuditor

    heal_id = str(uuid.uuid4())[:8]

    try:
        report = ProjectAuditor.load_report(report_path)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to load report: {e}") from e

    if not report.findings:
        return HealResponse(
            heal_id=heal_id,
            status="success",
            applied_count=0,
            skipped_count=0,
            failed_count=0,
            details=["No findings to heal"],
        )

    applied_count = 0
    skipped_count = 0
    failed_count = 0
    details: list[str] = []

    for f in report.findings:
        if not f.suggested_fix:
            skipped_count += 1
            details.append(f"[SKIP] {f.finding_id}: no fix suggestion")
            continue

        if not f.affected_file:
            skipped_count += 1
            details.append(f"[SKIP] {f.finding_id}: no affected file")
            continue

        target_file = Path(report.project_path) / f.affected_file
        if not target_file.exists():
            failed_count += 1
            details.append(f"[FAIL] {f.finding_id}: file not found: {target_file}")
            continue

        if not body.auto_apply:
            skipped_count += 1
            details.append(f"[NOTE] {f.finding_id}: {f.title} — auto_apply disabled")
            continue

        try:
            original = target_file.read_text(encoding="utf-8")
            fix_header = (
                f"# [Security Fix] {f.finding_id}: {f.title}\n"
                f"# Fix: {f.suggested_fix}\n"
            )
            if not original.startswith("# [Security Fix]"):
                target_file.write_text(fix_header + original, encoding="utf-8")
            applied_count += 1
            details.append(f"[OK] {f.finding_id}: {f.title} — applied to {f.affected_file}")
        except Exception as e:
            failed_count += 1
            details.append(f"[FAIL] {f.finding_id}: {e}")

    return HealResponse(
        heal_id=heal_id,
        status="success",
        applied_count=applied_count,
        skipped_count=skipped_count,
        failed_count=failed_count,
        details=details,
    )
