"""Pydantic models for the DigitalEmployee REST API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# --- Enums ---

class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# --- Health ---

class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "0.2.0"
    environment: str = ""
    model: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())


# --- Task ---

class TaskRequest(BaseModel):
    task: str = Field(..., description="Task description for the AI agent", min_length=1)
    max_iterations: int = Field(90, ge=1, le=500)
    toolset: str = Field("all")


class TaskResponse(BaseModel):
    task_id: str
    status: TaskStatus
    task: str
    result: str = ""
    iterations: int = 0
    tool_calls: int = 0
    elapsed_seconds: float = 0.0
    errors: int = 0
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


# --- Audit ---

class AuditRequest(BaseModel):
    project_path: str = Field(..., description="Path to the project to audit", min_length=1)
    rounds: int = Field(5, ge=1, le=20)
    output_path: Optional[str] = None


class AuditResponse(BaseModel):
    audit_id: str
    status: str
    project_path: str
    total_findings: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    report_path: str = ""
    error: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


# --- Heal ---

class HealRequest(BaseModel):
    report_path: str = Field(..., description="Path to the audit JSON report", min_length=1)
    auto_apply: bool = False


class HealResponse(BaseModel):
    heal_id: str
    status: str
    applied_count: int = 0
    skipped_count: int = 0
    failed_count: int = 0
    details: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


# --- Monitor ---

class MonitorTarget(BaseModel):
    id: str
    name: str
    type: str  # http, tcp, system, docker, ssl
    endpoint: str = ""
    method: str = "GET"
    expected_status: int = 200
    threshold_ms: float = 2000.0
    body_regex: Optional[str] = None
    enabled: bool = True


class MonitorResult(BaseModel):
    target_id: str
    target_name: str
    check_type: str
    status: bool
    message: str = ""
    response_time_ms: float = 0.0
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())


class MonitorResponse(BaseModel):
    results: list[MonitorResult] = Field(default_factory=list)
    total_checks: int = 0
    passed: int = 0
    failed: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())


# --- Alert ---

class AlertSeverity(str, Enum):
    P0 = "P0"  # Critical — immediate page
    P1 = "P1"  # High — ticket + investigate
    P2 = "P2"  # Medium — log and review


class AlertFinding(BaseModel):
    severity: AlertSeverity
    pattern: str
    message: str
    source: str = ""
    line: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())


class LogAnalyzeRequest(BaseModel):
    log_path: str = Field(..., min_length=1)
    patterns: Optional[list[str]] = None


class LogAnalyzeResponse(BaseModel):
    findings: list[AlertFinding] = Field(default_factory=list)
    total_lines: int = 0
    total_findings: int = 0
    p0_count: int = 0
    p1_count: int = 0
    p2_count: int = 0


# --- Deploy ---

class DeployRequest(BaseModel):
    project_path: str = Field(..., min_length=1)
    branch: str = "main"
    environment: str = "local"  # local, docker
    auto_rollback: bool = True
    steps: list[str] = Field(default_factory=lambda: ["pull", "test", "build", "deploy", "verify"])


class DeployStepResult(BaseModel):
    step: str
    status: str  # success, failed, skipped
    output: str = ""
    duration_ms: float = 0.0


class DeployResponse(BaseModel):
    deploy_id: str
    status: str  # success, failed, rolled_back
    project_path: str
    branch: str
    steps: list[DeployStepResult] = Field(default_factory=list)
    total_duration_ms: float = 0.0
    error: str = ""
    skill_generated: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())
