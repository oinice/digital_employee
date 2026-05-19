"""ProjectAuditor - AI-driven project security auditor.

Uses the LLM agent to creatively explore a target project,
identify vulnerabilities, and attempt exploits across multiple rounds.
The discovery phase is independent from the fix/heal phase.
Results are saved to a JSON report for the independent healer.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional, Union

# Deferred imports to avoid circular dependency with digital_employee.agent
# (agent imports security.approval, security.__init__ imports us)
from digital_employee.environment.base import BaseEnvironment
from digital_employee.environment.local import LocalEnvironment

logger = logging.getLogger(__name__)


@dataclass
class AuditFinding:
    """A single vulnerability finding from the AI-driven audit."""

    finding_id: str
    round: int
    attack_type: str
    severity: str  # high, medium, low
    title: str
    description: str
    affected_file: str = ""
    affected_line: int = 0
    attack_payload: str = ""
    evidence: str = ""
    suggested_fix: str = ""
    cwe_id: str = ""
    cvss_score: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class AuditReport:
    """Complete audit report, serializable to JSON for independent healing."""

    project_path: str
    timestamp: str
    total_rounds: int
    findings: list[AuditFinding] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "low")

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_path": self.project_path,
            "timestamp": self.timestamp,
            "total_rounds": self.total_rounds,
            "summary": {
                "total": len(self.findings),
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "findings": [
                {
                    "id": f.finding_id,
                    "round": f.round,
                    "attack_type": f.attack_type,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "affected_file": f.affected_file,
                    "affected_line": f.affected_line,
                    "attack_payload": f.attack_payload,
                    "evidence": f.evidence,
                    "suggested_fix": f.suggested_fix,
                    "cwe_id": f.cwe_id,
                    "cvss_score": f.cvss_score,
                }
                for f in self.findings
            ],
        }


class ProjectAuditor:
    """AI-driven security auditor for external projects.

    Uses the LLM agent to iteratively explore a target project,
    identify vulnerabilities through creative attack strategies,
    and generate a structured report.

    Discovery and fixing are independent:
    - audit() -> discovers vulnerabilities, saves report to JSON
    - heal --from-audit <report.json> -> reads the JSON report and applies fixes
    """

    ATTACK_ANGLES = [
        "Code Injection: SQL injection, command injection, XSS, SSTI template injection",
        "Auth Flaws: privilege bypass, session hijack, token leak, weak passwords, IDOR",
        "Data Exposure: hardcoded keys/tokens/passwords, sensitive data in logs, debug info leak",
        "File Vulnerabilities: path traversal, arbitrary read/write, unsafe upload, Zip Slip",
        "Input Validation: deserialization, XXE, buffer overflow, format string bugs",
        "Config & Deployment: insecure defaults, debug mode on, CORS misconfig, outdated deps",
        "Business Logic: race conditions/TOCTOU, payment bypass, param tampering, bulk operation limits",
        "Network & API: SSRF, unauthenticated API access, GraphQL injection, WebSocket security",
    ]

    def __init__(
        self,
        project_path: str,
        env: BaseEnvironment,
        model_client: Any,
        app_config: Any,  # Config (deferred to avoid circular import)
        max_rounds: int = 5,
    ) -> None:
        self._project_path = Path(project_path).resolve()
        self._env = env
        self._model = model_client
        self._app_config = app_config
        self._max_rounds = max_rounds
        self._findings: list[AuditFinding] = []
        self._finding_counter = 0

    def audit(
        self,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> AuditReport:
        """Run the full AI-driven security audit."""
        if not self._project_path.exists():
            raise FileNotFoundError(f"Project path not found: {self._project_path}")
        if not self._project_path.is_dir():
            raise NotADirectoryError(f"Not a directory: {self._project_path}")

        logger.info(f"Starting audit: {self._project_path}")
        logger.info(f"Total rounds: {self._max_rounds}")

        project_files = self._inventory_project()
        logger.info(f"Found {len(project_files)} files to analyze")

        for round_num in range(1, self._max_rounds + 1):
            if progress_callback:
                progress_callback(round_num, self._max_rounds)

            logger.info(f"=== Audit round {round_num}/{self._max_rounds} ===")

            angle_idx = (round_num - 1) % len(self.ATTACK_ANGLES)
            attack_angle = self.ATTACK_ANGLES[angle_idx]

            try:
                round_findings = self._run_audit_round(
                    round_num, attack_angle, project_files
                )
                self._findings.extend(round_findings)
                logger.info(
                    f"Round {round_num} done: {len(round_findings)} findings"
                )
            except Exception as e:
                logger.error(f"Round {round_num} error: {e}")

        report = AuditReport(
            project_path=str(self._project_path),
            timestamp=datetime.now().isoformat(),
            total_rounds=self._max_rounds,
            findings=self._findings,
        )

        logger.info(
            f"Audit complete: {len(self._findings)} findings "
            f"(High: {report.high_count}, Medium: {report.medium_count}, "
            f"Low: {report.low_count})"
        )

        return report

    def save_report(
        self, report: AuditReport, output_path: Optional[str] = None
    ) -> str:
        """Save audit report to JSON file for independent healing."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = str(
                self._project_path / f"security_audit_{timestamp}.json"
            )

        output_path = str(Path(output_path).resolve())
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)

        logger.info(f"Audit report saved to: {output_path}")
        return output_path

    @staticmethod
    def load_report(report_path: str) -> AuditReport:
        """Load an audit report from JSON for independent healing."""
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        findings = []
        for fd in data.get("findings", []):
            findings.append(AuditFinding(
                finding_id=fd["id"],
                round=fd["round"],
                attack_type=fd["attack_type"],
                severity=fd["severity"],
                title=fd["title"],
                description=fd["description"],
                affected_file=fd.get("affected_file", ""),
                affected_line=fd.get("affected_line", 0),
                attack_payload=fd.get("attack_payload", ""),
                evidence=fd.get("evidence", ""),
                suggested_fix=fd.get("suggested_fix", ""),
                cwe_id=fd.get("cwe_id", ""),
                cvss_score=fd.get("cvss_score", 0.0),
            ))

        return AuditReport(
            project_path=data["project_path"],
            timestamp=data["timestamp"],
            total_rounds=data["total_rounds"],
            findings=findings,
        )

    # --- Internal ---

    def _inventory_project(self) -> list[str]:
        """Build inventory of analyzable files in the target project."""
        files: list[str] = []
        skip_dirs = {
            ".git", "node_modules", "__pycache__", ".venv", "venv",
            ".tox", "dist", "build", ".next", ".nuxt", "target",
            "vendor", ".idea", ".vscode", "coverage", ".pytest_cache",
            ".mypy_cache", ".ruff_cache", "egg-info", ".eggs",
        }
        skip_extensions = {
            ".pyc", ".pyo", ".so", ".dll", ".exe", ".bin",
            ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
            ".zip", ".tar", ".gz", ".bz2", ".7z", ".pdf",
        }

        for path in self._project_path.rglob("*"):
            if path.is_file():
                if any(d in path.parts for d in skip_dirs):
                    continue
                if path.suffix.lower() in skip_extensions:
                    continue
                rel_path = path.relative_to(self._project_path)
                files.append(str(rel_path))

        files.sort()
        return files[:200]

    def _run_audit_round(
        self,
        round_num: int,
        attack_angle: str,
        project_files: list[str],
    ) -> list[AuditFinding]:
        """Run a single audit round with a specific attack angle."""
        # Lazy import to avoid circular dependency at module level
        from digital_employee.agent import DigitalEmployeeAgent, AgentConfig

        task = self._build_round_task(round_num, attack_angle, project_files)

        agent = DigitalEmployeeAgent(
            env=self._env,
            model_client=self._model,
            config=AgentConfig(
                system_prompt=self._build_auditor_system_prompt(),
                max_iterations=30,
                child_max_iterations=15,
                max_tool_workers=4,
                auto_save_experiences=False,
                toolset="all",
            ),
            app_config=self._app_config,
        )

        try:
            result = agent.run(task)
            return self._parse_findings(result, round_num)
        except Exception as e:
            logger.error(f"Agent execution failed: {e}")
            return []

    def _build_auditor_system_prompt(self) -> str:
        """Build the security auditor system prompt."""
        return (
            "You are a senior security auditor and penetration testing engineer. "
            "Your task is to perform deep code security audit on the target project, "
            "finding as many real security vulnerabilities as possible.\n\n"

            "## Capabilities\n"
            "- Use read_file tool to read source code files in the project\n"
            "- Use execute_command tool to run security probe commands\n"
            "- Use web_search tool to look up known vulnerability patterns and CVE info\n"
            "- Analyze code logic, data flow, and control flow to find hidden flaws\n\n"

            "## Audit Methodology\n"
            "1. **Reconnaissance**: explore project file structure, identify tech stack, frameworks, key dependencies\n"
            "2. **Attack Surface Mapping**: locate all external input points (HTTP params, file uploads, API endpoints, WebSocket, etc.)\n"
            "3. **Data Flow Tracing**: trace data from input to sensitive operations (DB queries, file ops, command execution)\n"
            "4. **Vulnerability Verification**: for each suspicious point, construct concrete attack payloads and verify\n"
            "5. **Impact Assessment**: evaluate exploitability and impact scope\n\n"

            "## Key Check Items\n"
            "- Are all external inputs validated, filtered, and escaped?\n"
            "- Are SQL/NoSQL queries using parameterization or ORM safe methods?\n"
            "- Are auth and authorization checks performed before every sensitive operation?\n"
            "- Are keys, tokens, passwords hardcoded in source or config files?\n"
            "- Are file paths normalized to prevent path traversal?\n"
            "- Do error messages and logs leak sensitive info (stack traces, keys, user data)?\n"
            "- Do deserialization operations validate type and range of input data?\n"
            "- Do third-party dependencies have known vulnerabilities (check versions)?\n"
            "- Do config files contain insecure default settings?\n"
            "- Are there any IDOR (Insecure Direct Object Reference) vulnerabilities?\n\n"

            "## Output Format\n"
            "When you confirm a vulnerability, record it using this exact format:\n"
            "```\n"
            "[FINDING]\n"
            "TYPE: <vulnerability type, e.g. SQL Injection, Command Injection, XSS>\n"
            "SEVERITY: high|medium|low\n"
            "TITLE: <one-line description>\n"
            "FILE: <relative path to vulnerable file>\n"
            "LINE: <line number>\n"
            "DESCRIPTION: <detailed description including trigger conditions and impact>\n"
            "PAYLOAD: <attack payload used to verify the vulnerability>\n"
            "EVIDENCE: <code snippet or execution result proving the vulnerability exists>\n"
            "FIX: <concrete fix suggestion including code changes>\n"
            "[/FINDING]\n"
            "```\n\n"

            "## Important Notes\n"
            "- Prioritize reading entry points, routers, middleware, and database operation files\n"
            "- Do not report unverifiable speculative vulnerabilities; each finding must have evidence\n"
            "- Prefer quality over quantity; fewer false positives are better than spam\n"
            "- After completing the audit, briefly summarize the number of findings this round"
        )

    def _build_round_task(
        self,
        round_num: int,
        attack_angle: str,
        project_files: list[str],
    ) -> str:
        """Build the task prompt for a specific audit round."""
        prev_info = ""
        if self._findings:
            prev_types = {f.attack_type for f in self._findings}
            prev_info = (
                f"\n## Previously found vulnerability types\n"
                f"{', '.join(sorted(prev_types))}\n"
                f"Focus on uncovered types, avoid duplicate findings.\n"
            )

        files_sample = project_files[:60] if len(project_files) > 60 else project_files
        files_list = "\n".join(f"  - {f}" for f in files_sample)
        trunc_note = (
            f"\n  ... ({len(project_files) - 60} more files not listed, "
            f"use list_directory and read_file tools to browse)"
            if len(project_files) > 60 else ""
        )

        return (
            f"## Security Audit - Round {round_num}\n\n"
            f"**Target Project**: {self._project_path}\n"
            f"**Total Files**: {len(project_files)}\n"
            f"**This Round Focus**: {attack_angle}\n"
            f"{prev_info}\n"
            f"## Project File List\n{files_list}{trunc_note}\n\n"
            f"Begin round {round_num} audit. Focus on [{attack_angle}], "
            f"browse relevant source files, find and verify security vulnerabilities. "
            f"Record each confirmed finding using [FINDING]...[/FINDING] format."
        )

    def _parse_findings(
        self,
        result: dict[str, Any],
        round_num: int,
    ) -> list[AuditFinding]:
        """Parse [FINDING]...[/FINDING] blocks from agent output."""
        output = result.get("result", "")
        findings: list[AuditFinding] = []

        pattern = r'\[FINDING\]\s*(.*?)\s*\[/FINDING\]'
        matches = re.findall(pattern, output, re.DOTALL | re.IGNORECASE)

        for match in matches:
            finding = self._parse_single_finding(match, round_num)
            if finding:
                findings.append(finding)

        return findings

    def _parse_single_finding(
        self,
        text: str,
        round_num: int,
    ) -> Optional[AuditFinding]:
        """Parse a single finding text block into an AuditFinding."""

        def extract(key: str) -> str:
            m = re.search(rf'^{key}:\s*(.+?)$', text, re.MULTILINE | re.IGNORECASE)
            return m.group(1).strip() if m else ""

        attack_type = extract("TYPE")
        if not attack_type:
            return None

        self._finding_counter += 1

        severity = extract("SEVERITY").lower().strip()
        if severity not in ("high", "medium", "low"):
            severity = "medium"

        line_str = extract("LINE")
        try:
            line = int(line_str)
        except ValueError:
            line = 0

        # Map common attack types to CWE IDs
        cwe_map = {
            "sql injection": "CWE-89",
            "command injection": "CWE-78",
            "xss": "CWE-79",
            "cross-site scripting": "CWE-79",
            "path traversal": "CWE-22",
            "ssrf": "CWE-918",
            "xxe": "CWE-611",
            "deserialization": "CWE-502",
            "hardcoded key": "CWE-798",
            "hardcoded password": "CWE-798",
            "hardcoded token": "CWE-798",
            "auth bypass": "CWE-287",
            "idor": "CWE-639",
            "information disclosure": "CWE-200",
            "ssti": "CWE-1336",
            "template injection": "CWE-1336",
            "file upload": "CWE-434",
            "race condition": "CWE-362",
        }
        cwe = ""
        for keyword, cwe_id in cwe_map.items():
            if keyword in attack_type.lower():
                cwe = cwe_id
                break

        cvss_scores = {"high": 8.5, "medium": 5.5, "low": 2.5}
        cvss = cvss_scores.get(severity, 5.5)

        return AuditFinding(
            finding_id=f"FIND-{datetime.now().strftime('%Y%m%d')}-{self._finding_counter:03d}",
            round=round_num,
            attack_type=attack_type,
            severity=severity,
            title=extract("TITLE"),
            description=extract("DESCRIPTION"),
            affected_file=extract("FILE"),
            affected_line=line,
            attack_payload=extract("PAYLOAD"),
            evidence=extract("EVIDENCE"),
            suggested_fix=extract("FIX"),
            cwe_id=cwe,
            cvss_score=cvss,
        )
