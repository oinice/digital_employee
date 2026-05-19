"""LogAnalyzerPlugin — log analysis with P0/P1/P2 alerting.

Scans log content for error patterns, classifies severity,
and supports self-evolving pattern learning.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


# Predefined error patterns with severity levels
ERROR_PATTERNS: dict[str, int] = {
    # P0 — Critical: immediate action required
    "fatal error": 0,
    "out of memory": 0,
    "disk full": 0,
    "database connection refused": 0,
    "connection reset": 0,
    "segmentation fault": 0,
    "kernel panic": 0,
    "data corruption": 0,
    "unauthorized access": 0,
    "security breach": 0,

    # P1 — High: ticket + investigate
    "error": 1,
    "exception": 1,
    "traceback": 1,
    "timeout": 1,
    "connection refused": 1,
    "permission denied": 1,
    "not found": 1,
    "failed to connect": 1,
    "500 internal server error": 1,
    "502 bad gateway": 1,
    "503 service unavailable": 1,
    "504 gateway timeout": 1,
    "ssl error": 1,
    "certificate expired": 1,
    "rate limit exceeded": 1,

    # P2 — Medium: log and review
    "warning": 2,
    "deprecated": 2,
    "retry": 2,
    "slow query": 2,
    "high latency": 2,
    "resource warning": 2,
    "config drift": 2,
    "version mismatch": 2,
}


@dataclass
class AlertFinding:
    severity: str  # P0, P1, P2
    pattern: str
    message: str
    source: str = ""
    line: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class LogAnalysisReport:
    findings: list[AlertFinding] = field(default_factory=list)
    total_lines: int = 0
    total_findings: int = 0
    p0_count: int = 0
    p1_count: int = 0
    p2_count: int = 0


class LogAnalyzerPlugin:
    """Log analysis plugin with severity classification and self-evolution."""

    def __init__(self, patterns: Optional[dict[str, int]] = None) -> None:
        self._patterns = patterns or ERROR_PATTERNS.copy()
        self._learned_patterns: dict[str, int] = {}

    def scan_log_content(self, content: str, source: str = "") -> LogAnalysisReport:
        """Scan log text content for error patterns."""
        report = LogAnalysisReport()
        lines = content.split("\n")
        report.total_lines = len(lines)

        for line_no, line in enumerate(lines, 1):
            sanitized = self.sanitize_log_line(line)
            for pattern, severity_level in self._patterns.items():
                if re.search(pattern, sanitized, re.IGNORECASE):
                    if self._is_false_positive(sanitized, pattern):
                        continue

                    severity_label = {0: "P0", 1: "P1", 2: "P2"}[severity_level]
                    finding = AlertFinding(
                        severity=severity_label,
                        pattern=pattern,
                        message=sanitized.strip()[:500],
                        source=source,
                        line=line_no,
                    )
                    report.findings.append(finding)
                    report.total_findings += 1

                    if severity_level == 0:
                        report.p0_count += 1
                    elif severity_level == 1:
                        report.p1_count += 1
                    else:
                        report.p2_count += 1

                    break  # One pattern match per line

        return report

    def scan_log_file(self, file_path: str) -> LogAnalysisReport:
        """Scan a single log file."""
        path = Path(file_path)
        if not path.exists():
            logger.warning(f"Log file not found: {file_path}")
            return LogAnalysisReport()

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            return self.scan_log_content(content, source=str(path))
        except Exception as e:
            logger.error(f"Failed to read log file {file_path}: {e}")
            return LogAnalysisReport()

    def scan_log_directory(self, directory: str, glob_pattern: str = "*.log") -> LogAnalysisReport:
        """Scan all log files in a directory."""
        dir_path = Path(directory)
        if not dir_path.is_dir():
            logger.warning(f"Not a directory: {directory}")
            return LogAnalysisReport()

        combined = LogAnalysisReport()
        for log_file in dir_path.glob(glob_pattern):
            report = self.scan_log_file(str(log_file))
            combined.findings.extend(report.findings)
            combined.total_lines += report.total_lines
            combined.total_findings += report.total_findings
            combined.p0_count += report.p0_count
            combined.p1_count += report.p1_count
            combined.p2_count += report.p2_count

        return combined

    def sanitize_log_line(self, line: str) -> str:
        """Strip sensitive data from log lines before analysis.

        Redacts: API keys, tokens, passwords, secrets, email addresses.
        """
        sanitized = line

        # Redact API key patterns
        sanitized = re.sub(r'(?:api[_-]?key|apikey|api_secret)\s*[:=]\s*\S+',
                           r'\g<0>', sanitized, flags=re.IGNORECASE)
        # Redact JWT-style tokens
        sanitized = re.sub(r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
                           '[REDACTED_JWT]', sanitized)
        # Redact passwords in connection strings
        sanitized = re.sub(r'password\s*[:=]\s*\S+',
                           'password=[REDACTED]', sanitized, flags=re.IGNORECASE)
        # Redact emails
        sanitized = re.sub(r'[\w.-]+@[\w.-]+\.\w+',
                           '[REDACTED_EMAIL]', sanitized)
        # Redact bearer tokens
        sanitized = re.sub(r'bearer\s+\S+',
                           'Bearer [REDACTED]', sanitized, flags=re.IGNORECASE)
        # Redact AWS-style keys
        sanitized = re.sub(r'AKIA[0-9A-Z]{16}', '[REDACTED_AWS_KEY]', sanitized)
        sanitized = re.sub(r'sk-[0-9a-zA-Z]{32,}', '[REDACTED_SK_KEY]', sanitized)

        return sanitized

    def _is_false_positive(self, line: str, pattern: str) -> bool:
        """Check if a matched line is a false positive."""
        # Skip lines that are comments about patterns
        comment_markers = ["# ERROR_PATTERNS", "# error patterns", "ERROR_PATTERNS ="]
        for marker in comment_markers:
            if marker.lower() in line.lower():
                return True
        return False

    def learn_new_patterns(self, content: str, min_occurrences: int = 3) -> int:
        """Self-evolution: extract new error patterns from log content.

        Finds repeated error-like phrases in log content and adds them
        to the pattern set. Returns the number of new patterns learned.
        """
        lines = content.split("\n")
        error_lines = [
            line for line in lines
            if any(kw in line.lower() for kw in ("error", "fail", "exception", "critical", "fatal"))
        ]

        # Extract common phrases from error lines
        phrase_counts: dict[str, int] = {}
        for line in error_lines:
            # Extract key phrases (words between quotes or after keywords)
            for match in re.finditer(
                r'(?:error|fail|exception|critical|fatal)[:\s]+(.+?)(?:$|[\.\n])',
                line, re.IGNORECASE,
            ):
                phrase = match.group(1).strip().lower()
                if len(phrase) > 5:
                    phrase_counts[phrase] = phrase_counts.get(phrase, 0) + 1

        # Add frequent patterns as P2 (lowest severity — human review needed)
        new_count = 0
        for phrase, count in phrase_counts.items():
            if count >= min_occurrences and phrase not in self._patterns:
                self._learned_patterns[phrase] = 2  # P2 by default
                new_count += 1

        if new_count:
            self._patterns.update(self._learned_patterns)
            logger.info(f"Learned {new_count} new error patterns")

        return new_count

    @property
    def pattern_count(self) -> int:
        return len(self._patterns)

    @property
    def learned_count(self) -> int:
        return len(self._learned_patterns)
