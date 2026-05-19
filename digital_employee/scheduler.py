"""CronScheduler — scheduled task execution for DigitalEmployee.

Runs recurring agent tasks, health checks, and security scans
on configurable schedules using APScheduler.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


class CronScheduler:
    """Simple cron scheduler for recurring agent tasks.

    Uses APScheduler if available, falls back to a minimal in-process scheduler.
    """

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}
        self._running = False
        self._scheduler: Optional[object] = None

        try:
            from apscheduler.schedulers.background import BackgroundScheduler
            self._scheduler = BackgroundScheduler()
            self._use_apscheduler = True
            logger.info("Using APScheduler for cron jobs")
        except ImportError:
            self._use_apscheduler = False
            logger.info("APScheduler not installed, using simple interval-based scheduler")

    def add_job(
        self,
        job_id: str,
        func: Callable[..., Any],
        trigger: str = "interval",
        **kwargs: Any,
    ) -> None:
        """Add a scheduled job.

        Args:
            job_id: Unique job identifier
            func: Function to execute
            trigger: 'interval' or 'cron'
            **kwargs: Trigger arguments (minutes=60, cron='0 9 * * *', etc.)
        """
        job_def = {
            "id": job_id,
            "func": func,
            "trigger": trigger,
            "kwargs": kwargs,
        }
        self._jobs[job_id] = job_def

        if self._scheduler and self._use_apscheduler:
            if trigger == "cron":
                cron_expr = kwargs.get("cron", "0 9 * * *")
                parts = cron_expr.split()
                self._scheduler.add_job(
                    func, "cron",
                    minute=parts[0], hour=parts[1],
                    day=parts[2], month=parts[3],
                    day_of_week=parts[4],
                    id=job_id,
                )
            else:
                minutes = kwargs.get("minutes", 60)
                self._scheduler.add_job(
                    func, "interval",
                    minutes=minutes,
                    id=job_id,
                )

            logger.info(f"Added job '{job_id}' trigger={trigger}")

    def remove_job(self, job_id: str) -> bool:
        """Remove a scheduled job."""
        if job_id in self._jobs:
            del self._jobs[job_id]
            if self._scheduler and self._use_apscheduler:
                try:
                    self._scheduler.remove_job(job_id)
                except Exception:
                    pass
            return True
        return False

    def list_jobs(self) -> list[dict[str, Any]]:
        """List all scheduled jobs."""
        return [
            {"id": j["id"], "trigger": j["trigger"], "kwargs": j["kwargs"]}
            for j in self._jobs.values()
        ]

    def start(self) -> None:
        """Start the scheduler."""
        if self._running:
            return
        self._running = True

        if self._scheduler and self._use_apscheduler:
            self._scheduler.start()
            logger.info(f"Scheduler started with {len(self._jobs)} jobs")

    def stop(self) -> None:
        """Stop the scheduler."""
        if not self._running:
            return
        self._running = False

        if self._scheduler and self._use_apscheduler:
            self._scheduler.shutdown(wait=False)
            logger.info("Scheduler stopped")

    def __del__(self) -> None:
        self.stop()


# --- Predefined job factories ---


def create_security_scan_job(
    config_path: Optional[str] = None,
    interval_minutes: int = 360,  # Every 6 hours
) -> Callable[[], None]:
    """Create a periodic security scan job."""

    def run_scan() -> None:
        from digital_employee.config.loader import load_config
        from digital_employee.environment.local import LocalEnvironment
        from digital_employee.security.attack_simulator import AttackSimulator
        from digital_employee.security.vulnerability_evaluator import VulnerabilityEvaluator
        from digital_employee.security.attack_simulator import AttackResult
        from digital_employee.tools.execute_command import execute_command
        from digital_employee.tools.read_file import execute_read_file
        from digital_employee.tools.write_file import execute_write_file

        config = load_config(config_path)
        env = LocalEnvironment()

        simulator = AttackSimulator(
            execute_command_fn=lambda **kw: execute_command(**kw, _env=env),
            read_file_fn=lambda **kw: execute_read_file(**kw, _env=env),
            write_file_fn=lambda **kw: execute_write_file(**kw, _env=env),
            env_type=config.environment.backend,
            enabled_templates=config.security.self_healing.attack_templates,
        )

        scan_result = simulator.run_security_scan()
        evaluator = VulnerabilityEvaluator()

        attack_results = []
        for r in scan_result["results"]:
            attack_results.append(AttackResult(
                attack_type=r["type"], payload="", success=r["breached"],
                output=r["output"], error=r.get("error"),
                duration_ms=r.get("duration_ms", 0),
            ))

        eval_summary = evaluator.evaluate_with_summary(attack_results)
        vulns = eval_summary["summary"]["vulnerabilities_found"]
        score = eval_summary["summary"]["security_score"]

        logger.info(f"Scheduled security scan: {vulns} vulns found, score={score}")
        if vulns > 0:
            logger.warning(f"Security scan found {vulns} vulnerabilities!")

        env.cleanup()

    return run_scan


def create_health_check_job(
    targets_path: Optional[str] = None,
    interval_minutes: int = 5,
) -> Callable[[], None]:
    """Create a periodic health check job."""

    def run_health_check() -> None:
        from digital_employee.plugins.monitor_plugin import MonitorPlugin

        import yaml
        target_path = targets_path or str(
            Path(__file__).resolve().parent.parent / "config" / "targets.yaml"
        )

        try:
            with open(target_path, "r", encoding="utf-8") as f:
                config = yaml.safe_load(f)
            targets = config.get("targets", [])
        except Exception as e:
            logger.error(f"Failed to load targets: {e}")
            return

        plugin = MonitorPlugin(targets)
        report = plugin.run_all_checks()

        if report.failed > 0:
            logger.warning(
                f"Health check: {report.passed}/{report.total_checks} passed, "
                f"{report.failed} failed"
            )
            for r in report.results:
                if not r.status:
                    logger.warning(f"  [FAIL] {r.target_name}: {r.message}")
        else:
            logger.info(f"Health check: all {report.total_checks} targets healthy")

    return run_health_check


def create_log_scan_job(
    log_directory: str = ".",
    interval_minutes: int = 30,
) -> Callable[[], None]:
    """Create a periodic log scan job."""

    def run_log_scan() -> None:
        from digital_employee.plugins.log_analyzer_plugin import LogAnalyzerPlugin

        plugin = LogAnalyzerPlugin()
        report = plugin.scan_log_directory(log_directory, glob_pattern="*.log")

        if report.p0_count > 0:
            logger.critical(f"Log scan: {report.p0_count} P0 alerts found!")
        if report.p1_count > 0:
            logger.warning(f"Log scan: {report.p1_count} P1 alerts found")
        if report.total_findings > 0:
            logger.info(
                f"Log scan: {report.total_findings} issues "
                f"(P0:{report.p0_count} P1:{report.p1_count} P2:{report.p2_count})"
            )
        else:
            logger.info(f"Log scan: no issues ({report.total_lines} lines)")

    return run_log_scan
