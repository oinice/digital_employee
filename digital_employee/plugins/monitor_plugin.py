"""MonitorPlugin — multi-dimensional health monitoring.

Supports: HTTP, TCP, SSL, System (Disk/Memory/CPU), Docker.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

import httpx

logger = logging.getLogger(__name__)


@dataclass
class MonitorResult:
    target_id: str
    target_name: str
    check_type: str
    status: bool  # True = healthy
    message: str = ""
    response_time_ms: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class MonitorReport:
    results: list[MonitorResult] = field(default_factory=list)
    total_checks: int = 0
    passed: int = 0
    failed: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


class MonitorPlugin:
    """Multi-dimensional health monitoring plugin."""

    def __init__(self, targets: list[dict]) -> None:
        self._targets = targets

    def run_all_checks(self) -> MonitorReport:
        """Run all enabled health checks and return a report."""
        report = MonitorReport()

        for target in self._targets:
            if not target.get("enabled", True):
                continue

            target_type = target.get("type", "")
            check_func = {
                "http": self.check_http,
                "tcp": self.check_tcp,
                "ssl": self.check_ssl_cert,
                "system": self.check_system,
                "docker": self.check_docker,
            }.get(target_type)

            if check_func is None:
                logger.warning(f"Unknown target type: {target_type}")
                continue

            result = check_func(target)
            report.results.append(result)
            report.total_checks += 1
            if result.status:
                report.passed += 1
            else:
                report.failed += 1

        return report

    # --- Check functions ---

    def check_http(self, target: dict) -> MonitorResult:
        """HTTP health check."""
        endpoint = target.get("endpoint", "")
        method = target.get("method", "GET")
        expected_status = target.get("expected_status", 200)
        threshold_ms = target.get("threshold_ms", 2000)
        body_regex = target.get("body_regex")

        start = time.perf_counter()
        try:
            with httpx.Client(timeout=30.0, follow_redirects=True) as client:
                resp = client.request(method, endpoint)
                duration = (time.perf_counter() - start) * 1000

                if resp.status_code != expected_status:
                    return MonitorResult(
                        target_id=target["id"],
                        target_name=target.get("name", ""),
                        check_type="http",
                        status=False,
                        message=f"Expected status {expected_status}, got {resp.status_code}",
                        response_time_ms=duration,
                    )

                if body_regex:
                    import re
                    if not re.search(body_regex, resp.text):
                        return MonitorResult(
                            target_id=target["id"],
                            target_name=target.get("name", ""),
                            check_type="http",
                            status=False,
                            message=f"Body does not match regex: {body_regex}",
                            response_time_ms=duration,
                        )

                if duration > threshold_ms:
                    return MonitorResult(
                        target_id=target["id"],
                        target_name=target.get("name", ""),
                        check_type="http",
                        status=False,
                        message=f"Response time {duration:.0f}ms exceeds threshold {threshold_ms}ms",
                        response_time_ms=duration,
                    )

                return MonitorResult(
                    target_id=target["id"],
                    target_name=target.get("name", ""),
                    check_type="http",
                    status=True,
                    message=f"HTTP {resp.status_code} in {duration:.0f}ms",
                    response_time_ms=duration,
                )
        except Exception as e:
            duration = (time.perf_counter() - start) * 1000
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="http",
                status=False,
                message=f"HTTP check failed: {e}",
                response_time_ms=duration,
            )

    def check_tcp(self, target: dict) -> MonitorResult:
        """TCP port connectivity check."""
        endpoint = target.get("endpoint", "")
        host, _, port_str = endpoint.partition(":")
        port = int(port_str) if port_str else 80

        start = time.perf_counter()
        try:
            sock = socket.create_connection((host, port), timeout=10.0)
            sock.close()
            duration = (time.perf_counter() - start) * 1000
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="tcp",
                status=True,
                message=f"TCP {host}:{port} reachable in {duration:.0f}ms",
                response_time_ms=duration,
            )
        except Exception as e:
            duration = (time.perf_counter() - start) * 1000
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="tcp",
                status=False,
                message=f"TCP {host}:{port} unreachable: {e}",
                response_time_ms=duration,
            )

    def check_ssl_cert(self, target: dict) -> MonitorResult:
        """SSL certificate expiry check."""
        endpoint = target.get("endpoint", "")
        host, _, port_str = endpoint.partition(":")
        port = int(port_str) if port_str else 443
        warn_days = target.get("warn_days", 30)
        critical_days = target.get("critical_days", 7)

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    expiry_str = cert.get("notAfter", "")
                    if expiry_str:
                        expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                        days_left = (expiry - datetime.now()).days

                        if days_left <= critical_days:
                            return MonitorResult(
                                target_id=target["id"],
                                target_name=target.get("name", ""),
                                check_type="ssl",
                                status=False,
                                message=f"SSL cert expires in {days_left} days (CRITICAL)",
                            )
                        elif days_left <= warn_days:
                            return MonitorResult(
                                target_id=target["id"],
                                target_name=target.get("name", ""),
                                check_type="ssl",
                                status=False,
                                message=f"SSL cert expires in {days_left} days (WARNING)",
                            )

                        return MonitorResult(
                            target_id=target["id"],
                            target_name=target.get("name", ""),
                            check_type="ssl",
                            status=True,
                            message=f"SSL cert valid for {days_left} days",
                        )
        except Exception as e:
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="ssl",
                status=False,
                message=f"SSL check failed: {e}",
            )

        return MonitorResult(
            target_id=target["id"],
            target_name=target.get("name", ""),
            check_type="ssl",
            status=False,
            message="SSL check: no cert data",
        )

    def check_system(self, target: dict) -> MonitorResult:
        """System resource check (disk, memory, CPU)."""
        disk_threshold = target.get("disk_threshold_pct", 90)
        memory_threshold = target.get("memory_threshold_pct", 90)
        cpu_threshold = target.get("cpu_threshold_pct", 95)

        issues: list[str] = []

        # Disk check
        try:
            if os.name == "nt":
                import shutil
                usage = shutil.disk_usage(".")
                disk_pct = (1 - usage.free / usage.total) * 100
            else:
                result = subprocess.run(
                    "df -h / | tail -1 | awk '{print $5}' | sed 's/%//'",
                    shell=True, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=10,
                )
                disk_pct = float(result.stdout.strip()) if result.stdout.strip() else 0.0

            if disk_pct > disk_threshold:
                issues.append(f"Disk usage {disk_pct:.1f}% exceeds {disk_threshold}%")
        except Exception as e:
            issues.append(f"Disk check error: {e}")

        # Memory check
        try:
            import psutil
            mem = psutil.virtual_memory()
            if mem.percent > memory_threshold:
                issues.append(f"Memory usage {mem.percent:.1f}% exceeds {memory_threshold}%")
        except ImportError:
            try:
                result = subprocess.run(
                    "free | grep Mem | awk '{print $3/$2 * 100}'",
                    shell=True, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=10,
                )
                mem_pct = float(result.stdout.strip()) if result.stdout.strip() else 0.0
                if mem_pct > memory_threshold:
                    issues.append(f"Memory usage {mem_pct:.1f}% exceeds {memory_threshold}%")
            except Exception:
                pass  # Skip memory check on unsupported platforms

        # CPU check
        try:
            import psutil
            cpu_pct = psutil.cpu_percent(interval=1)
            if cpu_pct > cpu_threshold:
                issues.append(f"CPU usage {cpu_pct:.1f}% exceeds {cpu_threshold}%")
        except ImportError:
            pass  # Skip CPU check if psutil not available

        if issues:
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="system",
                status=False,
                message="; ".join(issues),
            )

        return MonitorResult(
            target_id=target["id"],
            target_name=target.get("name", ""),
            check_type="system",
            status=True,
            message="System resources healthy",
        )

    def check_docker(self, target: dict) -> MonitorResult:
        """Docker container running status check."""
        containers = target.get("containers", [])
        if not containers:
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="docker",
                status=True,
                message="No containers configured",
            )

        issues: list[str] = []
        for container in containers:
            try:
                result = subprocess.run(
                    f"docker ps --filter name={container} --format '{{{{.Status}}}}'",
                    shell=True, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=10,
                )
                if not result.stdout.strip():
                    issues.append(f"Container '{container}' is not running")
                elif "Up" not in result.stdout:
                    issues.append(f"Container '{container}': {result.stdout.strip()}")
            except Exception as e:
                issues.append(f"Container '{container}' check failed: {e}")

        if issues:
            return MonitorResult(
                target_id=target["id"],
                target_name=target.get("name", ""),
                check_type="docker",
                status=False,
                message="; ".join(issues),
            )

        return MonitorResult(
            target_id=target["id"],
            target_name=target.get("name", ""),
            check_type="docker",
            status=True,
            message=f"All {len(containers)} containers running",
        )
