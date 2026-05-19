"""DockerEnvironment - Docker 容器沙箱执行后端。

利用 Docker 容器提供高隔离级别的执行环境。
容器首次创建后可复用，通过 docker exec 注入命令。
容器环境自动绕过命令审批（已被隔离）。
"""

from __future__ import annotations

import json
import platform
import subprocess
import time
from pathlib import Path
from typing import Optional

from digital_employee.environment.base import (
    BaseEnvironment,
    CommandResult,
    EnvironmentInfo,
    FileInfo,
)


class DockerEnvironment(BaseEnvironment):
    """Docker 容器执行环境 - 高隔离沙箱。"""

    def __init__(
        self,
        work_dir: str = "/workspace",
        image: str = "python:3.12-slim",
        container_name: str = "digital_employee_sandbox",
        auto_remove: bool = False,
    ) -> None:
        super().__init__(work_dir=work_dir)
        self._image = image
        self._container_name = container_name
        self._auto_remove = auto_remove
        self._container_id: Optional[str] = None
        self._ensure_container()

    @property
    def env_type(self) -> str:
        return "docker"

    def _ensure_container(self) -> None:
        """确保容器存在并正在运行。"""
        # 检查容器是否已存在
        result = self._docker(
            f"ps -a --filter name={self._container_name} --format json",
            capture=True,
        )
        if result.stdout.strip():
            try:
                info = json.loads(result.stdout.strip())
                self._container_id = info.get("ID", "")
            except (json.JSONDecodeError, KeyError):
                self._container_id = None

        if self._container_id:
            # 容器存在，确保在运行
            self._docker(f"start {self._container_id}")
        else:
            # 创建新容器
            self._create_container()

    def _create_container(self) -> None:
        """创建 Docker 容器。"""
        rm_flag = "--rm" if self._auto_remove else ""
        cmd = (
            f"run -d {rm_flag} --name {self._container_name} "
            f"-v {Path.cwd()}:/workspace "
            f"-w {self._work_dir} "
            f"{self._image} tail -f /dev/null"
        )
        result = self._docker(cmd, capture=True)
        if result.exit_code != 0:
            raise RuntimeError(f"无法创建 Docker 容器: {result.stderr}")
        self._container_id = result.stdout.strip()

    def _docker(self, args: str, capture: bool = True) -> CommandResult:
        """执行 docker 命令。"""
        full_cmd = f"docker {args}"
        proc = subprocess.run(
            full_cmd, shell=True, capture_output=capture, text=True,
            encoding="utf-8", errors="replace", timeout=120,
        )
        return CommandResult(
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )

    def _docker_exec(self, command: str, timeout: float = 60.0) -> CommandResult:
        """在容器内执行命令。"""
        escaped = command.replace("'", "'\\''")
        start = time.perf_counter()
        proc = subprocess.run(
            f"docker exec {self._container_name} bash -c '{escaped}'",
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8", errors="replace",
            timeout=timeout,
        )
        duration = (time.perf_counter() - start) * 1000
        return CommandResult(
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
            duration_ms=duration,
        )

    def get_info(self) -> EnvironmentInfo:
        if self._info is None:
            info = self._docker(f"inspect {self._container_id}", capture=True)
            try:
                details = json.loads(info.stdout)[0]
                hostname = details.get("Config", {}).get("Hostname", "")
            except (json.JSONDecodeError, IndexError, KeyError):
                hostname = ""
            self._info = EnvironmentInfo(
                env_type="docker",
                hostname=hostname or self._container_name,
                os_name=f"Docker ({self._image})",
                python_version="",
                working_dir=self._work_dir,
                extra={"container_id": self._container_id or "",
                        "image": self._image},
            )
        return self._info

    # --- 命令执行 ---

    def execute(
        self,
        command: str,
        cwd: Optional[str] = None,
        timeout: float = 60.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        parts = []
        if cwd:
            parts.append(f"cd {cwd}")
        if env:
            for k, v in env.items():
                parts.append(f"export {k}='{v}'")
        parts.append(command)
        full_cmd = " && ".join(parts)
        return self._docker_exec(full_cmd, timeout=timeout)

    # --- 文件操作 ---

    def read_file(self, path: str, offset: int = 0, limit: Optional[int] = None) -> str:
        if limit is not None:
            cmd = f"tail -n +{offset + 1} {path} | head -n {limit}"
        elif offset > 0:
            cmd = f"tail -n +{offset + 1} {path}"
        else:
            cmd = f"cat {path}"
        result = self._docker_exec(cmd)
        if result.exit_code != 0:
            raise FileNotFoundError(f"读取文件失败: {path} - {result.stderr}")
        return result.stdout

    def write_file(self, path: str, content: str, force: bool = False) -> bool:
        if not force:
            check = self._docker_exec(f"test -e {path} && echo EXISTS || echo OK")
            if "EXISTS" in check.stdout:
                raise FileExistsError(f"文件已存在: {path}（使用 force=True 覆盖）")
        escaped = content.replace("'", "'\\''")
        self._docker_exec(f"mkdir -p $(dirname {path})")
        result = self._docker_exec(f"cat > {path} << 'DIGITAL_EMPLOYEE_EOF'\n{content}\nDIGITAL_EMPLOYEE_EOF")
        return result.exit_code == 0

    def file_exists(self, path: str) -> bool:
        result = self._docker_exec(f"test -e {path} && echo YES || echo NO")
        return "YES" in result.stdout

    def file_info(self, path: str) -> FileInfo:
        result = self._docker_exec(f"stat --format='%s %Y %F' {path} 2>/dev/null || echo 'MISSING'")
        if "MISSING" in result.stdout:
            return FileInfo(path=path, size=0, mtime=0, exists=False)
        parts = result.stdout.strip().split(" ", 2)
        size = int(parts[0]) if len(parts) > 0 else 0
        mtime = float(parts[1]) if len(parts) > 1 else 0.0
        is_dir = "directory" in parts[2] if len(parts) > 2 else False
        return FileInfo(path=path, size=size, mtime=mtime, is_dir=is_dir, exists=True)

    def list_directory(self, path: str) -> list[str]:
        result = self._docker_exec(f"ls -1 {path}")
        if result.exit_code != 0:
            raise NotADirectoryError(f"不是目录: {path} - {result.stderr}")
        return [line for line in result.stdout.strip().split("\n") if line]

    def delete_file(self, path: str) -> bool:
        result = self._docker_exec(f"rm -rf {path}")
        return result.exit_code == 0

    def make_directory(self, path: str, parents: bool = True) -> bool:
        flag = "-p" if parents else ""
        result = self._docker_exec(f"mkdir {flag} {path}")
        return result.exit_code == 0

    # --- 网络操作 ---

    def http_get(self, url: str, headers: Optional[dict[str, str]] = None, timeout: float = 30.0) -> str:
        header_arg = ""
        if headers:
            for k, v in headers.items():
                header_arg += f" -H '{k}: {v}'"
        cmd = f"curl -sS --max-time {int(timeout)} {header_arg} '{url}'"
        result = self._docker_exec(cmd, timeout=timeout + 5)
        if result.exit_code != 0:
            raise RuntimeError(f"HTTP GET 失败: {url} - {result.stderr}")
        return result.stdout

    def http_post(
        self,
        url: str,
        body: str = "",
        headers: Optional[dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> str:
        header_arg = ""
        if headers:
            for k, v in headers.items():
                header_arg += f" -H '{k}: {v}'"
        body_escaped = body.replace("'", "'\\''")
        cmd = f"curl -sS --max-time {int(timeout)} {header_arg} -d '{body_escaped}' '{url}'"
        result = self._docker_exec(cmd, timeout=timeout + 5)
        if result.exit_code != 0:
            raise RuntimeError(f"HTTP POST 失败: {url} - {result.stderr}")
        return result.stdout

    # --- 进程管理 ---

    def cleanup(self) -> None:
        if self._auto_remove and self._container_id:
            self._docker(f"stop {self._container_id}")
        # 不自动删除，保留容器供复用
