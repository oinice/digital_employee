"""LocalEnvironment - 本地执行后端。

直接在宿主操作系统上执行命令和文件操作。
适用于原型开发和个人自动化场景。

安全注意：此环境无隔离，所有安全策略必须在此层之上执行。
"""

from __future__ import annotations

import os
import platform
import subprocess
import time
from pathlib import Path
from typing import Optional

import httpx

from digital_employee.environment.base import (
    BaseEnvironment,
    CommandResult,
    EnvironmentInfo,
    FileInfo,
)


class LocalEnvironment(BaseEnvironment):
    """本地执行环境 - 直接在宿主 OS 上运行。"""

    @property
    def env_type(self) -> str:
        return "local"

    def get_info(self) -> EnvironmentInfo:
        if self._info is None:
            self._info = EnvironmentInfo(
                env_type="local",
                hostname=platform.node(),
                os_name=f"{platform.system()} {platform.release()}",
                python_version=platform.python_version(),
                working_dir=str(Path(self._work_dir).resolve()),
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
        work_dir = cwd or self._work_dir
        full_env = os.environ.copy()
        if env:
            full_env.update(env)

        start = time.perf_counter()
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=work_dir,
                env=full_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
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
        except subprocess.TimeoutExpired as e:
            duration = (time.perf_counter() - start) * 1000
            return CommandResult(
                exit_code=-1,
                stdout=e.stdout or "",
                stderr=e.stderr or f"命令超时 ({timeout}s)",
                timed_out=True,
                duration_ms=duration,
            )

    # --- 文件操作 ---

    def _resolve(self, path: str) -> str:
        """解析相对于工作目录的路径。"""
        p = Path(path)
        if not p.is_absolute():
            p = Path(self._work_dir) / p
        return str(p.resolve())

    def read_file(self, path: str, offset: int = 0, limit: Optional[int] = None) -> str:
        resolved = self._resolve(path)
        if not os.path.exists(resolved):
            raise FileNotFoundError(f"文件不存在: {resolved}")
        with open(resolved, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        selected = lines[offset:] if limit is None else lines[offset:offset + limit]
        return "".join(selected)

    def write_file(self, path: str, content: str, force: bool = False) -> bool:
        resolved = self._resolve(path)
        if not force and os.path.exists(resolved):
            raise FileExistsError(f"文件已存在: {resolved}（使用 force=True 覆盖）")
        os.makedirs(os.path.dirname(resolved), exist_ok=True)
        with open(resolved, "w", encoding="utf-8") as f:
            f.write(content)
        return True

    def file_exists(self, path: str) -> bool:
        return os.path.exists(self._resolve(path))

    def file_info(self, path: str) -> FileInfo:
        resolved = self._resolve(path)
        if not os.path.exists(resolved):
            return FileInfo(path=resolved, size=0, mtime=0, exists=False)
        stat = os.stat(resolved)
        return FileInfo(
            path=resolved,
            size=stat.st_size,
            mtime=stat.st_mtime,
            is_dir=os.path.isdir(resolved),
            exists=True,
        )

    def list_directory(self, path: str) -> list[str]:
        resolved = self._resolve(path)
        if not os.path.isdir(resolved):
            raise NotADirectoryError(f"不是目录: {resolved}")
        return os.listdir(resolved)

    def delete_file(self, path: str) -> bool:
        resolved = self._resolve(path)
        if not os.path.exists(resolved):
            return False
        if os.path.isdir(resolved):
            import shutil
            shutil.rmtree(resolved)
        else:
            os.remove(resolved)
        return True

    def make_directory(self, path: str, parents: bool = True) -> bool:
        resolved = self._resolve(path)
        os.makedirs(resolved, exist_ok=parents)
        return True

    # --- 网络操作 ---

    def http_get(self, url: str, headers: Optional[dict[str, str]] = None, timeout: float = 30.0) -> str:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.text

    def http_post(
        self,
        url: str,
        body: str = "",
        headers: Optional[dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> str:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.post(url, content=body, headers=headers)
            resp.raise_for_status()
            return resp.text

    # --- 进程管理 ---

    def cleanup(self) -> None:
        pass  # 本地环境无需清理
