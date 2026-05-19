"""SSHEnvironment - SSH 远程执行后端。

通过 SSH 连接远程服务器，适用于远程运维场景。
文件操作和命令执行均通过 SSH 通道。
"""

from __future__ import annotations

import os
import platform
import time
from pathlib import Path
from typing import Optional

from digital_employee.environment.base import (
    BaseEnvironment,
    CommandResult,
    EnvironmentInfo,
    FileInfo,
)


class SSHEnvironment(BaseEnvironment):
    """SSH 远程执行环境。"""

    def __init__(
        self,
        work_dir: str = "/home/deployer",
        host: str = "localhost",
        port: int = 22,
        username: str = "deployer",
        key_path: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        super().__init__(work_dir=work_dir)
        self._host = host
        self._port = port
        self._username = username
        self._key_path = os.path.expanduser(key_path) if key_path else None
        self._password = password
        self._client: Optional[paramiko.SSHClient] = None
        self._sftp: Optional[paramiko.SFTPClient] = None
        self._connect()

    @property
    def env_type(self) -> str:
        return "ssh"

    def _connect(self) -> None:
        """建立 SSH 连接。"""
        import paramiko
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs: dict = {
            "hostname": self._host,
            "port": self._port,
            "username": self._username,
            "timeout": 30,
        }
        if self._key_path and os.path.exists(self._key_path):
            connect_kwargs["key_filename"] = self._key_path
        elif self._password:
            connect_kwargs["password"] = self._password
        else:
            # 尝试默认密钥
            default_key = Path.home() / ".ssh" / "id_rsa"
            if default_key.exists():
                connect_kwargs["key_filename"] = str(default_key)

        try:
            self._client.connect(**connect_kwargs)
            self._sftp = self._client.open_sftp()
        except Exception as e:
            raise ConnectionError(f"SSH 连接失败 {self._host}:{self._port} - {e}") from e

    def _ensure_connected(self) -> None:
        """确保连接仍然有效。"""
        if self._client is None or self._client.get_transport() is None:
            self._connect()
        elif not self._client.get_transport().is_active():
            self._connect()

    # --- 命令执行 ---

    def execute(
        self,
        command: str,
        cwd: Optional[str] = None,
        timeout: float = 60.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        self._ensure_connected()
        assert self._client is not None

        # 构建完整命令
        parts: list[str] = []
        if cwd:
            parts.append(f"cd {cwd}")
        if env:
            for k, v in env.items():
                parts.append(f"export {k}='{v}'")
        parts.append(command)
        full_cmd = " && ".join(parts)

        start = time.perf_counter()
        try:
            _stdin, stdout, stderr = self._client.exec_command(full_cmd, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            duration = (time.perf_counter() - start) * 1000
            return CommandResult(
                exit_code=exit_code,
                stdout=stdout.read().decode("utf-8", errors="replace"),
                stderr=stderr.read().decode("utf-8", errors="replace"),
                timed_out=False,
                duration_ms=duration,
            )
        except Exception as e:
            duration = (time.perf_counter() - start) * 1000
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr=str(e),
                timed_out="timeout" in str(e).lower(),
                duration_ms=duration,
            )

    def get_info(self) -> EnvironmentInfo:
        if self._info is None:
            result = self.execute("hostname && uname -s -r")
            lines = result.stdout.strip().split("\n")
            hostname = lines[0] if len(lines) > 0 else ""
            os_name = lines[1] if len(lines) > 1 else ""
            self._info = EnvironmentInfo(
                env_type="ssh",
                hostname=hostname,
                os_name=os_name,
                python_version="",
                working_dir=self._work_dir,
                extra={"ssh_host": self._host, "ssh_port": str(self._port),
                        "username": self._username},
            )
        return self._info

    # --- 文件操作 ---

    def _resolve_remote(self, path: str) -> str:
        """解析远程路径。"""
        p = Path(path)
        if not p.is_absolute():
            p = Path(self._work_dir) / p
        return str(p)

    def read_file(self, path: str, offset: int = 0, limit: Optional[int] = None) -> str:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        with self._sftp.open(resolved, "r") as f:
            lines = f.readlines()
        selected = lines[offset:] if limit is None else lines[offset:offset + limit]
        return "".join(line if isinstance(line, str) else line.decode("utf-8") for line in selected)

    def write_file(self, path: str, content: str, force: bool = False) -> bool:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        if not force:
            try:
                self._sftp.stat(resolved)
                raise FileExistsError(f"文件已存在: {resolved}（使用 force=True 覆盖）")
            except FileNotFoundError:
                pass
        # 确保目录存在
        self.execute(f"mkdir -p $(dirname {resolved})")
        with self._sftp.open(resolved, "w") as f:
            f.write(content)
        return True

    def file_exists(self, path: str) -> bool:
        self._ensure_connected()
        assert self._sftp is not None
        try:
            self._sftp.stat(self._resolve_remote(path))
            return True
        except FileNotFoundError:
            return False

    def file_info(self, path: str) -> FileInfo:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        try:
            stat = self._sftp.stat(resolved)
            import stat as stat_module
            return FileInfo(
                path=resolved,
                size=stat.st_size,
                mtime=stat.st_mtime or 0.0,
                is_dir=stat_module.S_ISDIR(stat.st_mode),
                exists=True,
            )
        except FileNotFoundError:
            return FileInfo(path=resolved, size=0, mtime=0, exists=False)

    def list_directory(self, path: str) -> list[str]:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        return self._sftp.listdir(resolved)

    def delete_file(self, path: str) -> bool:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        try:
            if self.file_info(resolved).is_dir:
                self.execute(f"rm -rf {resolved}")
            else:
                self._sftp.remove(resolved)
            return True
        except FileNotFoundError:
            return False

    def make_directory(self, path: str, parents: bool = True) -> bool:
        self._ensure_connected()
        assert self._sftp is not None
        resolved = self._resolve_remote(path)
        if parents:
            self.execute(f"mkdir -p {resolved}")
        else:
            self._sftp.mkdir(resolved)
        return True

    # --- 网络操作 ---

    def http_get(self, url: str, headers: Optional[dict[str, str]] = None, timeout: float = 30.0) -> str:
        header_arg = ""
        if headers:
            for k, v in headers.items():
                header_arg += f" -H '{k}: {v}'"
        cmd = f"curl -sS --max-time {int(timeout)} {header_arg} '{url}'"
        result = self.execute(cmd, timeout=timeout + 5)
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
        result = self.execute(cmd, timeout=timeout + 5)
        if result.exit_code != 0:
            raise RuntimeError(f"HTTP POST 失败: {url} - {result.stderr}")
        return result.stdout

    # --- 进程管理 ---

    def cleanup(self) -> None:
        if self._sftp:
            self._sftp.close()
            self._sftp = None
        if self._client:
            self._client.close()
            self._client = None
