"""执行环境抽象基类。

所有工具操作必须通过当前环境实例执行，绝不直接调用 subprocess。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class CommandResult:
    """命令执行结果。"""
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_ms: float = 0.0


@dataclass
class FileInfo:
    """文件元信息。"""
    path: str
    size: int
    mtime: float
    is_dir: bool = False
    exists: bool = True


@dataclass
class EnvironmentInfo:
    """环境信息。"""
    env_type: str
    hostname: str = ""
    os_name: str = ""
    python_version: str = ""
    working_dir: str = ""
    extra: dict[str, str] = field(default_factory=dict)


class BaseEnvironment(ABC):
    """执行环境抽象基类。

    所有工具操作（文件、命令、网络）均通过此接口执行。
    子类实现具体后端：Local / Docker / SSH。
    """

    def __init__(self, work_dir: str = ".") -> None:
        self._work_dir = work_dir
        self._info: Optional[EnvironmentInfo] = None

    @property
    def work_dir(self) -> str:
        return self._work_dir

    @property
    @abstractmethod
    def env_type(self) -> str:
        """返回环境类型标识：local, docker, ssh, singularity 等。"""
        ...

    @abstractmethod
    def get_info(self) -> EnvironmentInfo:
        """获取当前环境的详细信息。"""
        ...

    # --- 命令执行 ---

    @abstractmethod
    def execute(
        self,
        command: str,
        cwd: Optional[str] = None,
        timeout: float = 60.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        """执行一条 shell 命令。

        Args:
            command: 要执行的命令
            cwd: 工作目录（相对于环境）
            timeout: 超时时间（秒）
            env: 额外的环境变量

        Returns:
            CommandResult 包含 exit_code / stdout / stderr
        """
        ...

    # --- 文件操作 ---

    @abstractmethod
    def read_file(self, path: str, offset: int = 0, limit: Optional[int] = None) -> str:
        """读取文件内容。

        Args:
            path: 文件路径（相对于环境）
            offset: 起始行号（0-indexed）
            limit: 最大读取行数，None 表示全部
        """
        ...

    @abstractmethod
    def write_file(self, path: str, content: str, force: bool = False) -> bool:
        """写入文件内容。

        Args:
            path: 文件路径
            content: 要写入的内容
            force: True 时跳过存在性检查直接覆盖

        Returns:
            是否写入成功
        """
        ...

    @abstractmethod
    def file_exists(self, path: str) -> bool:
        """检查文件是否存在。"""
        ...

    @abstractmethod
    def file_info(self, path: str) -> FileInfo:
        """获取文件元信息。"""
        ...

    @abstractmethod
    def list_directory(self, path: str) -> list[str]:
        """列出目录内容。"""
        ...

    @abstractmethod
    def delete_file(self, path: str) -> bool:
        """删除文件。"""
        ...

    @abstractmethod
    def make_directory(self, path: str, parents: bool = True) -> bool:
        """创建目录。"""
        ...

    # --- 网络操作 ---

    @abstractmethod
    def http_get(self, url: str, headers: Optional[dict[str, str]] = None, timeout: float = 30.0) -> str:
        """发送 HTTP GET 请求并返回响应体文本。"""
        ...

    @abstractmethod
    def http_post(
        self,
        url: str,
        body: str = "",
        headers: Optional[dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> str:
        """发送 HTTP POST 请求并返回响应体文本。"""
        ...

    # --- 进程管理 ---

    @abstractmethod
    def cleanup(self) -> None:
        """清理环境资源（容器停止、SSH 断开等）。"""
        ...

    def __enter__(self) -> "BaseEnvironment":
        return self

    def __exit__(self, *args: object) -> None:
        self.cleanup()

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} env_type={self.env_type!r} work_dir={self._work_dir!r}>"
