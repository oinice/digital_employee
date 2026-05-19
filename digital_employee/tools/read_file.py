"""read_file 工具 - 读取文件内容。

基于 mtime 的缓存去重，避免重复读取未修改的文件。
"""

from __future__ import annotations

from typing import Any

from digital_employee.environment.base import BaseEnvironment
from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry

# 简单的读缓存: (path, offset, limit) -> (mtime, content)
_read_cache: dict[tuple[str, int, int], tuple[float, str]] = {}
MAX_CACHE_SIZE = 128


def _resolve_env(kwargs: dict[str, Any]) -> BaseEnvironment:
    """从 kwargs 中提取环境实例。"""
    env = kwargs.pop("_env", None)
    if env is None:
        raise RuntimeError("read_file 需要 _env 参数（由 Agent 注入）")
    return env


def execute_read_file(
    path: str,
    offset: int = 0,
    limit: int = -1,
    **_kwargs: Any,
) -> ToolResult:
    """读取文件内容。

    Args:
        path: 文件路径
        offset: 起始行号（从 0 开始）
        limit: 最大读取行数，-1 表示全部

    Returns:
        ToolResult 包含文件内容
    """
    env = _resolve_env(_kwargs)
    try:
        # 检查缓存
        cache_key = (path, offset, max(limit, -1))
        file_mtime = env.file_info(path).mtime if env.file_exists(path) else 0.0

        if cache_key in _read_cache:
            cached_mtime, cached_content = _read_cache[cache_key]
            if cached_mtime == file_mtime:
                return ToolResult.ok(cached_content)

        # 读取文件
        actual_limit = None if limit < 0 else limit
        content = env.read_file(path, offset=offset, limit=actual_limit)

        # 更新缓存（限制大小）
        if len(_read_cache) >= MAX_CACHE_SIZE:
            _read_cache.pop(next(iter(_read_cache)))
        _read_cache[cache_key] = (file_mtime, content)

        return ToolResult.ok(content)

    except FileNotFoundError as e:
        return ToolResult.fail(str(e))
    except Exception as e:
        return ToolResult.fail(f"读取文件失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="read_file",
        description=(
            "读取指定文件的内容。支持按行读取，自动去重缓存。"
            "多个 read_file 调用可以安全并行执行。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "要读取的文件路径（绝对路径或相对于工作目录的路径）",
                },
                "offset": {
                    "type": "integer",
                    "description": "起始行号（从 0 开始）",
                    "default": 0,
                },
                "limit": {
                    "type": "integer",
                    "description": "最大读取行数，-1 表示全部",
                    "default": -1,
                },
            },
            "required": ["path"],
        },
        execute_fn=execute_read_file,
        parallel_safety=ParallelSafety.PATH_SCOPED,
        is_readonly=True,
        toolsets=["core", "coding", "all"],
    )
