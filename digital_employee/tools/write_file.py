"""write_file 工具 - 写入文件内容。

写入前检查文件的外部修改（staleness check），防止覆盖他人更改。
"""

from __future__ import annotations

from typing import Any

from digital_employee.environment.base import BaseEnvironment
from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry


def _resolve_env(kwargs: dict[str, Any]) -> BaseEnvironment:
    env = kwargs.pop("_env", None)
    if env is None:
        raise RuntimeError("write_file 需要 _env 参数（由 Agent 注入）")
    return env


def execute_write_file(
    path: str,
    content: str,
    force: bool = False,
    expected_mtime: float = 0.0,
    **_kwargs: Any,
) -> ToolResult:
    """写入文件内容。

    Args:
        path: 文件路径
        content: 要写入的内容
        force: 是否强制覆盖（跳过存在性检查）
        expected_mtime: 期望的 mtime（staleness check），
                       非零时检查文件是否被外部修改

    Returns:
        ToolResult 包含写入状态
    """
    env = _resolve_env(_kwargs)
    try:
        # Staleness check：如果提供了 expected_mtime，检查文件是否被外部修改
        if not force and expected_mtime > 0 and env.file_exists(path):
            current_info = env.file_info(path)
            if current_info.mtime != expected_mtime:
                return ToolResult.fail(
                    f"文件 {path} 已被外部修改（期望 mtime={expected_mtime}，"
                    f"实际 mtime={current_info.mtime}）。请重新读取后再试。"
                )

        env.write_file(path, content, force=force)
        new_info = env.file_info(path)
        return ToolResult.ok(
            f"文件已写入: {path}（{new_info.size} 字节）",
            data={"path": path, "size": new_info.size, "mtime": new_info.mtime},
        )

    except FileExistsError as e:
        return ToolResult.fail(str(e))
    except Exception as e:
        return ToolResult.fail(f"写入文件失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="write_file",
        description=(
            "将内容写入指定文件。force=True 时跳过存在性检查。"
            "支持 staleness check 防止覆盖他人修改。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "要写入的文件路径",
                },
                "content": {
                    "type": "string",
                    "description": "要写入的完整内容",
                },
                "force": {
                    "type": "boolean",
                    "description": "是否强制覆盖已存在的文件",
                    "default": False,
                },
                "expected_mtime": {
                    "type": "number",
                    "description": "期望的 mtime，用于 staleness check",
                    "default": 0.0,
                },
            },
            "required": ["path", "content"],
        },
        execute_fn=execute_write_file,
        parallel_safety=ParallelSafety.PATH_SCOPED,
        is_readonly=False,
        toolsets=["core", "coding", "all"],
    )
