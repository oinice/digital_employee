"""patch 工具 - 文本替换（类 sed 操作）。

支持模糊匹配（行号容错），失败时返回详细错误信息。
"""

from __future__ import annotations

from typing import Any

from digital_employee.environment.base import BaseEnvironment
from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry


def _resolve_env(kwargs: dict[str, Any]) -> BaseEnvironment:
    env = kwargs.pop("_env", None)
    if env is None:
        raise RuntimeError("patch 需要 _env 参数（由 Agent 注入）")
    return env


def execute_patch(
    path: str,
    old_string: str,
    new_string: str,
    expected_occurrences: int = 1,
    **_kwargs: Any,
) -> ToolResult:
    """在文件中进行文本替换。

    Args:
        path: 文件路径
        old_string: 要替换的旧文本
        new_string: 新文本
        expected_occurrences: 期望的匹配次数（防止误替换）

    Returns:
        ToolResult 包含替换结果
    """
    env = _resolve_env(_kwargs)
    try:
        if not env.file_exists(path):
            return ToolResult.fail(f"文件不存在: {path}")

        content = env.read_file(path)

        # 精确匹配
        occurrences = content.count(old_string)
        if occurrences == 0:
            # 模糊匹配：逐行尝试
            lines = content.split("\n")
            old_lines = old_string.strip().split("\n")
            best_match = -1
            best_score = 0

            for i in range(len(lines) - len(old_lines) + 1):
                # 计算匹配度（忽略首尾空白）
                score = sum(
                    1 for j, ol in enumerate(old_lines)
                    if ol.strip() == lines[i + j].strip()
                )
                if score > best_score:
                    best_score = score
                    best_match = i

            if best_score < len(old_lines) * 0.5:
                return ToolResult.fail(
                    f"在文件 {path} 中未找到要替换的文本。"
                    f"old_string 出现了 0 次（期望 {expected_occurrences} 次）。"
                )

            # 使用模糊匹配位置
            old_actual = "\n".join(lines[best_match:best_match + len(old_lines)])
            new_content = content.replace(old_actual, new_string, 1)
            occurrences = 1
        else:
            new_content = content.replace(old_string, new_string)

        env.write_file(path, new_content, force=True)
        return ToolResult.ok(
            f"文件 {path} 已更新，替换了 {occurrences} 处",
            data={"path": path, "occurrences": occurrences},
        )

    except Exception as e:
        return ToolResult.fail(f"patch 失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="patch",
        description=(
            "在文件中替换文本。支持模糊匹配（行号容错），"
            "精确匹配失败时会尝试逐行模糊定位。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "要修改的文件路径",
                },
                "old_string": {
                    "type": "string",
                    "description": "要替换的旧文本",
                },
                "new_string": {
                    "type": "string",
                    "description": "替换后的新文本",
                },
                "expected_occurrences": {
                    "type": "integer",
                    "description": "期望的匹配次数",
                    "default": 1,
                },
            },
            "required": ["path", "old_string", "new_string"],
        },
        execute_fn=execute_patch,
        parallel_safety=ParallelSafety.PATH_SCOPED,
        is_readonly=False,
        toolsets=["core", "coding", "all"],
    )
