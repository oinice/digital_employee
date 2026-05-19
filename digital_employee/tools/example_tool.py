"""example_tool - 展示如何扩展工具系统。

复制此文件并修改 register() 中的参数即可创建新工具。
工具模块被 import 时自动注册到 ToolRegistry。
"""

from __future__ import annotations

from typing import Any

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry


def execute_example_tool(
    message: str,
    repeat: int = 1,
    **_kwargs: Any,
) -> ToolResult:
    """示例工具：重复给定的消息。

    Args:
        message: 要重复的消息
        repeat: 重复次数

    Returns:
        ToolResult 包含重复后的消息
    """
    if repeat < 1:
        return ToolResult.fail("repeat 必须 >= 1")
    if repeat > 100:
        return ToolResult.fail("repeat 不能超过 100")

    result = (message + "\n") * repeat
    return ToolResult.ok(
        f"重复 '{message[:50]}...' {repeat} 次:\n{result[:1000]}",
        data={"message": message, "repeat": repeat},
    )


def register(registry: ToolRegistry) -> None:
    """注册示例工具。

    关键步骤：
    1. 调用 registry.register()
    2. 填写完整的工具元数据
    3. 指定 parallel_safety 标记
    4. 指定所属 toolsets

    工具模块必须包含此函数，且名称必须为 register。
    """
    registry.register(
        # 工具唯一名称（LLM 通过此名称调用）
        name="example_tool",

        # 工具描述（供 LLM 理解何时使用）
        description=(
            "一个示例工具，用于演示如何扩展工具系统。"
            "接收一条消息并重复指定次数。"
        ),

        # JSON Schema 参数定义
        parameters={
            "type": "object",
            "properties": {
                "message": {
                    "type": "string",
                    "description": "要重复的消息内容",
                },
                "repeat": {
                    "type": "integer",
                    "description": "重复次数（1-100）",
                    "default": 1,
                },
            },
            "required": ["message"],
        },

        # 工具执行函数
        execute_fn=execute_example_tool,

        # 并行安全标记：
        #   SAFE       - 可在多工具调用中安全并行
        #   PATH_SCOPED - 检查路径冲突后决定是否并行
        #   NEVER      - 绝对禁止并行（交互类工具）
        parallel_safety=ParallelSafety.SAFE,

        # 是否只读操作
        is_readonly=True,

        # 是否需要人工审批
        require_approval=False,

        # 所属工具集（至少包含一个）
        toolsets=["core", "all"],
    )
