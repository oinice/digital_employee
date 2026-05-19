"""delegate_task 工具 - 子智能体委派。

将子任务委派给子 Agent 执行，最大委派深度硬限制为 2（防止递归爆炸）。
子 Agent 预算上限为 50 轮。
"""

from __future__ import annotations

from typing import Any

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry

MAX_DELEGATE_DEPTH = 2
CHILD_MAX_ITERATIONS = 50


def execute_delegate_task(
    task_description: str,
    context: str = "",
    depth: int = 0,
    max_iterations: int = CHILD_MAX_ITERATIONS,
    **_kwargs: Any,
) -> ToolResult:
    """委派任务给子智能体。

    Args:
        task_description: 要委派的任务描述
        context: 上下文信息
        depth: 当前委派深度（0 = 顶层委派）
        max_iterations: 子 Agent 最大迭代轮数

    Returns:
        ToolResult 包含子 Agent 的执行结果
    """
    if depth >= MAX_DELEGATE_DEPTH:
        return ToolResult.fail(
            f"委派深度已达上限 ({MAX_DELEGATE_DEPTH})。"
            f"不允许进一步委派以防止递归爆炸。"
        )

    # 实际环境中这里会创建子 Agent 实例并执行
    # 此处为工具层定义，真正的委派逻辑在 Agent 类中
    return ToolResult.ok(
        f"[子智能体委派]\n"
        f"任务: {task_description}\n"
        f"深度: {depth + 1}/{MAX_DELEGATE_DEPTH}\n"
        f"预算: {max_iterations} 轮\n"
        f"上下文: {context[:500] if context else '无'}\n"
        f"\n子智能体将在 Agent 执行层被创建和执行。"
        f"实际结果将由 Agent 引擎填充。",
        data={
            "task": task_description,
            "depth": depth,
            "status": "delegated",
        },
    )


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="delegate_task",
        description=(
            "将任务委派给子智能体执行。最大委派深度为 2，"
            "子 Agent 预算上限为 50 轮。适用于需要独立上下文的子任务。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "task_description": {
                    "type": "string",
                    "description": "要委派的任务详细描述",
                },
                "context": {
                    "type": "string",
                    "description": "任务上下文信息",
                    "default": "",
                },
                "depth": {
                    "type": "integer",
                    "description": "当前委派深度（内部使用）",
                    "default": 0,
                },
                "max_iterations": {
                    "type": "integer",
                    "description": "子Agent最大迭代轮数",
                    "default": 50,
                },
            },
            "required": ["task_description"],
        },
        execute_fn=execute_delegate_task,
        parallel_safety=ParallelSafety.SAFE,
        is_readonly=False,
        toolsets=["core", "coding", "all"],
    )
