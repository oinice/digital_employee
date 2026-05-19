"""工具基础定义。

定义 ToolDefinition（工具元数据）和 ToolResult（工具执行结果）数据结构。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Optional


class ParallelSafety(Enum):
    """工具并行安全标记。"""
    SAFE = auto()        # 可安全并行（只读、无副作用）
    PATH_SCOPED = auto()  # 路径相关（同路径串行）
    NEVER = auto()       # 绝对禁止并行（交互类工具）


@dataclass
class ToolDefinition:
    """工具定义 - 描述一个工具的完整元数据。

    Attributes:
        name: 工具唯一名称
        description: 工具的功能描述（供 LLM 理解）
        parameters: 参数的 JSON Schema
        execute_fn: 工具执行函数
        parallel_safety: 并行安全标记
        require_approval: 是否需要人工审批
        is_readonly: 是否为只读操作
    """
    name: str
    description: str
    parameters: dict[str, Any]
    execute_fn: Callable[..., Any]
    parallel_safety: ParallelSafety = ParallelSafety.SAFE
    require_approval: bool = False
    is_readonly: bool = True

    def to_openai_schema(self) -> dict[str, Any]:
        """生成 OpenAI 兼容的工具 schema。"""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def to_anthropic_schema(self) -> dict[str, Any]:
        """生成 Anthropic 兼容的工具 schema。"""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.parameters,
        }


@dataclass
class ToolResult:
    """工具执行结果。

    Attributes:
        success: 执行是否成功
        output: 输出内容（字符串形式，供 LLM 阅读）
        data: 结构化数据（供程序进一步处理）
        error: 错误信息（仅在 success=False 时有值）
        tool_name: 工具名称
        duration_ms: 执行耗时（毫秒）
    """
    success: bool
    output: str
    data: Any = None
    error: Optional[str] = None
    tool_name: str = ""
    duration_ms: float = 0.0

    @classmethod
    def ok(cls, output: str, data: Any = None, tool_name: str = "",
           duration_ms: float = 0.0) -> "ToolResult":
        """创建成功结果。"""
        return cls(success=True, output=output, data=data, tool_name=tool_name,
                   duration_ms=duration_ms)

    @classmethod
    def fail(cls, error: str, tool_name: str = "") -> "ToolResult":
        """创建失败结果。"""
        return cls(success=False, output="", error=error, tool_name=tool_name)
