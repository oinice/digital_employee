"""工具系统 - 自注册式工具生态。

每个工具模块包含 register(registry) 函数，模块被 import 时自动注册。
"""

from digital_employee.tools.registry import ToolRegistry
from digital_employee.tools.base import ToolDefinition, ToolResult

__all__ = ["ToolRegistry", "ToolDefinition", "ToolResult"]
