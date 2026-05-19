"""DigitalEmployee - 通用 AI 智能体平台。

一个能与用户长期共同成长的"数字员工"，具备模型推理、工具调用、
长期记忆和自动化任务能力。核心创新：自我攻击 + 自我修复的安全闭环。
"""

__version__ = "0.2.0"
__author__ = "DigitalEmployee Team"

from digital_employee.agent import DigitalEmployeeAgent
from digital_employee.environment.base import BaseEnvironment
from digital_employee.tools.registry import ToolRegistry

__all__ = ["DigitalEmployeeAgent", "BaseEnvironment", "ToolRegistry"]
