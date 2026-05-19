"""ToolRegistry - 线程安全的工具注册中心。

采用 import 即注册的设计模式：每个工具模块在被 import 时
主动调用 registry.register() 完成自注册。

支持按工具集（toolset）分发，节省 token 开销。
"""

from __future__ import annotations

import importlib
import pkgutil
import threading
from pathlib import Path
from typing import Any, Callable, Optional

from digital_employee.tools.base import ParallelSafety, ToolDefinition, ToolResult


class ToolRegistry:
    """线程安全的工具注册中心（单例）。

    特性：
    - 线程安全：使用 RLock 保护所有写操作
    - 自注册：工具模块 import 时自动注册
    - 工具集：支持按 toolset 过滤（core/web/coding/all）
    - MCP 兼容：预留动态工具更新的接口
    """

    _instance: Optional["ToolRegistry"] = None
    _lock = threading.Lock()

    def __new__(cls) -> "ToolRegistry":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._tools: dict[str, ToolDefinition] = {}
        self._toolsets: dict[str, list[str]] = {}
        self._rw_lock = threading.RLock()
        self._toolset_names: set[str] = {"core", "web", "coding", "all"}

    # --- 注册 / 注销 ---

    def register(
        self,
        name: str,
        description: str,
        parameters: dict[str, Any],
        execute_fn: Callable[..., Any],
        parallel_safety: ParallelSafety = ParallelSafety.SAFE,
        require_approval: bool = False,
        is_readonly: bool = True,
        toolsets: Optional[list[str]] = None,
    ) -> None:
        """注册一个工具。

        Args:
            name: 工具唯一名称
            description: 功能描述
            parameters: JSON Schema 参数定义
            execute_fn: 执行函数
            parallel_safety: 并行安全标记
            require_approval: 是否需要审批
            is_readonly: 是否只读
            toolsets: 所属工具集列表，默认仅 ["core"]
        """
        tool = ToolDefinition(
            name=name,
            description=description,
            parameters=parameters,
            execute_fn=execute_fn,
            parallel_safety=parallel_safety,
            require_approval=require_approval,
            is_readonly=is_readonly,
        )
        with self._rw_lock:
            self._tools[name] = tool

            toolset_list = toolsets or ["core"]
            for ts in toolset_list:
                if ts not in self._toolsets:
                    self._toolsets[ts] = []
                if name not in self._toolsets[ts]:
                    self._toolsets[ts].append(name)

            # "all" 工具集包含所有工具
            if "all" not in self._toolsets:
                self._toolsets["all"] = []
            if name not in self._toolsets["all"]:
                self._toolsets["all"].append(name)

    def unregister(self, name: str) -> bool:
        """注销一个工具。"""
        with self._rw_lock:
            if name in self._tools:
                del self._tools[name]
                for ts in self._toolsets.values():
                    if name in ts:
                        ts.remove(name)
                return True
            return False

    # --- 查询 ---

    def get(self, name: str) -> Optional[ToolDefinition]:
        """获取工具定义。"""
        with self._rw_lock:
            return self._tools.get(name)

    def list_all(self) -> list[str]:
        """列出所有已注册工具的名称。"""
        with self._rw_lock:
            return list(self._tools.keys())

    def list_toolset(self, toolset: str = "all") -> list[str]:
        """列出指定工具集中的工具名称。"""
        with self._rw_lock:
            return list(self._toolsets.get(toolset, []))

    def get_schemas(self, toolset: str = "all", format: str = "anthropic") -> list[dict[str, Any]]:
        """获取工具集的 schema 列表（供 LLM API 调用）。

        Args:
            toolset: 工具集名称
            format: 输出格式，"anthropic" 或 "openai"
        """
        with self._rw_lock:
            names = self._toolsets.get(toolset, list(self._tools.keys()))
            tools = [self._tools[n] for n in names if n in self._tools]

        if format == "openai":
            return [t.to_openai_schema() for t in tools]
        return [t.to_anthropic_schema() for t in tools]

    def get_parallel_safety(self, name: str) -> ParallelSafety:
        """获取工具的并行安全标记。"""
        tool = self.get(name)
        return tool.parallel_safety if tool else ParallelSafety.NEVER

    def is_readonly(self, name: str) -> bool:
        """判断工具是否只读。"""
        tool = self.get(name)
        return tool.is_readonly if tool else False

    # --- MCP 动态更新 ---

    def update_from_mcp(self, tools: list[dict[str, Any]]) -> None:
        """从 MCP (Model Context Protocol) 服务器动态更新工具列表。

        当前为预留接口，未来实现完整的 MCP 协议支持。
        """
        with self._rw_lock:
            for tool_data in tools:
                name = tool_data.get("name", "")
                if name and name not in self._tools:
                    self.register(
                        name=name,
                        description=tool_data.get("description", ""),
                        parameters=tool_data.get("input_schema", {}),
                        execute_fn=lambda **kwargs: ToolResult.fail("MCP 工具暂未实现"),
                        toolsets=["mcp"],
                    )

    def execute(self, name: str, **kwargs: Any) -> ToolResult:
        """执行一个已注册的工具。

        Args:
            name: 工具名称
            **kwargs: 传递给工具执行函数的参数

        Returns:
            ToolResult 执行结果
        """
        tool = self.get(name)
        if tool is None:
            return ToolResult.fail(f"未知工具: {name}")

        import time
        start = time.perf_counter()
        try:
            result = tool.execute_fn(**kwargs)
            duration = (time.perf_counter() - start) * 1000
            if isinstance(result, ToolResult):
                result.tool_name = name
                result.duration_ms = duration
                return result
            return ToolResult.ok(str(result), data=result, tool_name=name,
                                 duration_ms=duration)
        except Exception as e:
            duration = (time.perf_counter() - start) * 1000
            return ToolResult.fail(str(e), tool_name=name)


# 全局单例
registry = ToolRegistry()


def auto_discover_tools(package_path: str = "digital_employee.tools") -> int:
    """自动发现并加载工具模块。

    扫描 tools/ 目录下所有 Python 模块，
    导入后自动调用模块的 register(registry) 函数完成注册。

    Args:
        package_path: 工具包的 Python 路径

    Returns:
        发现的工具数量
    """
    package = importlib.import_module(package_path)
    package_dir = Path(package.__file__).parent if package.__file__ else Path(".")

    count = 0
    for module_info in pkgutil.iter_modules([str(package_dir)]):
        if module_info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{package_path}.{module_info.name}")
            if hasattr(mod, "register"):
                mod.register(registry)
            count += 1
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(
                f"加载工具模块 {module_info.name} 失败: {e}"
            )
    return count
