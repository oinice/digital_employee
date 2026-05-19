"""ConcurrencyController - 智能并发控制器。

三层过滤决策：
1. 禁止并行检查 - 交互类工具（如 ask_user）直接驳回
2. 路径冲突检测 - 检测文件/目录路径是否重叠
3. 白名单校验 - 所有工具必须在并行安全白名单中

使用 ThreadPoolExecutor（最大 worker=8）执行并发工具调用。
"""

from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Optional

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry

# 绝对禁止并行的工具
_NEVER_PARALLEL_TOOLS = frozenset({
    "ask_user",
    "clarify",
})

# 安全并行工具（只读、无副作用）- 由注册表的 ParallelSafety.SAFE 标记决定
_PARALLEL_SAFE_TOOLS = frozenset({
    "read_file", "web_search", "session_search",
    "browser_navigate", "browser_snapshot", "memory_tool",
    "example_tool",
})

# 路径相关工具 - 同路径检测冲突
_PATH_SCOPED_TOOLS = frozenset({
    "read_file", "write_file", "patch",
})

# 最大并行 worker
MAX_TOOL_WORKERS = 8


class ConcurrencyController:
    """智能并发控制器。

    Usage:
        ctrl = ConcurrencyController(registry)
        groups = ctrl.plan_parallel_execution(tool_calls)
        results = ctrl.execute_parallel(groups, env)
    """

    def __init__(
        self,
        registry: ToolRegistry,
        max_workers: int = MAX_TOOL_WORKERS,
    ) -> None:
        self._registry = registry
        self._max_workers = min(max_workers, MAX_TOOL_WORKERS)
        self._executor = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="de-tool-")

    # --- 并性规划 ---

    def _should_parallelize(self, tools: list[dict[str, Any]]) -> bool:
        """判断一组工具调用是否可以并行执行。

        三层过滤：
        1. 禁止并行工具直接驳回
        2. 路径冲突检测
        3. 白名单校验
        """
        tool_names = [t.get("name", t.get("function", {}).get("name", "")) for t in tools]

        # 层1：禁止并行检查
        if any(name in _NEVER_PARALLEL_TOOLS for name in tool_names):
            return False

        # 层2：路径冲突检测
        if self._paths_overlap(tools):
            return False

        # 层3：白名单校验 - 从注册表获取 parallel_safety
        for name in tool_names:
            safety = self._registry.get_parallel_safety(name)
            if safety == ParallelSafety.NEVER:
                return False
            if safety == ParallelSafety.PATH_SCOPED:
                # 路径相关工具需额外检查
                if self._paths_overlap(tools):
                    return False

        return True

    def _paths_overlap(self, tools: list[dict[str, Any]]) -> bool:
        """检测工具的参数路径是否存在冲突。

        规则：
        - 同目录不同文件 → 不冲突（可并行）
        - 同一文件 → 冲突（必须串行）
        - 目录 vs 子文件 → 冲突（必须串行）
        """
        paths: list[Path] = []

        for tool in tools:
            args = tool.get("arguments", tool.get("function", {}).get("arguments", {}))
            path_arg = args.get("path", args.get("file_path", ""))
            if path_arg:
                paths.append(Path(path_arg))

        for i, p1 in enumerate(paths):
            for p2 in paths[i + 1:]:
                # 同一文件
                if str(p1) == str(p2):
                    return True
                # p1 的前缀是 p2（p2 是目录）
                try:
                    p1.relative_to(p2)
                    return True
                except ValueError:
                    pass
                # p2 的前缀是 p1
                try:
                    p2.relative_to(p1)
                    return True
                except ValueError:
                    pass

        return False

    def plan_parallel_execution(
        self, tool_calls: list[dict[str, Any]],
    ) -> list[list[dict[str, Any]]]:
        """将工具调用列表规划为并行组。

        返回二维列表，每组内的工具可并行执行，组之间需串行。

        Args:
            tool_calls: 要执行的工具调用列表

        Returns:
            并行执行计划 [[group1], [group2], ...]
        """
        if len(tool_calls) <= 1:
            return [tool_calls] if tool_calls else []

        # 尝试将所有工具放入一个并行组
        if self._should_parallelize(tool_calls):
            return [tool_calls]

        # 逐个分组
        groups: list[list[dict[str, Any]]] = []
        current_group: list[dict[str, Any]] = []

        for tool in tool_calls:
            test_group = current_group + [tool]
            if self._should_parallelize(test_group):
                current_group.append(tool)
            else:
                if current_group:
                    groups.append(current_group)
                current_group = [tool]

        if current_group:
            groups.append(current_group)

        return groups

    # --- 执行 ---

    def execute_parallel(
        self,
        tool_calls: list[dict[str, Any]],
        execute_fn: Callable[[dict[str, Any]], ToolResult],
    ) -> list[ToolResult]:
        """并行执行一组工具调用。

        Args:
            tool_calls: 工具调用列表
            execute_fn: 单个工具的执行函数

        Returns:
            按原始顺序排列的结果列表
        """
        if not tool_calls:
            return []
        if len(tool_calls) == 1:
            return [execute_fn(tool_calls[0])]

        # 并行执行
        futures: dict[Future[ToolResult], int] = {}
        for i, tool in enumerate(tool_calls):
            future = self._executor.submit(execute_fn, tool)
            futures[future] = i

        results: list[Optional[ToolResult]] = [None] * len(tool_calls)
        for future in as_completed(futures):
            idx = futures[future]
            try:
                results[idx] = future.result(timeout=120)
            except Exception as e:
                results[idx] = ToolResult.fail(f"并行执行异常: {e}")

        return [r for r in results if r is not None]

    def execute_sequential(
        self,
        tool_calls: list[dict[str, Any]],
        execute_fn: Callable[[dict[str, Any]], ToolResult],
    ) -> list[ToolResult]:
        """串行执行工具调用列表。"""
        return [execute_fn(tool) for tool in tool_calls]

    def execute_with_plan(
        self,
        tool_calls: list[dict[str, Any]],
        execute_fn: Callable[[dict[str, Any]], ToolResult],
    ) -> list[ToolResult]:
        """按计划的并行组执行所有工具调用。

        自动检测并行机会，组内并行、组间串行。
        """
        groups = self.plan_parallel_execution(tool_calls)
        all_results: list[ToolResult] = []

        for group in groups:
            if len(group) == 1:
                all_results.extend(self.execute_sequential(group, execute_fn))
            else:
                all_results.extend(self.execute_parallel(group, execute_fn))

        return all_results

    def shutdown(self, wait: bool = True) -> None:
        """关闭线程池。"""
        self._executor.shutdown(wait=wait)
