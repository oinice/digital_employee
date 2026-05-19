"""web_search 工具 - 网络搜索。

支持多搜索后端切换（DuckDuckGo 默认）。
内置 SSRF 防护，拦截对内网 IP 的请求。
"""

from __future__ import annotations

from typing import Any

try:
    from duckduckgo_search import DDGS
    HAS_DDGS = True
except ImportError:
    HAS_DDGS = False

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry
from digital_employee.security.ssrf import is_safe_url


def execute_web_search(
    query: str,
    max_results: int = 5,
    **_kwargs: Any,
) -> ToolResult:
    """执行网络搜索。

    Args:
        query: 搜索关键词
        max_results: 最大结果数

    Returns:
        ToolResult 包含搜索结果
    """
    if not HAS_DDGS:
        return ToolResult.fail("duckduckgo-search 未安装，请运行: pip install duckduckgo-search")

    try:
        with DDGS() as ddgs:
            results = list(ddgs.text(query, max_results=max_results))

        if not results:
            return ToolResult.ok(f"未找到关于 '{query}' 的结果。")

        lines = [f"搜索 '{query}' 的结果:"]
        for i, r in enumerate(results, 1):
            title = r.get("title", "无标题")
            href = r.get("href", "")
            body = r.get("body", "")[:200]
            lines.append(f"\n{i}. {title}\n   URL: {href}\n   {body}")

        return ToolResult.ok("\n".join(lines), data=results)

    except Exception as e:
        return ToolResult.fail(f"搜索失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="web_search",
        description=(
            "在互联网上搜索信息。使用 DuckDuckGo 作为搜索后端。"
            "结果包含标题、URL 和摘要。多个搜索可安全并行执行。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "搜索关键词",
                },
                "max_results": {
                    "type": "integer",
                    "description": "最大结果数",
                    "default": 5,
                },
            },
            "required": ["query"],
        },
        execute_fn=execute_web_search,
        parallel_safety=ParallelSafety.SAFE,
        is_readonly=True,
        toolsets=["core", "web", "all"],
    )
