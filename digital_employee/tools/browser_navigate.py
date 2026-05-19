"""browser_navigate 工具 - 浏览器自动化。

基于 Playwright 的浏览器控制，按 task_id 隔离上下文，
300 秒闲置自动清理。内置 SSRF 防护。
"""

from __future__ import annotations

import threading
import time
from typing import Any, Optional

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry
from digital_employee.security.ssrf import is_safe_url

# 浏览器实例管理
_browser_lock = threading.Lock()
_browser_contexts: dict[str, dict[str, Any]] = {}
_last_access: dict[str, float] = {}
IDLE_TIMEOUT = 300  # 秒


def _cleanup_idle() -> None:
    """清理闲置的浏览器上下文。"""
    now = time.time()
    stale = [
        task_id for task_id, last in _last_access.items()
        if now - last > IDLE_TIMEOUT
    ]
    for task_id in stale:
        ctx = _browser_contexts.pop(task_id, None)
        _last_access.pop(task_id, None)
        if ctx:
            try:
                ctx.get("page").close()
                ctx.get("context").close()
            except Exception:
                pass


def execute_browser_navigate(
    url: str,
    task_id: str = "default",
    action: str = "navigate",
    **_kwargs: Any,
) -> ToolResult:
    """浏览器导航 / 快照操作。

    Args:
        url: 目标 URL 或 "snapshot" 获取当前页面内容
        task_id: 任务 ID（用于隔离上下文）
        action: 操作类型："navigate"（打开页面） / "snapshot"（获取当前内容）

    Returns:
        ToolResult 包含页面内容
    """
    # SSRF 防护
    if action == "navigate" and not is_safe_url(url):
        return ToolResult.fail(
            f"[安全拦截] 禁止访问内网地址: {url}。"
            f"web_search 和 browser_navigate 不允许访问内部网络。"
        )

    # 清理闲置上下文
    _cleanup_idle()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return ToolResult.fail("playwright 未安装，请运行: pip install playwright && playwright install")

    try:
        with _browser_lock:
            if task_id not in _browser_contexts:
                pw = sync_playwright().start()
                browser = pw.chromium.launch(headless=True)
                context = browser.new_context()
                page = context.new_page()
                _browser_contexts[task_id] = {
                    "playwright": pw,
                    "browser": browser,
                    "context": context,
                    "page": page,
                }

            ctx = _browser_contexts[task_id]
            _last_access[task_id] = time.time()
            page = ctx["page"]

            if action == "navigate":
                page.goto(url, timeout=30000)
                content = page.content()
                text = page.inner_text("body")[:5000]
                return ToolResult.ok(
                    f"页面标题: {page.title()}\nURL: {page.url}\n\n{text}",
                    data={"title": page.title(), "url": page.url, "html": content[:10000]},
                )

            elif action == "snapshot":
                text = page.inner_text("body")[:5000]
                return ToolResult.ok(
                    f"当前页面 [{page.title()}]:\n{text}",
                    data={"title": page.title(), "url": page.url},
                )

            else:
                return ToolResult.fail(f"未知操作: {action}（支持: navigate, snapshot）")

    except Exception as e:
        return ToolResult.fail(f"浏览器操作失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="browser_navigate",
        description=(
            "控制浏览器导航到指定 URL 或获取当前页面快照。"
            "按 task_id 隔离上下文，支持多任务并行浏览。"
            "内置 SSRF 防护，禁止访问内网地址。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "目标 URL，或 'snapshot' 获取当前页面内容",
                },
                "task_id": {
                    "type": "string",
                    "description": "任务 ID（用于隔离浏览器上下文）",
                    "default": "default",
                },
                "action": {
                    "type": "string",
                    "description": "操作类型：navigate（打开页面）/ snapshot（获取内容）",
                    "default": "navigate",
                    "enum": ["navigate", "snapshot"],
                },
            },
            "required": ["url"],
        },
        execute_fn=execute_browser_navigate,
        parallel_safety=ParallelSafety.SAFE,
        is_readonly=True,
        toolsets=["core", "web", "all"],
    )
