"""memory_tool 工具 - 长期记忆读写。

支持 add / replace / remove / search 四种操作。
原子写入 + fsync 保证崩溃安全。
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Optional

from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry

MEMORY_BASE_DIR = os.path.expanduser("~/.digital_employee/memories")
MEMORY_FILES = {
    "personal": "PERSONAL.md",
    "user": "USER.md",
    "experiences": "EXPERIENCES.md",
}


def _resolve_env(kwargs: dict[str, Any]) -> Any:
    """解析记忆目录（可从 kwargs 覆盖）。"""
    base_dir = kwargs.pop("_memory_dir", MEMORY_BASE_DIR)
    return base_dir


def _ensure_dir(base_dir: str) -> None:
    """确保记忆目录存在。"""
    Path(base_dir).mkdir(parents=True, exist_ok=True)


def _read_memory_file(filepath: str) -> str:
    """读取记忆文件（不存在时返回空字符串）。"""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def _write_memory_file(filepath: str, content: str) -> bool:
    """原子写入记忆文件（写临时文件 + rename + fsync）。"""
    dirname = os.path.dirname(filepath)
    fd, tmp_path = tempfile.mkstemp(dir=dirname, prefix=".mem_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, filepath)
        return True
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def execute_memory_tool(
    action: str,
    key: str = "",
    value: str = "",
    query: str = "",
    source: str = "experiences",
    **_kwargs: Any,
) -> ToolResult:
    """长期记忆操作。

    Args:
        action: 操作类型（add / replace / remove / search）
        key: 记忆键名
        value: 记忆内容
        query: 搜索关键词
        source: 记忆源（personal / user / experiences）

    Returns:
        ToolResult 包含操作结果
    """
    base_dir = _resolve_env(_kwargs)
    _ensure_dir(base_dir)

    if source not in MEMORY_FILES:
        return ToolResult.fail(f"无效的记忆源: {source}（支持: {list(MEMORY_FILES.keys())}）")

    filepath = os.path.join(base_dir, MEMORY_FILES[source])
    content = _read_memory_file(filepath)

    if action == "search":
        if not query:
            return ToolResult.fail("search 操作需要 query 参数")
        # 按段落搜索
        paragraphs = content.split("\n\n")
        matches = [
            p for p in paragraphs
            if query.lower() in p.lower()
        ]
        if not matches:
            return ToolResult.ok(f"在 {source} 中未找到关于 '{query}' 的记忆。")
        result_text = f"搜索 '{query}' 在 {source} 中的结果:\n"
        for i, m in enumerate(matches[:10], 1):
            result_text += f"\n--- 结果 {i} ---\n{m.strip()}"
        return ToolResult.ok(result_text, data={"matches": matches[:10]})

    elif action == "add":
        if not value:
            return ToolResult.fail("add 操作需要 value 参数")
        header = f"## {key}" if key else "## 新记忆"
        entry = f"\n\n{header}\n{value.strip()}\n"
        full_content = content + entry
        _write_memory_file(filepath, full_content)
        return ToolResult.ok(f"记忆已添加至 {source}: {key or '(无标题)'}")

    elif action == "replace":
        if not key or not value:
            return ToolResult.fail("replace 操作需要 key 和 value 参数")
        header = f"## {key}"
        if header in content:
            # 找到该 header 并替换其内容
            sections = content.split("\n## ")
            new_sections = []
            replaced = False
            for section in sections:
                if section.startswith(key):
                    new_sections.append(f"{key}\n{value.strip()}")
                    replaced = True
                else:
                    new_sections.append(section)
            full_content = "\n## ".join(new_sections)
        else:
            # Key 不存在，添加新条目
            full_content = content + f"\n\n## {key}\n{value.strip()}\n"
        _write_memory_file(filepath, full_content)
        return ToolResult.ok(f"记忆已更新: {key}")

    elif action == "remove":
        if not key:
            return ToolResult.fail("remove 操作需要 key 参数")
        header = f"## {key}"
        if header not in content:
            return ToolResult.fail(f"未找到记忆: {key}")
        # 移除该 key 和其内容
        sections = content.split("\n## ")
        new_sections = [s for s in sections if not s.startswith(key)]
        full_content = "\n## ".join(new_sections)
        _write_memory_file(filepath, full_content)
        return ToolResult.ok(f"记忆已删除: {key}")

    else:
        return ToolResult.fail(f"无效操作: {action}（支持: add, replace, remove, search）")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="memory_tool",
        description=(
            "管理长期记忆。支持四种操作："
            "add（添加新记忆）、replace（更新已有记忆）、"
            "remove（删除记忆）、search（搜索记忆）。"
            "记忆分为 personal（智能体自身笔记）、user（用户偏好）、"
            "experiences（任务经验）三类。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "操作类型",
                    "enum": ["add", "replace", "remove", "search"],
                },
                "key": {
                    "type": "string",
                    "description": "记忆键名",
                    "default": "",
                },
                "value": {
                    "type": "string",
                    "description": "记忆内容",
                    "default": "",
                },
                "query": {
                    "type": "string",
                    "description": "搜索关键词（仅用于 search 操作）",
                    "default": "",
                },
                "source": {
                    "type": "string",
                    "description": "记忆源",
                    "enum": ["personal", "user", "experiences"],
                    "default": "experiences",
                },
            },
            "required": ["action"],
        },
        execute_fn=execute_memory_tool,
        parallel_safety=ParallelSafety.PATH_SCOPED,
        is_readonly=False,
        toolsets=["core", "all"],
    )
