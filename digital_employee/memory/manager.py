"""MemoryManager - 长期记忆管理。

管理三种记忆文件：
- PERSONAL.md: 智能体自身长期笔记（经验教训、bug记录）
- USER.md: 用户偏好和习惯
- EXPERIENCES.md: 从过往任务中自动提取的经验

特性：
- 原子写入（tempfile + replace + fsync）防崩溃
- 新会话启动时自动注入相关记忆到 system prompt
- 基于关键词的相关性搜索
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class MemoryEntry:
    """一条记忆条目。"""
    key: str
    value: str
    source: str  # personal / user / experiences
    timestamp: str = ""


@dataclass
class SearchResult:
    """搜索结果。"""
    entry: MemoryEntry
    relevance: float  # 0.0 - 1.0
    snippet: str  # 匹配片段


class MemoryManager:
    """长期记忆管理器。

    用法:
        mgr = MemoryManager(base_dir="~/.digital_employee/memories")
        mgr.add("experiences", "docker-build", "Docker 构建需加 --no-cache")
        results = mgr.search("docker", limit=5)
        prompt_additions = mgr.build_context_injection("docker build")
    """

    MEMORY_FILES = {
        "personal": "PERSONAL.md",
        "user": "USER.md",
        "experiences": "EXPERIENCES.md",
    }

    def __init__(self, base_dir: str = "~/.digital_employee/memories") -> None:
        self.base_dir = os.path.expanduser(base_dir)
        Path(self.base_dir).mkdir(parents=True, exist_ok=True)

    # --- 文件操作 ---

    def _filepath(self, source: str) -> str:
        if source not in self.MEMORY_FILES:
            raise ValueError(f"无效的记忆源: {source}（支持: {list(self.MEMORY_FILES.keys())}）")
        return os.path.join(self.base_dir, self.MEMORY_FILES[source])

    def _read(self, source: str) -> str:
        filepath = self._filepath(source)
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def _write(self, source: str, content: str) -> None:
        """原子写入（防崩溃）。"""
        filepath = self._filepath(source)
        dirname = os.path.dirname(filepath)
        fd, tmp_path = tempfile.mkstemp(dir=dirname, prefix=".mem_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, filepath)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

    # --- CRUD 操作 ---

    def add(self, source: str, key: str, value: str) -> None:
        """添加一条新记忆。"""
        content = self._read(source)
        header = f"## {key}"
        if header in content:
            raise ValueError(f"记忆 key '{key}' 在 {source} 中已存在，请使用 replace()")
        entry = f"\n\n{header}\n{value.strip()}\n"
        self._write(source, content + entry)

    def replace(self, source: str, key: str, value: str) -> None:
        """更新已有记忆（不存在则创建）。"""
        content = self._read(source)
        header = f"## {key}"
        if header in content:
            # 按 section 分割并替换
            pattern = re.compile(rf"^## {re.escape(key)}\n.*?(?=^## |\Z)", re.MULTILINE | re.DOTALL)
            new_section = f"## {key}\n{value.strip()}\n"
            content = pattern.sub(new_section, content)
        else:
            content += f"\n\n## {key}\n{value.strip()}\n"
        self._write(source, content)

    def remove(self, source: str, key: str) -> bool:
        """删除一条记忆。返回是否找到并删除。"""
        content = self._read(source)
        header = f"## {key}"
        if header not in content:
            return False
        pattern = re.compile(rf"\n?\n## {re.escape(key)}\n.*?(?=^## |\Z)", re.MULTILINE | re.DOTALL)
        content = pattern.sub("", content)
        self._write(source, content)
        return True

    def get(self, source: str, key: str) -> Optional[MemoryEntry]:
        """获取一条记忆。"""
        content = self._read(source)
        pattern = re.compile(rf"^## {re.escape(key)}\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)
        match = pattern.search(content)
        if match:
            return MemoryEntry(key=key, value=match.group(1).strip(), source=source)
        return None

    def list_all(self, source: str) -> list[MemoryEntry]:
        """列出某个记忆源中的所有条目。"""
        content = self._read(source)
        if not content.strip():
            return []
        entries: list[MemoryEntry] = []
        for match in re.finditer(r"^## (.+)\n(.*?)(?=^## |\Z)", content, re.MULTILINE | re.DOTALL):
            entries.append(MemoryEntry(
                key=match.group(1).strip(),
                value=match.group(2).strip(),
                source=source,
            ))
        return entries

    # --- 搜索 ---

    def search(self, query: str, sources: Optional[list[str]] = None, limit: int = 10) -> list[SearchResult]:
        """搜索记忆。

        Args:
            query: 搜索关键词（支持多词，空格分隔）
            sources: 搜索哪些记忆源，None 表示所有
            limit: 最大返回结果数

        Returns:
            相关度排序的搜索结果列表
        """
        search_sources = sources or list(self.MEMORY_FILES.keys())
        keywords = query.lower().split()
        results: list[SearchResult] = []

        for source in search_sources:
            for entry in self.list_all(source):
                text = (entry.key + " " + entry.value).lower()
                score = sum(
                    1.0 for kw in keywords if kw in text
                ) / len(keywords)
                if score > 0:
                    # 生成片段
                    snippet = entry.value[:300]
                    if len(entry.value) > 300:
                        snippet += "..."
                    results.append(SearchResult(
                        entry=entry,
                        relevance=score,
                        snippet=snippet,
                    ))

        results.sort(key=lambda r: r.relevance, reverse=True)
        return results[:limit]

    # --- System Prompt 注入 ---

    def build_context_injection(self, task_description: str = "", limit: int = 10) -> str:
        """构建要注入 system prompt 的记忆摘要。

        根据当前任务描述，搜索相关记忆并生成注入文本。
        新会话启动时自动调用。

        Args:
            task_description: 当前任务描述（用于相关性搜索）
            limit: 最多注入记忆条数

        Returns:
            可追加到 system prompt 的记忆摘要文本
        """
        if not task_description:
            return ""

        results = self.search(task_description, limit=limit)
        if not results:
            return ""

        lines = ["\n## 相关历史记忆\n"]
        for i, r in enumerate(results, 1):
            lines.append(
                f"### {i}. [{r.entry.source}] {r.entry.key}\n"
                f"{r.snippet}\n"
            )

        return "\n".join(lines)

    # --- 自动经验提取 ---

    def extract_experience(self, task_summary: str, outcome: str, lessons: str) -> None:
        """从完成的任务中自动提取经验。

        Args:
            task_summary: 任务简要描述
            outcome: 结果（成功/失败/部分成功）
            lessons: 经验教训
        """
        import datetime
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        key = f"经验_{now}"
        value = (
            f"**任务**: {task_summary}\n"
            f"**结果**: {outcome}\n"
            f"**教训**: {lessons}\n"
            f"**时间**: {now}"
        )
        self.add("experiences", key, value)
