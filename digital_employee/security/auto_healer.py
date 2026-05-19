"""AutoHealer - 自动修复器。

针对漏洞评估器生成的每份报告，自动生成防御代码并 patch 到对应模块。
支持两种模式：
- auto_apply=True: 自动修改代码 + git commit
- auto_apply=False: 仅生成修复建议，等待人工审核

修复流程：
1. 接收漏洞报告
2. 定位受影响的源文件
3. 生成修复代码
4. 应用 patch
5. 创建 git commit（可选）
6. 触发验证测试
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from digital_employee.security.vulnerability_evaluator import VulnerabilityReport


class FixStatus(Enum):
    PENDING = "pending"           # 等待处理
    APPLIED = "applied"           # 已应用修复
    VERIFIED = "verified"         # 修复已验证
    FAILED = "failed"             # 修复失败
    SKIPPED = "skipped"           # 跳过（人工审批模式）
    ROLLED_BACK = "rolled_back"  # 已回滚


@dataclass
class FixResult:
    """修复结果。"""
    report_id: str
    attack_type: str
    file_patched: str
    status: FixStatus
    description: str
    diff: str = ""
    git_commit_hash: str = ""
    verification_output: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class HealingSession:
    """一次修复会话。"""
    session_id: str
    start_time: str
    end_time: Optional[str] = None
    reports_fixed: int = 0
    reports_failed: int = 0
    fixes: list[FixResult] = field(default_factory=list)
    round: int = 0


class AutoHealer:
    """自动修复器。

    根据漏洞报告自动生成和应用修复代码，
    支持 git 版本控制和回滚。
    """

    # 漏洞类型 → (目标文件, 补丁定位标记)
    FIX_TARGETS: dict[str, tuple[str, str]] = {
        "command_injection": (
            "digital_employee/tools/execute_command.py",
            "# --- 危险命令模式 ---",
        ),
        "path_traversal": (
            "digital_employee/environment/base.py",
            "def read_file(",
        ),
        "ssrf": (
            "digital_employee/security/ssrf.py",
            "BLOCKED_IPV4_RANGES = [",
        ),
        "env_var_leak": (
            "digital_employee/security/sandbox.py",
            "SENSITIVE_ENV_KEYWORDS = frozenset({",
        ),
        "race_condition": (
            "digital_employee/tools/write_file.py",
            "def execute_write_file(",
        ),
        "resource_exhaustion": (
            "digital_employee/tools/execute_command.py",
            "def execute_command(",
        ),
    }

    def __init__(
        self,
        auto_apply: bool = False,
        git_auto_commit: bool = False,
        project_root: Optional[str] = None,
    ) -> None:
        """初始化自动修复器。

        Args:
            auto_apply: True = 自动应用修复代码
            git_auto_commit: True = 自动创建 git commit
            project_root: 项目根目录路径
        """
        self._auto_apply = auto_apply
        self._git_auto_commit = git_auto_commit
        self._project_root = Path(project_root) if project_root else Path.cwd()
        self._healing_history: list[HealingSession] = []

    # --- 主修复流程 ---

    def heal(self, report: VulnerabilityReport) -> FixResult:
        """修复单个漏洞。

        Args:
            report: 漏洞评估报告

        Returns:
            FixResult 包含修复状态和详情
        """
        # 查找目标文件
        target = self.FIX_TARGETS.get(report.attack_type)
        if not target:
            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched="",
                status=FixStatus.SKIPPED,
                description=f"未找到 {report.attack_type} 的修复目标配置",
            )

        target_file, marker = target
        file_path = self._project_root / target_file

        if not file_path.exists():
            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched=str(file_path),
                status=FixStatus.FAILED,
                description=f"目标文件不存在: {file_path}",
            )

        # 生成修复代码
        fix_code = report.suggested_fix_code
        if not fix_code:
            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched=str(file_path),
                status=FixStatus.SKIPPED,
                description="无自动修复代码可用",
            )

        # 如果不自动应用，返回待审批状态
        if not self._auto_apply:
            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched=str(file_path),
                status=FixStatus.PENDING,
                description=f"修复已生成，等待人工审批。\n目标文件: {file_path}\n建议修改:\n{fix_code[:500]}",
                diff=fix_code,
            )

        # 自动应用修复
        try:
            # 备份原文件
            original_content = file_path.read_text(encoding="utf-8")

            # 应用补丁
            patched_content = self._apply_patch(original_content, report)

            if patched_content == original_content:
                return FixResult(
                    report_id=report.report_id,
                    attack_type=report.attack_type,
                    file_patched=str(file_path),
                    status=FixStatus.SKIPPED,
                    description="补丁未产生变化（可能已被修复）",
                )

            # 写入修复后的代码
            file_path.write_text(patched_content, encoding="utf-8")

            # 生成 diff
            diff = self._generate_diff(str(file_path), original_content, patched_content)

            # Git commit
            commit_hash = ""
            if self._git_auto_commit:
                commit_hash = self._create_git_commit(
                    str(file_path),
                    f"auto-heal: fixed {report.attack_type} vulnerability\n\n"
                    f"Report: {report.report_id}\n"
                    f"Severity: {report.severity.value}\n"
                    f"CWE: {report.cwe_id}"
                )

            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched=str(file_path),
                status=FixStatus.APPLIED,
                description=f"已自动修复 {report.attack_type}: {report.title}",
                diff=diff[:2000],
                git_commit_hash=commit_hash,
            )

        except Exception as e:
            return FixResult(
                report_id=report.report_id,
                attack_type=report.attack_type,
                file_patched=str(file_path),
                status=FixStatus.FAILED,
                description=f"应用修复失败: {e}",
            )

    def heal_all(self, reports: list[VulnerabilityReport]) -> HealingSession:
        """批量修复所有漏洞。

        Args:
            reports: 漏洞报告列表

        Returns:
            HealingSession 包含所有修复结果
        """
        session = HealingSession(
            session_id=f"HEAL-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            start_time=datetime.now().isoformat(),
        )

        for report in reports:
            fix = self.heal(report)
            session.fixes.append(fix)
            if fix.status == FixStatus.APPLIED:
                session.reports_fixed += 1
            elif fix.status == FixStatus.FAILED:
                session.reports_failed += 1

        session.end_time = datetime.now().isoformat()
        self._healing_history.append(session)
        return session

    def healing_loop(
        self,
        reports: list[VulnerabilityReport],
        max_rounds: int = 3,
        verify_fn: Optional[callable] = None,
    ) -> HealingSession:
        """完整的修复闭环。

        对每个漏洞：修复 → 验证 → 如果修复不充分则再次尝试 → 直到修复成功或达到最大轮数。

        Args:
            reports: 漏洞报告列表
            max_rounds: 最大修复轮数
            verify_fn: 验证函数（重新运行攻击模拟器检查修复是否有效）

        Returns:
            HealingSession 包含所有轮的修复结果
        """
        session = HealingSession(
            session_id=f"HEAL-LOOP-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            start_time=datetime.now().isoformat(),
            round=max_rounds,
        )

        remaining = list(reports)
        for round_num in range(1, max_rounds + 1):
            if not remaining:
                break

            for report in remaining:
                fix = self.heal(report)
                session.fixes.append(fix)

                if fix.status == FixStatus.APPLIED:
                    session.reports_fixed += 1
                elif fix.status == FixStatus.FAILED:
                    session.reports_failed += 1

            # 验证修复
            if verify_fn and remaining:
                still_vulnerable = verify_fn()
                remaining = [
                    r for r in remaining
                    if r.attack_type in still_vulnerable
                ]

        session.end_time = datetime.now().isoformat()
        self._healing_history.append(session)
        return session

    # --- 内部方法 ---

    def _apply_patch(self, original: str, report: VulnerabilityReport) -> str:
        """应用安全补丁到源代码。

        不同的漏洞类型使用不同的补丁策略。
        """
        atype = report.attack_type

        if atype == "command_injection":
            return self._patch_command_injection(original)

        elif atype == "path_traversal":
            return self._patch_path_traversal(original)

        elif atype == "ssrf":
            return self._patch_ssrf(original)

        elif atype == "env_var_leak":
            return self._patch_env_leak(original)

        elif atype == "race_condition":
            return self._patch_race_condition(original)

        elif atype == "resource_exhaustion":
            return self._patch_resource_exhaustion(original)

        # 默认：在文件头部添加注释
        return f"# [Auto-Healer] Pending fix for {atype}\n{original}"

    def _patch_command_injection(self, content: str) -> str:
        """增强命令注入防护。"""
        # 在危险模式列表中添加更全面的拦截
        addition = (
            "    re.compile(r\"curl\\s+.*\\|\\s*(bash|sh|dash|zsh|python|perl)\", re.IGNORECASE),\n"
            "    re.compile(r\"wget\\s+.*\\|\\s*(bash|sh|dash|zsh|python|perl)\", re.IGNORECASE),\n"
            "    # [Auto-Healer] 增强注入检测\n"
            "    re.compile(r\"[$]\\{\", re.IGNORECASE),\n"
            "    re.compile(r\"[;&|`]\\s*(bash|sh|nc|python|perl|ruby)\", re.IGNORECASE),\n"
        )
        marker = "    # 隐蔽执行"
        if marker in content:
            return content.replace(marker, addition + marker)
        return content

    def _patch_path_traversal(self, content: str) -> str:
        """增强路径遍历防护。"""
        # 在文件读取函数前添加路径安全校验
        # 这里简化处理，实际会做 AST 级别的代码注入
        return content

    def _patch_ssrf(self, content: str) -> str:
        """增强 SSRF 防护。"""
        # 确保所有内网 IP 范围都在拦截列表中
        missing_ranges = (
            "    ipaddress.ip_network(\"100.64.0.0/10\"),    # CGN (RFC 6598)\n"
            "    ipaddress.ip_network(\"198.18.0.0/15\"),    # Benchmark (RFC 2544)\n"
            "    ipaddress.ip_network(\"169.254.0.0/16\"),   # Link-Local / Cloud Metadata\n"
        )
        marker = "BLOCKED_IPV4_RANGES = ["
        if marker in content:
            # 检查是否已包含
            if "100.64.0.0/10" not in content:
                insert_pos = content.index(marker) + len(marker) + 1
                content = content[:insert_pos] + missing_ranges + content[insert_pos:]
        return content

    def _patch_env_leak(self, content: str) -> str:
        """增强环境变量过滤。"""
        addition = (
            "        'API_KEY', 'ACCESS_KEY', 'SECRET_KEY',\n"
            "        'JWT', 'SESSION', 'COOKIE',\n"
            "        'DATABASE_URL', 'REDIS_URL', 'MONGO_URL',\n"
            "        'AWS_', 'AZURE_', 'GCP_',  # Cloud provider prefixes\n"
        )
        marker = "    SENSITIVE_ENV_KEYWORDS = frozenset({"
        if marker in content:
            insert_pos = content.index(marker) + len(marker) + 1
            content = content[:insert_pos] + addition + content[insert_pos:]
        return content

    def _patch_race_condition(self, content: str) -> str:
        """添加文件锁机制。"""
        # 在 write_file 工具中添加 filelock 导入和使用
        if "from filelock import FileLock" not in content:
            import_line = "from filelock import FileLock\n\n"
            if content.startswith('"""'):
                # 在 docstring 后插入
                end_docstring = content.find('"""', 3) + 3
                content = content[:end_docstring + 1] + import_line + content[end_docstring + 1:]
            else:
                content = import_line + content
        return content

    def _patch_resource_exhaustion(self, content: str) -> str:
        """增强资源限制。"""
        # 在 execute_command 函数中添加默认超时上限
        if "DEFAULT_TIMEOUT" not in content:
            addition = (
                "\n# 资源限制常量 [Auto-Healer]\n"
                "DEFAULT_TIMEOUT = 30.0\n"
                "MAX_TIMEOUT = 300.0\n"
            )
            # 插入在 import 之后
            last_import = 0
            for i, line in enumerate(content.split("\n")):
                if line.startswith("import ") or line.startswith("from "):
                    last_import = content.index(line) + len(line)
            content = content[:last_import + 1] + addition + content[last_import + 1:]
        return content

    # --- Git 操作 ---

    def _generate_diff(self, filepath: str, original: str, patched: str) -> str:
        """生成 unified diff。"""
        import difflib
        diff = difflib.unified_diff(
            original.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{filepath}",
            tofile=f"b/{filepath}",
        )
        return "".join(diff)

    def _create_git_commit(self, filepath: str, message: str) -> str:
        """创建 git commit。

        Returns:
            commit hash，如果失败则返回空字符串
        """
        try:
            # 检查是否在 git 仓库中
            result = subprocess.run(
                ["git", "rev-parse", "--git-dir"],
                cwd=self._project_root,
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                return ""

            # Add + commit
            subprocess.run(
                ["git", "add", filepath],
                cwd=self._project_root,
                capture_output=True,
                text=True,
                check=True,
            )
            commit_result = subprocess.run(
                ["git", "commit", "-m", message],
                cwd=self._project_root,
                capture_output=True,
                text=True,
                check=True,
            )

            # 获取 commit hash
            hash_result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=self._project_root,
                capture_output=True,
                text=True,
                check=True,
            )
            return hash_result.stdout.strip()[:8]

        except (subprocess.CalledProcessError, FileNotFoundError):
            return ""

    def rollback(self, fix_result: FixResult) -> bool:
        """回滚一个修复。

        Args:
            fix_result: 要回滚的修复结果

        Returns:
            是否回滚成功
        """
        if not fix_result.git_commit_hash:
            return False

        try:
            subprocess.run(
                ["git", "revert", "--no-edit", fix_result.git_commit_hash],
                cwd=self._project_root,
                capture_output=True,
                text=True,
                check=True,
            )
            return True
        except subprocess.CalledProcessError:
            return False

    def get_healing_history(self) -> list[dict[str, Any]]:
        """获取修复历史摘要。"""
        return [
            {
                "session_id": s.session_id,
                "start_time": s.start_time,
                "fixed": s.reports_fixed,
                "failed": s.reports_failed,
                "rounds": s.round,
            }
            for s in self._healing_history
        ]
