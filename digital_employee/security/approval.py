"""SmartApproval - 智能命令审批系统。

多层安全审批：
1. 容器环境（Docker/Singularity/Modal/Daytona）→ 自动放行（已被隔离）
2. 只读安全命令 → 自动放行
3. 高危命令 → 直接拒绝
4. 灰色地带 → 转人工审批

支持可选的辅助 LLM 做第一道风控（Smart Approval）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class ApprovalDecision(Enum):
    APPROVE = "approve"     # 自动放行
    DENY = "deny"           # 直接拒绝
    ASK_USER = "ask_user"   # 转人工审批


@dataclass
class ApprovalResult:
    """审批结果。"""
    decision: ApprovalDecision
    reason: str
    auto_approved: bool = False


class SmartApproval:
    """智能命令审批器。

    多层防御：
    - Layer 0: 环境判断（容器自动放行）
    - Layer 1: 危险模式匹配（直接拒绝）
    - Layer 2: 安全模式匹配（自动放行）
    - Layer 3: 辅助 LLM 评估（可选）
    - Layer 4: 人工审批（用户交互）
    """

    # --- 极度危险命令（直接拒绝，无需 AI 判断）---
    ALWAYS_DENY_PATTERNS: list[re.Pattern[str]] = [
        re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
        re.compile(r"rm\s+-rf\s+~", re.IGNORECASE),
        re.compile(r"mkfs\.", re.IGNORECASE),
        re.compile(r"dd\s+if=.*of=/dev/", re.IGNORECASE),
        re.compile(r">\s*/dev/sd[a-z]", re.IGNORECASE),
        re.compile(r"chmod\s+-R\s+777\s+/", re.IGNORECASE),
        re.compile(r":\(\)\s*\{.*:.*\}", re.IGNORECASE),  # fork 炸弹
        re.compile(r"curl\s+.*\|\s*(ba)?sh", re.IGNORECASE),
        re.compile(r"wget\s+.*\|\s*(ba)?sh", re.IGNORECASE),
        re.compile(r"base64\s+-d.*\|\s*(ba)?sh", re.IGNORECASE),
        re.compile(r"sudo\s+rm\s+-rf", re.IGNORECASE),
        re.compile(r"eval\s+", re.IGNORECASE),
    ]

    # --- 自动放行的只读安全命令 ---
    ALWAYS_APPROVE_PATTERNS: list[re.Pattern[str]] = [
        re.compile(r"^(ls|dir)(\s|$)"),
        re.compile(r"^cat\s+\S+$"),
        re.compile(r"^(head|tail)\s+"),
        re.compile(r"^(wc|du|df|free)\s"),
        re.compile(r"^(ps|top|htop)\s?"),
        re.compile(r"^(uptime|who|whoami|pwd|hostname|date)$"),
        re.compile(r"^(which|type|command\s+-v)\s"),
        re.compile(r"^(echo|printf)\s+"),
        re.compile(r"^find\s+\S+\s+-name\s"),
        re.compile(r"^(stat|file)\s+"),
        re.compile(r"^(tree|uname|arch)(\s|$)"),
        re.compile(r"^git\s+(status|log|diff|branch|show|blame|stash\s+list)"),
        re.compile(r"^docker\s+(ps|images|inspect|logs(\s+-)?|stats)"),
        re.compile(r"^(pip|npm|cargo|poetry)\s+(list|show|info)"),
        re.compile(r"^(python|python3|node|ruby|perl)\s+--version$"),
        re.compile(r"^env$"),
        re.compile(r"^printenv(\s|$)"),
    ]

    # 容器环境列表
    CONTAINER_ENVS = frozenset({"docker", "singularity", "modal", "daytona"})

    def __init__(self, use_smart_eval: bool = False) -> None:
        """初始化审批器。

        Args:
            use_smart_eval: 是否使用辅助 LLM 做风控（需要额外的 API 调用）
        """
        self._use_smart_eval = use_smart_eval
        self._session_cache: dict[str, ApprovalDecision] = {}

    def approve_command(
        self,
        command: str,
        env_type: str = "local",
        skip_container_check: bool = False,
    ) -> ApprovalResult:
        """审批一条命令。

        Args:
            command: 要执行的命令
            env_type: 环境类型（local/docker/ssh...）
            skip_container_check: 是否跳过容器检查

        Returns:
            ApprovalResult 包含审批决策和原因
        """
        stripped = command.strip()

        # Layer 0: 容器环境直接放行
        if not skip_container_check and env_type in self.CONTAINER_ENVS:
            return ApprovalResult(
                decision=ApprovalDecision.APPROVE,
                reason=f"容器环境 ({env_type}) 已隔离，自动放行",
                auto_approved=True,
            )

        # Layer 1: 检查缓存
        cache_key = f"{env_type}:{stripped[:100]}"
        if cache_key in self._session_cache:
            cached = self._session_cache[cache_key]
            return ApprovalResult(
                decision=cached,
                reason="使用会话缓存结果",
                auto_approved=(cached == ApprovalDecision.APPROVE),
            )

        # Layer 2: 高危命令直接拒绝
        for pattern in self.ALWAYS_DENY_PATTERNS:
            if pattern.search(stripped):
                result = ApprovalResult(
                    decision=ApprovalDecision.DENY,
                    reason=f"命令匹配高危模式: {pattern.pattern}",
                    auto_approved=True,
                )
                self._session_cache[cache_key] = ApprovalDecision.DENY
                return result

        # Layer 3: 只读安全命令自动放行
        for pattern in self.ALWAYS_APPROVE_PATTERNS:
            if pattern.search(stripped):
                result = ApprovalResult(
                    decision=ApprovalDecision.APPROVE,
                    reason=f"只读安全命令，自动放行: {pattern.pattern}",
                    auto_approved=True,
                )
                self._session_cache[cache_key] = ApprovalDecision.APPROVE
                return result

        # Layer 4: 辅助 LLM 评估（可选）
        if self._use_smart_eval:
            return self._smart_evaluate(command, env_type)

        # Layer 5: 默认转人工
        return ApprovalResult(
            decision=ApprovalDecision.ASK_USER,
            reason="命令不在安全白名单中，需人工审批",
            auto_approved=False,
        )

    def _smart_evaluate(self, command: str, env_type: str) -> ApprovalResult:
        """使用辅助 LLM 评估命令风险。

        这是一个轻量级的 LLM 调用，专门用于安全风控。
        实际实现会调用一个小型/快速的模型。
        """
        # 简化实现：基于启发式规则
        risk_score = 0

        # 写入操作 +1
        write_indicators = [
            r">\s*\S", r"mkdir\s", r"touch\s", r"rm\s", r"mv\s", r"cp\s",
            r"pip\s+install", r"npm\s+install", r"apt\s+install",
            r"git\s+push", r"docker\s+rm", r"docker\s+kill",
            r"chmod\s", r"chown\s", r"kill\s", r"pkill\s", r"systemctl\s",
        ]
        for indicator in write_indicators:
            if re.search(indicator, command, re.IGNORECASE):
                risk_score += 1

        # 网络操作 +1
        if re.search(r"(curl|wget|nc|telnet|ssh|scp|rsync|git\s+clone)", command, re.IGNORECASE):
            risk_score += 1

        if risk_score == 0:
            return ApprovalResult(
                decision=ApprovalDecision.APPROVE,
                reason=f"Smart LLM 评估: 低风险 (score={risk_score})",
                auto_approved=True,
            )
        elif risk_score <= 2:
            return ApprovalResult(
                decision=ApprovalDecision.ASK_USER,
                reason=f"Smart LLM 评估: 中等风险 (score={risk_score})，需人工确认",
                auto_approved=False,
            )
        else:
            return ApprovalResult(
                decision=ApprovalDecision.DENY,
                reason=f"Smart LLM 评估: 高风险 (score={risk_score})，自动拒绝",
                auto_approved=True,
            )

    def clear_session_cache(self) -> None:
        """清除会话级缓存。"""
        self._session_cache.clear()
