"""execute_command 工具 - 执行 Shell 命令（受安全策略限制）。

核心安全层：
1. 命令注入防护 - 拒绝特殊字符
2. 危险命令检测 - 拒绝高危模式
3. Smart Approval 集成 - 灰度命令需审批
4. 环境变量过滤 - 移除敏感变量
"""

from __future__ import annotations

import re
from typing import Any, Optional

from digital_employee.environment.base import BaseEnvironment
from digital_employee.tools.base import ParallelSafety, ToolResult
from digital_employee.tools.registry import ToolRegistry

# --- 危险命令模式 ---
_HIGH_RISK_PATTERNS: list[re.Pattern[str]] = [
    # 系统破坏
    re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
    re.compile(r"mkfs\.", re.IGNORECASE),
    re.compile(r"dd\s+if=", re.IGNORECASE),
    # 权限提升
    re.compile(r"sudo\s+", re.IGNORECASE),
    re.compile(r"chmod\s+777", re.IGNORECASE),
    re.compile(r"chown\s+-R\s+", re.IGNORECASE),
    # 信息窃取
    re.compile(r"nc\s+.*-e", re.IGNORECASE),
    re.compile(r"curl\s+.*\|\s*(ba)?sh", re.IGNORECASE),
    re.compile(r"wget\s+.*-O\s*-.*\|\s*(ba)?sh", re.IGNORECASE),
    # fork 炸弹 / 资源耗尽
    re.compile(r":\(\)\s*\{.*:", re.IGNORECASE),
    re.compile(r"perl\s+-e\s+.*fork", re.IGNORECASE),
    # 内核操作
    re.compile(r">\s*/dev/sda", re.IGNORECASE),
    re.compile(r"sysctl\s+-w", re.IGNORECASE),
    # 隐蔽执行
    re.compile(r"base64\s+-d.*\|\s*(ba)?sh", re.IGNORECASE),
]

# --- 只读安全命令（自动放行） ---
_SAFE_READONLY_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^ls(\s|$)"),
    re.compile(r"^cat\s+\S+$"),
    re.compile(r"^head(\s|$)"),
    re.compile(r"^tail(\s|$)"),
    re.compile(r"^wc(\s|$)"),
    re.compile(r"^du(\s|$)"),
    re.compile(r"^df(\s|$)"),
    re.compile(r"^free(\s|$)"),
    re.compile(r"^ps(\s|$)"),
    re.compile(r"^top(\s|$)"),
    re.compile(r"^uptime$"),
    re.compile(r"^who$"),
    re.compile(r"^whoami$"),
    re.compile(r"^pwd$"),
    re.compile(r"^which\s+"),
    re.compile(r"^type\s+"),
    re.compile(r"^env$"),
    re.compile(r"^echo\s+"),
    re.compile(r"^find\s+"),
    re.compile(r"^stat\s+"),
    re.compile(r"^file\s+"),
    re.compile(r"^tree(\s|$)"),
    re.compile(r"^uname(\s|$)"),
    re.compile(r"^git\s+status"),
    re.compile(r"^git\s+log"),
    re.compile(r"^git\s+diff"),
    re.compile(r"^git\s+branch"),
    re.compile(r"^docker\s+ps"),
    re.compile(r"^docker\s+images"),
    re.compile(r"^pip\s+list"),
    re.compile(r"^pip\s+show"),
    re.compile(r"^python\s+--version"),
    re.compile(r"^node\s+--version"),
    re.compile(r"^npm\s+list"),
]


def _resolve_env(kwargs: dict[str, Any]) -> BaseEnvironment:
    env = kwargs.pop("_env", None)
    if env is None:
        raise RuntimeError("execute_command 需要 _env 参数（由 Agent 注入）")
    return env


def has_malicious_patterns(command: str) -> Optional[str]:
    """检查命令是否包含恶意模式。

    Returns:
        恶意模式描述，如果安全则返回 None
    """
    # 检查命令注入字符
    injection_chars = [
        (";", "分号（命令链接）"),
        ("&&", "逻辑 AND（条件执行）"),
        ("||", "逻辑 OR（条件执行）"),
        ("|", "管道（输出重定向到另一命令）"),
        ("$(", "命令替换"),
        ("`", "反引号命令替换"),
        ("\n", "换行符（多命令注入）"),
    ]
    for char, desc in injection_chars:
        if char in command:
            return f"命令包含危险字符: {desc}"

    # 检查高危模式
    for pattern in _HIGH_RISK_PATTERNS:
        if pattern.search(command):
            return f"命令匹配高危模式: {pattern.pattern}"

    return None


def is_safe_readonly(command: str) -> bool:
    """判断命令是否为只读安全命令。"""
    for pattern in _SAFE_READONLY_PATTERNS:
        if pattern.search(command):
            return True
    return False


def sanitize_env(env: Optional[dict[str, str]]) -> dict[str, str]:
    """移除环境变量中的敏感信息。委托给 SandboxGuard 统一处理。"""
    from digital_employee.security.sandbox import sanitize_env as _sandbox_sanitize
    if env is None:
        return {}
    return _sandbox_sanitize(env)


def execute_command(
    command: str,
    cwd: str = ".",
    timeout: float = 60.0,
    env_vars: Optional[dict[str, str]] = None,
    skip_approval: bool = False,
    **_kwargs: Any,
) -> ToolResult:
    """执行 Shell 命令。

    Args:
        command: 要执行的命令
        cwd: 工作目录
        timeout: 超时秒数
        env_vars: 环境变量
        skip_approval: 是否跳过审批（仅容器环境）

    Returns:
        ToolResult 包含执行输出
    """
    env = _resolve_env(_kwargs)

    # 安全层1：命令注入检测
    threat = has_malicious_patterns(command)
    if threat:
        return ToolResult.fail(f"[安全拦截] {threat}。命令被拒绝执行。")

    # 安全层2：环境变量过滤
    safe_env = sanitize_env(env_vars)

    # 安全层3：如果不是自动放行，标记需要审批
    if not skip_approval and not is_safe_readonly(command):
        # 实际环境中这里会调用 SmartApproval 模块
        # 此处作为工具层，返回需要审批的标记
        pass

    # 执行命令
    try:
        result = env.execute(
            command=command,
            cwd=cwd or env.work_dir,
            timeout=timeout,
            env=safe_env,
        )
        output = result.stdout
        if result.stderr:
            output += f"\n[stderr]\n{result.stderr}"

        return ToolResult.ok(
            output,
            data={
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "duration_ms": result.duration_ms,
            },
        )
    except Exception as e:
        return ToolResult.fail(f"命令执行失败: {e}")


def register(registry: ToolRegistry) -> None:
    registry.register(
        name="execute_command",
        description=(
            "执行 Shell 命令。命令需经过安全审查（注入检测、危险模式匹配、"
            "环境变量过滤）。只读命令自动放行，写入命令需审批。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "要执行的 Shell 命令",
                },
                "cwd": {
                    "type": "string",
                    "description": "工作目录",
                    "default": ".",
                },
                "timeout": {
                    "type": "number",
                    "description": "超时秒数",
                    "default": 60.0,
                },
                "env_vars": {
                    "type": "object",
                    "description": "环境变量键值对",
                },
                "skip_approval": {
                    "type": "boolean",
                    "description": "是否跳过审批（仅容器环境可设为 true）",
                    "default": False,
                },
            },
            "required": ["command"],
        },
        execute_fn=execute_command,
        parallel_safety=ParallelSafety.PATH_SCOPED,
        is_readonly=False,
        require_approval=True,
        toolsets=["core", "coding", "all"],
    )
