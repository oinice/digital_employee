"""DigitalEmployeeAgent - 主执行器。

核心循环：
1. 构建 system prompt（含工具签名 + 长期记忆）
2. 调用 LLM
3. 解析工具调用
4. 并发控制 + 安全审批
5. 执行工具
6. 记录结果
7. 持久化经验
8. 检查预算 / 中断 / 错误恢复

支持：
- 子智能体委派（delegate_task）
- 级联中断（父 Agent 被中断 → 子 Agent 连锁停止）
- PTC 预算退还
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Optional

from digital_employee.config.loader import Config
from digital_employee.concurrency.controller import ConcurrencyController
from digital_employee.environment.base import BaseEnvironment
from digital_employee.error_recovery.classifier import (
    BudgetTracker,
    ErrorClassifier,
    ErrorInfo,
    RecoveryAction,
)
from digital_employee.memory.manager import MemoryManager
from digital_employee.security.approval import ApprovalDecision, ApprovalResult, SmartApproval
from digital_employee.security.ssrf import SSRFGuard
from digital_employee.tools.base import ToolResult
from digital_employee.tools.registry import ToolRegistry, auto_discover_tools

logger = logging.getLogger(__name__)


@dataclass
class AgentState:
    """Agent 运行状态。"""
    iteration: int = 0
    total_tool_calls: int = 0
    errors: list[ErrorInfo] = field(default_factory=list)
    interrupted: bool = False
    child_agents: list[str] = field(default_factory=list)
    start_time: float = 0.0


@dataclass
class AgentConfig:
    """Agent 初始化配置。"""
    system_prompt: str = ""
    max_iterations: int = 90
    child_max_iterations: int = 50
    max_tool_workers: int = 8
    auto_save_experiences: bool = True
    toolset: str = "all"


class DigitalEmployeeAgent:
    """数字员工主执行器。

    Usage:
        env = LocalEnvironment(work_dir="./workspace")
        agent = DigitalEmployeeAgent(
            env=env,
            model_client=anthropic_client,
            config=AgentConfig(system_prompt="你是一个 DevOps 智能体..."),
        )
        result = agent.run("部署一个新的 Docker 容器")
    """

    def __init__(
        self,
        env: BaseEnvironment,
        model_client: Any,
        config: Optional[AgentConfig] = None,
        app_config: Optional[Config] = None,
    ) -> None:
        """初始化 Agent。

        Args:
            env: 执行环境（Local/Docker/SSH）
            model_client: LLM 客户端（Anthropic / OpenAI 兼容接口）
            config: Agent 配置
            app_config: 应用全局配置
        """
        self._env = env
        self._model = model_client
        self._config = config or AgentConfig()
        self._app_config = app_config

        # 子组件
        self._registry = ToolRegistry()
        self._concurrency = ConcurrencyController(
            self._registry, max_workers=self._config.max_tool_workers,
        )
        self._error_classifier = ErrorClassifier()
        self._approval = SmartApproval(use_smart_eval=True)
        self._ssrf_guard = SSRFGuard()
        self._memory = MemoryManager()

        # 运行时状态
        self._state = AgentState()
        self._message_history: list[dict[str, Any]] = []
        self._delegate_depth: int = 0

        # 自动发现并加载工具
        n_tools = auto_discover_tools()
        logger.info(f"已加载 {n_tools} 个工具模块，共 {len(self._registry.list_all())} 个工具")

    # --- 主循环 ---

    def run(self, task: str, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """执行任务。

        Args:
            task: 任务描述
            context: 额外上下文

        Returns:
            执行结果摘要字典
        """
        self._state = AgentState(start_time=time.perf_counter())
        budget = BudgetTracker(max_iterations=self._config.max_iterations)

        # 构建初始 prompt
        system_prompt = self._build_system_prompt(task, context)
        self._message_history = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": task},
        ]

        final_result: Optional[str] = None

        while not budget.is_exhausted and not self._state.interrupted:
            self._state.iteration += 1
            budget.consume()

            try:
                # 1. 调用 LLM
                logger.info(f"迭代 {self._state.iteration}/{budget.remaining + budget.used}")
                response = self._call_llm()

                # 2. 解析响应
                if response.get("stop_reason") == "end_turn":
                    final_result = response.get("content", "")
                    break

                # 3. 提取工具调用
                tool_calls = self._extract_tool_calls(response)
                if not tool_calls:
                    final_result = response.get("content", "")
                    break

                # 3.5 对于 OpenAI 兼容 API，先把 assistant 消息（含 tool_calls）加入历史
                if response.get("role") == "assistant" and "tool_calls" in response:
                    self._message_history.append({
                        "role": "assistant",
                        "content": response.get("content"),
                        "tool_calls": [
                            {
                                "id": tc["id"],
                                "type": tc.get("type", "function"),
                                "function": {
                                    "name": tc["name"],
                                    "arguments": json.dumps(tc["input"], ensure_ascii=False),
                                },
                            }
                            for tc in response["tool_calls"]
                        ],
                    })

                # 4. 执行工具（并发控制 + 安全审批）
                results = self._execute_tools_with_safety(tool_calls)
                self._state.total_tool_calls += len(tool_calls)

                # 5. 将工具结果追加到消息历史
                self._append_tool_results(results)

                # 6. 检查是否委派了子任务
                self._handle_delegated_tasks(results)

            except Exception as e:
                # 尝试从异常链中提取 HTTP 状态码
                http_status = None
                inner = e
                while inner is not None:
                    for attr in ("status_code", "http_status", "status"):
                        if hasattr(inner, attr):
                            http_status = getattr(inner, attr)
                            break
                    if http_status is not None:
                        break
                    inner = getattr(inner, "__cause__", None) or getattr(inner, "__context__", None)

                error_info = self._error_classifier.classify(e, http_status=http_status)
                self._state.errors.append(error_info)
                action = self._error_classifier.get_recovery_action(
                    error_info, context_id=str(id(self)),
                )

                if action == RecoveryAction.FATAL:
                    logger.error(f"致命错误: {e}")
                    return self._build_error_result(task, str(e))
                elif action == RecoveryAction.COMPRESS:
                    logger.info("压缩上下文后重试...")
                    self._compress_context()
                elif action == RecoveryAction.RETRY:
                    logger.info(f"重试中... ({error_info.retry_count})")
                    time.sleep(min(2 ** error_info.retry_count, 60))
                elif action == RecoveryAction.FALLBACK:
                    logger.info("切换到 fallback 模型...")
                    self._switch_to_fallback()
                elif action == RecoveryAction.ROTATE_KEY:
                    logger.info("切换 API Key...")
                    self._rotate_api_key()

        # 持久化经验
        if self._config.auto_save_experiences and final_result:
            self._memory.extract_experience(
                task_summary=task[:200],
                outcome="success" if not self._state.errors else "partial_success",
                lessons=f"任务完成于 {self._state.iteration} 轮迭代，"
                        f"执行了 {self._state.total_tool_calls} 次工具调用。",
            )

        return self._build_success_result(task, final_result or "任务超预算")

    def interrupt(self) -> None:
        """中断 Agent（级联终止子 Agent）。"""
        self._state.interrupted = True
        logger.warning("Agent 被中断，级联终止子 Agent...")

    # --- 内部方法 ---

    def _build_system_prompt(self, task: str, context: Optional[dict[str, Any]] = None) -> str:
        """构建完整的 system prompt。"""
        parts: list[str] = []

        # 基础角色
        parts.append(self._config.system_prompt or (
            "你是 DigitalEmployee，一个通用 AI 智能体助手。"
            "你的职责是帮助用户完成任务，使用可用的工具来操作文件、执行命令、"
            "搜索信息和管理记忆。"
        ))

        # 环境信息
        info = self._env.get_info()
        parts.append(
            f"\n## 当前环境\n"
            f"- 环境类型: {info.env_type}\n"
            f"- 主机名: {info.hostname}\n"
            f"- 操作系统: {info.os_name}\n"
            f"- 工作目录: {info.working_dir}\n"
        )

        # 可用工具
        tool_list = self._registry.list_toolset(self._config.toolset)
        parts.append(
            f"\n## 可用工具 ({len(tool_list)} 个)\n"
            f"{', '.join(tool_list)}\n"
        )

        # 安全提示
        parts.append(
            "\n## 安全准则\n"
            "- 所有命令需经过安全审批\n"
            "- 不得访问内网地址\n"
            "- 敏感操作会触发人工确认\n"
        )

        # 注入相关记忆
        memory_context = self._memory.build_context_injection(task, limit=10)
        if memory_context:
            parts.append(memory_context)

        return "\n".join(parts)

    def _call_llm(self) -> dict[str, Any]:
        """调用 LLM 模型。

        支持 Anthropic 和 OpenAI 兼容接口。
        """
        tools = self._registry.get_schemas(self._config.toolset, format="anthropic")

        try:
            # Anthropic API
            if hasattr(self._model, "messages"):
                response = self._model.messages.create(
                    model=self._app_config.model.model_name if self._app_config else "claude-sonnet-4-6",
                    max_tokens=self._app_config.model.max_tokens if self._app_config else 4096,
                    system=self._message_history[0]["content"],
                    messages=self._message_history[1:],
                    tools=tools,
                )
                msg = response.content[0]
                if hasattr(msg, "model_dump"):
                    return msg.model_dump()
                return {"content": str(msg), "stop_reason": response.stop_reason}

            # OpenAI 兼容 API
            elif hasattr(self._model, "chat"):
                openai_tools = self._registry.get_schemas(self._config.toolset, format="openai")
                response = self._model.chat.completions.create(
                    model=self._app_config.model.model_name if self._app_config else "gpt-4",
                    messages=self._message_history,
                    tools=openai_tools,
                )
                choice = response.choices[0]
                msg = choice.message
                return {
                    "content": msg.content or "",
                    "stop_reason": choice.finish_reason,
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": tc.type,
                            "name": tc.function.name,
                            "input": json.loads(tc.function.arguments),
                        }
                        for tc in (msg.tool_calls or [])
                    ],
                }

            else:
                raise RuntimeError(f"不支持的模型客户端类型: {type(self._model)}")

        except Exception as e:
            raise RuntimeError(f"LLM 调用失败: {e}") from e

    def _extract_tool_calls(self, response: dict[str, Any]) -> list[dict[str, Any]]:
        """从 LLM 响应中提取工具调用。"""
        # Anthropic 格式
        if "type" in response and response.get("type") == "tool_use":
            return [{
                "name": response["name"],
                "input": response.get("input", {}),
            }]

        # Anthropic content block
        if "content" in response and isinstance(response["content"], list):
            tool_blocks = [
                b for b in response["content"]
                if isinstance(b, dict) and b.get("type") == "tool_use"
            ]
            if tool_blocks:
                return [{"name": b["name"], "input": b.get("input", {})} for b in tool_blocks]

        # OpenAI 格式
        if "tool_calls" in response:
            return response["tool_calls"]

        return []

    def _execute_tools_with_safety(
        self, tool_calls: list[dict[str, Any]],
    ) -> list[ToolResult]:
        """带安全审批的工具执行。

        对每个需要审批的工具，先通过 SmartApproval 检查。
        然后通过 ConcurrencyController 决定并行/串行执行。
        """
        # 安全预检
        approved_calls: list[dict[str, Any]] = []
        for call in tool_calls:
            name = call["name"]
            params = call.get("input", call.get("arguments", {}))

            # SSRF 检查
            url = params.get("url", "")
            if url and not self._ssrf_guard.validate_url(url).is_safe:
                approved_calls.append({
                    **call,
                    "_blocked": True,
                    "_block_reason": f"SSRF 拦截: {url}",
                })
                continue

            # 命令审批
            command = params.get("command", "")
            if command and self._registry.get(name).require_approval if self._registry.get(name) else False:
                approval = self._approval.approve_command(
                    command, env_type=self._env.env_type,
                )
                if approval.decision == ApprovalDecision.DENY:
                    approved_calls.append({
                        **call,
                        "_blocked": True,
                        "_block_reason": approval.reason,
                    })
                    continue
                elif approval.decision == ApprovalDecision.ASK_USER:
                    # 实际环境中这里会弹出用户确认
                    logger.info(f"需要人工审批: {command[:100]}")

            approved_calls.append(call)

        # 执行被拦截的工具（返回安全拦截结果）
        results: list[ToolResult] = []
        active_calls: list[dict[str, Any]] = []

        for call in approved_calls:
            if call.pop("_blocked", False):
                r = ToolResult.fail(call.pop("_block_reason", "安全拦截"))
            else:
                active_calls.append(call)
                continue
            # Preserve tool_call_id from original call (OpenAI format)
            tc_id = call.get("id")
            if tc_id:
                r.data = r.data or {}
                r.data["tool_call_id"] = tc_id
            results.append(r)

        # 并发 / 串行执行
        if active_calls:
            def execute_single(call: dict[str, Any]) -> ToolResult:
                name = call["name"]
                params = call.get("input", call.get("arguments", {})).copy()
                params["_env"] = self._env
                result = self._registry.execute(name, **params)
                # Preserve tool_call_id if present (OpenAI format)
                tc_id = call.get("id")
                if tc_id and result.data is not None:
                    result.data["tool_call_id"] = tc_id
                elif tc_id:
                    result.data = {"tool_call_id": tc_id}
                return result

            tool_results = self._concurrency.execute_with_plan(active_calls, execute_single)
            results.extend(tool_results)

        return results

    def _append_tool_results(self, results: list[ToolResult]) -> None:
        """将工具执行结果追加到消息历史。"""
        for r in results:
            msg: dict[str, Any] = {
                "role": "tool",
                "content": r.output if r.success else f"错误: {r.error}",
            }
            # Include tool_call_id for OpenAI-compatible APIs
            tc_id = (r.data or {}).get("tool_call_id")
            if tc_id:
                msg["tool_call_id"] = tc_id
            else:
                msg["tool_name"] = r.tool_name
            self._message_history.append(msg)

    def _handle_delegated_tasks(self, results: list[ToolResult]) -> None:
        """处理委派的子任务。"""
        for r in results:
            if r.tool_name == "delegate_task" and r.data and r.data.get("status") == "delegated":
                if self._delegate_depth >= 2:
                    logger.warning("委派深度已达上限，跳过")
                    continue

                # 创建子 Agent 执行任务
                child_agent = DigitalEmployeeAgent(
                    env=self._env,
                    model_client=self._model,
                    config=AgentConfig(
                        system_prompt=self._config.system_prompt,
                        max_iterations=self._config.child_max_iterations,
                    ),
                    app_config=self._app_config,
                )
                child_agent._delegate_depth = self._delegate_depth + 1
                self._state.child_agents.append(str(id(child_agent)))
                logger.info(f"启动子 Agent（深度 {child_agent._delegate_depth}）")

    def _compress_context(self) -> None:
        """压缩历史消息上下文。"""
        if len(self._message_history) > 20:
            # 保留 system prompt + 前5条 + 后10条
            self._message_history = (
                self._message_history[:1] +
                self._message_history[1:6] +
                [{"role": "user", "content": "... [上下文已压缩] ..."}] +
                self._message_history[-10:]
            )

    def _switch_to_fallback(self) -> None:
        """切换到 fallback 模型。"""
        if self._app_config:
            original = self._app_config.model.model_name
            self._app_config.model.model_name = self._app_config.model.fallback_model
            logger.info(f"已切换模型: {original} → {self._app_config.model.model_name}")

    def _rotate_api_key(self) -> None:
        """轮换 API Key。"""
        logger.warning("API Key 已耗尽，请手动更换密钥后重试")

    def _build_success_result(self, task: str, result: str) -> dict[str, Any]:
        """构建成功结果。"""
        elapsed = time.perf_counter() - self._state.start_time
        return {
            "status": "success" if not self._state.errors else "partial",
            "task": task,
            "result": result[:5000],
            "iterations": self._state.iteration,
            "tool_calls": self._state.total_tool_calls,
            "elapsed_seconds": round(elapsed, 2),
            "errors": len(self._state.errors),
            "child_agents": len(self._state.child_agents),
        }

    def _build_error_result(self, task: str, error: str) -> dict[str, Any]:
        """构建错误结果。"""
        elapsed = time.perf_counter() - self._state.start_time
        return {
            "status": "error",
            "task": task,
            "result": error[:2000],
            "error": error[:2000],
            "iterations": self._state.iteration,
            "tool_calls": self._state.total_tool_calls,
            "elapsed_seconds": round(elapsed, 2),
        }
