"""ErrorClassifier - 错误分类器与恢复策略。

14 类错误映射到 5 种恢复动作：
- retry        - 直接重试
- compress     - 压缩上下文后重试
- rotate_key   - 切换 API Key
- fallback     - 切换到 fallback 模型
- fatal        - 致命错误，终止执行

预算控制：
- 父 Agent 最大 90 轮迭代
- 子 Agent 最大 50 轮迭代
- PTC 模式可退还预算
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


class RecoveryAction(Enum):
    """恢复动作。"""
    RETRY = auto()          # 直接重试
    COMPRESS = auto()       # 压缩上下文后重试
    ROTATE_KEY = auto()     # 切换 API Key
    FALLBACK = auto()       # 切换到 fallback 模型
    FATAL = auto()          # 致命错误，不可恢复


class ErrorCategory(Enum):
    """错误分类。"""
    # HTTP 错误
    HTTP_429_RATE_LIMIT = auto()   # 限流 → 退避重试
    HTTP_402_QUOTA = auto()        # 额度耗尽 → 切 Key
    HTTP_5XX_SERVER = auto()       # 服务端错误 → 重试
    HTTP_4XX_CLIENT = auto()       # 客户端错误 → 取决于具体码

    # 上下文错误
    CONTEXT_OVERFLOW = auto()      # 上下文超长 → 压缩
    CONTEXT_WINDOW_EXCEEDED = auto()

    # 模型错误
    MODEL_OVERLOADED = auto()      # 模型过载 → 重试/fallback
    MODEL_CONTENT_FILTER = auto()  # 内容过滤 → fatal
    MODEL_INVALID_RESPONSE = auto()  # 响应格式错误 → 重试

    # 工具错误
    TOOL_EXECUTION_ERROR = auto()  # 工具执行失败 → 取决于严重程度
    TOOL_TIMEOUT = auto()          # 工具超时 → 重试
    TOOL_NOT_FOUND = auto()        # 工具不存在 → fatal

    # 其他
    CONNECTION_ERROR = auto()      # 连接错误 → 重试
    UNKNOWN = auto()               # 未知错误


@dataclass
class ErrorInfo:
    """错误信息。"""
    category: ErrorCategory
    message: str
    http_status: Optional[int] = None
    retry_count: int = 0
    raw_exception: Optional[Exception] = None


@dataclass
class BudgetTracker:
    """迭代预算追踪器。

    父 Agent 默认 90 轮，子 Agent 默认 50 轮。
    支持 PTC 退还机制。
    """
    max_iterations: int = 90
    used: int = 0
    ptc_refunds: int = 0  # PTC 退还的轮数

    @property
    def remaining(self) -> int:
        return max(0, self.max_iterations - self.used + self.ptc_refunds)

    @property
    def is_exhausted(self) -> bool:
        return self.remaining <= 0

    def consume(self, count: int = 1) -> None:
        """消耗预算。"""
        self.used += count

    def refund(self, count: int) -> None:
        """退还预算（PTC 模式）。"""
        self.ptc_refunds += count

    def reset(self) -> None:
        self.used = 0
        self.ptc_refunds = 0


class ErrorClassifier:
    """错误分类器。

    将异常映射到 ErrorCategory，然后映射到 RecoveryAction。
    支持递增重试计数和状态追踪。
    """

    MAX_RETRIES_DEFAULT = 3
    MAX_COMPRESS_RETRIES = 2
    MAX_KEY_ROTATIONS = 3

    def __init__(self) -> None:
        self._retry_counts: dict[str, int] = {}
        self._compress_counts: dict[str, int] = {}
        self._key_rotations: int = 0

    def classify(self, error: Exception, http_status: Optional[int] = None) -> ErrorInfo:
        """将异常分类为 ErrorInfo。

        Args:
            error: 原始异常
            http_status: HTTP 状态码（如果有）

        Returns:
            ErrorInfo 包含分类结果
        """
        error_str = str(error).lower()
        error_type = type(error).__name__

        # 认证错误（401/403）— 致命，不应重试
        if http_status in (401, 403) or "401" in error_str or "403" in error_str or \
           "x-api-key" in error_str or "authentication_error" in error_str or \
           "permission" in error_str:
            return ErrorInfo(
                category=ErrorCategory.HTTP_4XX_CLIENT,
                message=str(error),
                http_status=http_status or 401,
                raw_exception=error,
            )

        # HTTP 429 - 限流
        if http_status == 429 or "rate limit" in error_str or "too many requests" in error_str:
            return ErrorInfo(
                category=ErrorCategory.HTTP_429_RATE_LIMIT,
                message=str(error),
                http_status=http_status,
                raw_exception=error,
            )

        # HTTP 402 - 额度耗尽
        if http_status == 402 or "insufficient_quota" in error_str or "billing" in error_str:
            return ErrorInfo(
                category=ErrorCategory.HTTP_402_QUOTA,
                message=str(error),
                http_status=http_status,
                raw_exception=error,
            )

        # HTTP 5XX
        if http_status and 500 <= http_status < 600:
            return ErrorInfo(
                category=ErrorCategory.HTTP_5XX_SERVER,
                message=str(error),
                http_status=http_status,
                raw_exception=error,
            )

        # HTTP 4XX (others)
        if http_status and 400 <= http_status < 500:
            return ErrorInfo(
                category=ErrorCategory.HTTP_4XX_CLIENT,
                message=str(error),
                http_status=http_status,
                raw_exception=error,
            )

        # 上下文溢出
        if "context" in error_str and ("overflow" in error_str or "exceed" in error_str or "length" in error_str):
            return ErrorInfo(
                category=ErrorCategory.CONTEXT_OVERFLOW,
                message=str(error),
                raw_exception=error,
            )

        # 模型过载
        if "overloaded" in error_str or "capacity" in error_str:
            return ErrorInfo(
                category=ErrorCategory.MODEL_OVERLOADED,
                message=str(error),
                raw_exception=error,
            )

        # 内容过滤
        if "content filter" in error_str or "safety" in error_str or "blocked" in error_str:
            return ErrorInfo(
                category=ErrorCategory.MODEL_CONTENT_FILTER,
                message=str(error),
                raw_exception=error,
            )

        # 连接错误
        if "connection" in error_str or "timeout" in error_str or "network" in error_str:
            conn = ErrorCategory.CONNECTION_ERROR
            if "timeout" in error_str:
                return ErrorInfo(category=ErrorCategory.TOOL_TIMEOUT, message=str(error), raw_exception=error)
            return ErrorInfo(category=conn, message=str(error), raw_exception=error)

        # 工具不存在
        if "unknown tool" in error_str or "tool not found" in error_str:
            return ErrorInfo(
                category=ErrorCategory.TOOL_NOT_FOUND,
                message=str(error),
                raw_exception=error,
            )

        return ErrorInfo(category=ErrorCategory.UNKNOWN, message=str(error), raw_exception=error)

    def get_recovery_action(self, error_info: ErrorInfo, context_id: str = "default") -> RecoveryAction:
        """根据错误分类返回恢复动作。

        递增重试计数并检查是否超过限制。
        """
        category = error_info.category

        if category == ErrorCategory.HTTP_429_RATE_LIMIT:
            self._retry_counts[context_id] = self._retry_counts.get(context_id, 0) + 1
            if self._retry_counts[context_id] > self.MAX_RETRIES_DEFAULT:
                return RecoveryAction.FALLBACK
            return RecoveryAction.RETRY

        elif category == ErrorCategory.HTTP_402_QUOTA:
            self._key_rotations += 1
            if self._key_rotations > self.MAX_KEY_ROTATIONS:
                return RecoveryAction.FALLBACK
            return RecoveryAction.ROTATE_KEY

        elif category in (ErrorCategory.HTTP_5XX_SERVER, ErrorCategory.MODEL_OVERLOADED):
            self._retry_counts[context_id] = self._retry_counts.get(context_id, 0) + 1
            if self._retry_counts[context_id] > self.MAX_RETRIES_DEFAULT:
                return RecoveryAction.FALLBACK
            return RecoveryAction.RETRY

        elif category in (ErrorCategory.CONTEXT_OVERFLOW, ErrorCategory.CONTEXT_WINDOW_EXCEEDED):
            self._compress_counts[context_id] = self._compress_counts.get(context_id, 0) + 1
            if self._compress_counts[context_id] > self.MAX_COMPRESS_RETRIES:
                return RecoveryAction.FATAL
            return RecoveryAction.COMPRESS

        elif category in (ErrorCategory.MODEL_CONTENT_FILTER, ErrorCategory.HTTP_4XX_CLIENT,
                          ErrorCategory.TOOL_NOT_FOUND):
            return RecoveryAction.FATAL

        elif category in (ErrorCategory.CONNECTION_ERROR, ErrorCategory.TOOL_TIMEOUT,
                          ErrorCategory.MODEL_INVALID_RESPONSE, ErrorCategory.TOOL_EXECUTION_ERROR):
            self._retry_counts[context_id] = self._retry_counts.get(context_id, 0) + 1
            if self._retry_counts[context_id] > self.MAX_RETRIES_DEFAULT:
                return RecoveryAction.FATAL
            return RecoveryAction.RETRY

        else:
            # UNKNOWN
            self._retry_counts[context_id] = self._retry_counts.get(context_id, 0) + 1
            if self._retry_counts[context_id] > 2:
                return RecoveryAction.FATAL
            return RecoveryAction.RETRY

    def reset_context(self, context_id: str) -> None:
        """重置特定上下文的计数器。"""
        self._retry_counts.pop(context_id, None)
        self._compress_counts.pop(context_id, None)
