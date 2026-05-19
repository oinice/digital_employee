"""SandboxGuard - 子进程沙箱守卫。

职责：
1. 子进程环境变量过滤（移除 KEY/TOKEN/SECRET/PASSWORD/CREDENTIAL/AUTH/PRIVATE）
2. 命令注入防护（参数白名单）
3. 子进程参数化（禁止 shell 字符串拼接）
"""

from __future__ import annotations

import os
import re
from typing import Optional


class SandboxGuard:
    """子进程沙箱守卫。

    确保子进程执行前过滤所有敏感信息。
    """

    # 敏感环境变量关键词
    SENSITIVE_ENV_KEYWORDS = frozenset({
        "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
        "CREDENTIAL", "AUTH", "PRIVATE", "CERT", "API",
        "ACCESS", "SIGN", "ENCRYPT", "DECRYPT",
    })

    # 允许的显式变量（覆盖关键词匹配）
    ALLOWED_ENV_VARS = frozenset({
        "PYTHON_KEYRING_BACKEND",
        "NODE_EXTRA_CA_CERTS",
    })

    # 命令注入危险字符
    FORBIDDEN_CHARS_PATTERN = re.compile(r"[;&|`$(){}\[\]<>!\n\r]")

    # 危险命令片段
    DANGEROUS_COMMAND_FRAGMENTS = [
        "rm -rf /",
        "mkfs.",
        "dd if=",
        "> /dev/",
        "/dev/sd",
        "fork()",
        "fork()",
        "__import__",
        "exec(",
        "eval(",
        "compile(",
        "os.system",
        "subprocess.",
        "shutil.rmtree",
        "shutil.",
        "globals()",
        "locals()",
        "getattr(",
        "setattr(",
        "delattr(",
    ]

    def __init__(self, extra_sensitive_keywords: Optional[list[str]] = None) -> None:
        self._sensitive_keywords = set(self.SENSITIVE_ENV_KEYWORDS)
        if extra_sensitive_keywords:
            self._sensitive_keywords.update(k.upper() for k in extra_sensitive_keywords)

    # --- 环境变量过滤 ---

    def is_sensitive_env_key(self, key: str) -> bool:
        """判断环境变量名是否敏感。"""
        if key.upper() in self.ALLOWED_ENV_VARS:
            return False
        upper = key.upper()
        return any(sk in upper for sk in self._sensitive_keywords)

    def sanitize_env(self, env: dict[str, str]) -> dict[str, str]:
        """过滤环境变量，移除或遮蔽敏感值。

        Args:
            env: 原始环境变量字典

        Returns:
            过滤后的环境变量字典
        """
        sanitized: dict[str, str] = {}
        for k, v in env.items():
            if self.is_sensitive_env_key(k):
                sanitized[k] = "***REDACTED***"
            else:
                sanitized[k] = v
        return sanitized

    def build_safe_env(self, extra_env: Optional[dict[str, str]] = None) -> dict[str, str]:
        """构建安全的子进程环境变量。

        从当前进程继承环境变量，但过滤掉敏感值。

        Args:
            extra_env: 额外的环境变量

        Returns:
            安全的环境变量字典
        """
        result = self.sanitize_env(dict(os.environ))
        if extra_env:
            safe_extra = self.sanitize_env(extra_env)
            result.update(safe_extra)
        return result

    # --- 命令注入防护 ---

    def validate_command_args(self, args: list[str]) -> Optional[str]:
        """验证命令参数列表是否包含注入字符。

        Args:
            args: 命令参数列表（必须是列表，不允许字符串）

        Returns:
            错误描述，None 表示通过验证
        """
        for i, arg in enumerate(args):
            if self.FORBIDDEN_CHARS_PATTERN.search(arg):
                return f"参数 {i} 包含危险字符: '{arg}'"
        return None

    def validate_python_code(self, code: str) -> Optional[str]:
        """验证 Python 代码是否包含危险操作。

        Args:
            code: Python 源代码

        Returns:
            错误描述，None 表示通过验证
        """
        code_lower = code.lower()
        for fragment in self.DANGEROUS_COMMAND_FRAGMENTS:
            if fragment.lower() in code_lower:
                return f"代码包含危险片段: '{fragment}'"
        return None

    # --- Python 执行沙箱 ---

    ALLOWED_BUILTINS = frozenset({
        "abs", "all", "any", "ascii", "bin", "bool", "bytes",
        "chr", "complex", "dict", "dir", "divmod", "enumerate",
        "filter", "float", "format", "frozenset", "getattr",
        "hasattr", "hash", "hex", "int", "isinstance", "issubclass",
        "iter", "len", "list", "map", "max", "min", "next",
        "object", "oct", "ord", "pow", "print", "range",
        "repr", "reversed", "round", "set", "slice", "sorted",
        "str", "sum", "tuple", "type", "zip", "Exception",
        "ValueError", "TypeError", "KeyError", "IndexError",
        "StopIteration", "True", "False", "None",
    })

    def build_safe_globals(self) -> dict:
        """构建安全的 Python 执行全局命名空间。"""
        import builtins
        safe_builtins = {
            name: getattr(builtins, name)
            for name in self.ALLOWED_BUILTINS
            if hasattr(builtins, name)
        }
        safe_builtins["__import__"] = self._safe_import
        return {"__builtins__": safe_builtins}

    @staticmethod
    def _safe_import(name: str, *args, **kwargs) -> object:
        """安全导入：只允许白名单中的模块。"""
        allowed_modules = {
            "json", "math", "re", "collections", "itertools",
            "datetime", "pathlib", "typing", "dataclasses",
            "csv", "base64", "hashlib", "uuid", "random",
        }
        top_level = name.split(".", 1)[0]
        if top_level not in allowed_modules:
            raise ImportError(f"沙箱禁止导入模块: {name}")
        return __import__(name, *args, **kwargs)


# 模块级便捷函数
_global_guard = SandboxGuard()


def sanitize_env(env: dict[str, str]) -> dict[str, str]:
    """快捷函数：过滤环境变量。"""
    return _global_guard.sanitize_env(env)


def build_safe_env(extra_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """快捷函数：构建安全的子进程环境。"""
    return _global_guard.build_safe_env(extra_env)


def validate_python_code(code: str) -> Optional[str]:
    """快捷函数：验证 Python 代码安全性。"""
    return _global_guard.validate_python_code(code)
