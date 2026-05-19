"""配置加载器 - 从 config.yaml 读取并验证配置。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml


# --- 配置数据类 ---

@dataclass
class EnvironmentConfig:
    backend: str = "local"
    docker: dict[str, Any] = field(default_factory=dict)
    ssh: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelConfig:
    provider: str = "anthropic"
    model_name: str = "claude-sonnet-4-6"
    api_key_env: str = "ANTHROPIC_API_KEY"
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    max_tokens: int = 4096
    temperature: float = 0.7
    fallback_model: str = "claude-haiku-4-5"


@dataclass
class BudgetConfig:
    max_iterations: int = 90
    child_max_iterations: int = 50
    max_tool_workers: int = 8


@dataclass
class MemoryConfig:
    base_dir: str = "~/.digital_employee/memories"
    auto_inject_limit: int = 10
    auto_save_experiences: bool = True


@dataclass
class SelfHealingConfig:
    enabled: bool = True
    interval_minutes: int = 60
    auto_apply_fixes: bool = False
    max_healing_rounds: int = 3
    git_auto_commit: bool = False
    attack_templates: list[str] = field(default_factory=lambda: [
        "command_injection", "path_traversal", "ssrf",
        "env_var_leak", "race_condition", "resource_exhaustion",
    ])


@dataclass
class StaticDefenseConfig:
    smart_approval: bool = True
    ssrf_block: bool = True
    key_isolation: bool = True
    docker_auto_approve: bool = True


@dataclass
class SecurityConfig:
    self_healing: SelfHealingConfig = field(default_factory=SelfHealingConfig)
    static_defense: StaticDefenseConfig = field(default_factory=StaticDefenseConfig)


@dataclass
class LoggingConfig:
    level: str = "INFO"
    file: str = "digital_employee.log"
    format: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


@dataclass
class Config:
    """顶层配置对象。"""
    environment: EnvironmentConfig = field(default_factory=EnvironmentConfig)
    model: ModelConfig = field(default_factory=ModelConfig)
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)


def _dict_to_dataclass(data: dict[str, Any], cls: type) -> Any:
    """递归地将字典转换为数据类实例。"""
    import dataclasses
    import typing
    # 用 get_type_hints 解析字符串注解（兼容 from __future__ import annotations）
    resolved_hints = typing.get_type_hints(cls)
    field_types = {f.name: resolved_hints.get(f.name, f.type) for f in dataclasses.fields(cls)}
    kwargs: dict[str, Any] = {}
    for key, value in data.items():
        if key in field_types:
            expected_type = field_types[key]
            if isinstance(value, dict) and dataclasses.is_dataclass(expected_type):
                kwargs[key] = _dict_to_dataclass(value, expected_type)
            else:
                kwargs[key] = value
        else:
            kwargs[key] = value
    return cls(**kwargs)


def load_config(config_path: Optional[str] = None) -> Config:
    """从 YAML 文件加载配置。

    Args:
        config_path: 配置文件路径，默认为当前目录下的 config.yaml

    Returns:
        验证后的 Config 对象

    Raises:
        FileNotFoundError: 配置文件不存在
        ValueError: 配置值不合法
    """
    if config_path is None:
        # 搜索顺序：当前目录 -> ~/.digital_employee/ -> 项目根目录
        candidates = [
            Path("config.yaml"),
            Path.home() / ".digital_employee" / "config.yaml",
            Path(__file__).resolve().parent.parent.parent / "config.yaml",
        ]
        for candidate in candidates:
            if candidate.exists():
                config_path = str(candidate)
                break
        else:
            raise FileNotFoundError(
                "无法找到 config.yaml，请在当前目录或 ~/.digital_employee/ 下创建"
            )

    with open(config_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    # 递归转换为数据类
    config = _dict_to_dataclass(raw, Config)

    # 扩展路径中的 ~
    config.memory.base_dir = os.path.expanduser(config.memory.base_dir)

    # 确保记忆目录存在
    Path(config.memory.base_dir).mkdir(parents=True, exist_ok=True)

    return config
