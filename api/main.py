"""DigitalEmployee FastAPI REST API.

Usage:
    python main.py api --port 8000
    uvicorn api.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Ensure project root is on sys.path for module imports
PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

logger = logging.getLogger("digital_employee.api")


# --- Application state ---

class AppState:
    """Mutable application state shared across routes."""
    def __init__(self) -> None:
        self.agent: Optional[object] = None
        self.model_client: Optional[object] = None
        self.app_config: Optional[object] = None
        self.environment_type: str = "unknown"
        self.model_name: str = "unknown"


state = AppState()


# --- Lifespan ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle."""
    # Startup: load config and initialize agent
    from digital_employee.config.loader import load_config

    config_path = None
    for candidate in ["config.yaml", "config.yml"]:
        if (Path(PROJECT_ROOT) / candidate).exists():
            config_path = str(Path(PROJECT_ROOT) / candidate)
            break

    try:
        config = load_config(config_path)
        state.app_config = config
        state.environment_type = config.environment.backend
        state.model_name = f"{config.model.provider}/{config.model.model_name}"

        # Create model client
        # (lazy import to avoid circular import at module level)
        from digital_employee.config.loader import Config

        model = _create_model_client(config)
        state.model_client = model

        env = _create_environment(config)
        state.environment_type = env.env_type

        from digital_employee.agent import DigitalEmployeeAgent
        state.agent = DigitalEmployeeAgent(
            env=env,
            model_client=model,
            app_config=config,
        )

        logger.info(f"API started — env={state.environment_type}, model={state.model_name}")
    except Exception as e:
        logger.warning(f"API starting with limited functionality: {e}")
        # Agent will be None — routes return 503 for tasks

    yield

    # Shutdown
    logger.info("API shutting down")


# --- App ---

app = FastAPI(
    title="DigitalEmployee API",
    description="General-purpose AI agent platform with security auditing, monitoring, and deployment capabilities.",
    version="0.2.0",
    lifespan=lifespan,
)

# CORS — open by default for development; restrict in production
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Route mounting ---

from api.routes.health import router as health_router
from api.routes.tasks import router as tasks_router
from api.routes.audit import router as audit_router
from api.routes.heal import router as heal_router

app.include_router(health_router, prefix="/api/v1")
app.include_router(tasks_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")
app.include_router(heal_router, prefix="/api/v1")


# --- Helpers (duplicated from main.py to keep api/ self-contained) ---

_PROVIDER_PRESETS: dict[str, tuple[str, str, str]] = {
    "deepseek":     ("https://api.deepseek.com", "DEEPSEEK_API_KEY", "deepseek-chat"),
    "gemini":       ("https://generativelanguage.googleapis.com/v1beta/openai/", "GEMINI_API_KEY", "gemini-2.5-pro"),
    "groq":         ("https://api.groq.com/openai/v1", "GROQ_API_KEY", "llama-4-scout-17b-16e-instruct"),
    "together":     ("https://api.together.xyz/v1", "TOGETHER_API_KEY", "meta-llama/Llama-4-Maverick-17B-128E-Instruct"),
    "ollama":       ("http://localhost:11434/v1", "", "llama3"),
    "vllm":         ("http://localhost:8000/v1", "", ""),
    "dashscope":    ("https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY", "qwen-plus"),
    "zhipu":        ("https://open.bigmodel.cn/api/paas/v4", "ZHIPU_API_KEY", "glm-4-plus"),
    "moonshot":     ("https://api.moonshot.cn/v1", "MOONSHOT_API_KEY", "moonshot-v1-8k"),
    "baichuan":     ("https://api.baichuan-ai.com/v1", "BAICHUAN_API_KEY", "Baichuan4"),
    "minimax":      ("https://api.minimax.chat/v1", "MINIMAX_API_KEY", "abab7-chat"),
    "lingyiwanwu":  ("https://api.lingyiwanwu.com/v1", "LINGYIWANWU_API_KEY", "yi-large"),
}


def _resolve_api_key(config: object) -> str:
    import os
    if config.model.api_key:
        return config.model.api_key
    if config.model.api_key_env:
        return os.environ.get(config.model.api_key_env, "")
    return ""


def _create_model_client(config: object):
    import os
    provider = config.model.provider.lower()
    api_key = _resolve_api_key(config)

    if provider == "anthropic":
        try:
            from anthropic import Anthropic
        except ImportError:
            return _MockModelClient()
        if not api_key:
            return _MockModelClient()
        return Anthropic(api_key=api_key)

    elif provider == "openai":
        try:
            from openai import OpenAI
        except ImportError:
            return _MockModelClient()
        if not api_key:
            return _MockModelClient()
        return OpenAI(api_key=api_key)

    elif provider in _PROVIDER_PRESETS:
        try:
            from openai import OpenAI
        except ImportError:
            return _MockModelClient()
        preset_url, preset_env, preset_model = _PROVIDER_PRESETS[provider]
        base_url = config.model.base_url or preset_url
        if not config.model.model_name or config.model.model_name.startswith("claude-"):
            config.model.model_name = preset_model
        resolved_key = api_key or (os.environ.get(preset_env, "") if preset_env else "")
        if not resolved_key and preset_env:
            return _MockModelClient()
        return OpenAI(api_key=resolved_key, base_url=base_url)

    return _MockModelClient()


def _create_environment(config: object):
    backend = config.environment.backend
    if backend == "local":
        from digital_employee.environment.local import LocalEnvironment
        return LocalEnvironment()
    elif backend == "docker":
        from digital_employee.environment.docker import DockerEnvironment
        return DockerEnvironment(
            image=config.environment.docker.get("image", "python:3.12-slim"),
            container_name=config.environment.docker.get("container_name", "digital_employee_sandbox"),
            auto_remove=config.environment.docker.get("auto_remove", False),
        )
    elif backend == "ssh":
        from digital_employee.environment.ssh import SSHEnvironment
        return SSHEnvironment(
            host=config.environment.ssh.get("host", "localhost"),
            port=config.environment.ssh.get("port", 22),
            username=config.environment.ssh.get("username", "deployer"),
            key_path=config.environment.ssh.get("key_path"),
        )
    else:
        from digital_employee.environment.local import LocalEnvironment
        return LocalEnvironment()


class _MockModelClient:
    class _Messages:
        def create(self, *args, **kwargs):
            return type("MockResponse", (), {
                "content": [type("Block", (), {
                    "text": "Mock response — API key not configured.",
                    "type": "text",
                    "model_dump": lambda s: {"content": s.text, "type": "text"},
                })()],
                "stop_reason": "end_turn",
            })()

    def __init__(self):
        self.messages = self._Messages()
