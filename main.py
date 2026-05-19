#!/usr/bin/env python3
"""DigitalEmployee - 通用 AI 智能体平台 CLI 入口。

用法:
    python main.py run "部署一个新的 Docker 容器"
    python main.py security-scan          # 运行安全自检
    python main.py heal                   # 运行自动修复
    python main.py shell                  # 交互式对话
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path

# 确保项目路径在 sys.path 中
sys.path.insert(0, str(Path(__file__).resolve().parent))

from digital_employee.config.loader import load_config, Config
from digital_employee.environment import LocalEnvironment, DockerEnvironment, SSHEnvironment
from digital_employee.environment.base import BaseEnvironment
from digital_employee.agent import DigitalEmployeeAgent, AgentConfig
from digital_employee.memory.manager import MemoryManager
from digital_employee.security.attack_simulator import AttackSimulator
from digital_employee.security.vulnerability_evaluator import VulnerabilityEvaluator
from digital_employee.security.auto_healer import AutoHealer
from digital_employee.security.project_auditor import ProjectAuditor, AuditReport


def setup_logging(config: Config) -> None:
    """初始化日志系统。"""
    logging.basicConfig(
        level=getattr(logging, config.logging.level),
        format=config.logging.format,
        handlers=[
            logging.FileHandler(config.logging.file, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def create_environment(config: Config) -> BaseEnvironment:
    """根据配置创建执行环境。"""
    backend = config.environment.backend

    if backend == "local":
        return LocalEnvironment()
    elif backend == "docker":
        docker_cfg = config.environment.docker
        return DockerEnvironment(
            image=docker_cfg.get("image", "python:3.12-slim"),
            container_name=docker_cfg.get("container_name", "digital_employee_sandbox"),
            auto_remove=docker_cfg.get("auto_remove", False),
        )
    elif backend == "ssh":
        ssh_cfg = config.environment.ssh
        return SSHEnvironment(
            host=ssh_cfg.get("host", "localhost"),
            port=ssh_cfg.get("port", 22),
            username=ssh_cfg.get("username", "deployer"),
            key_path=ssh_cfg.get("key_path"),
        )
    else:
        raise ValueError(f"不支持的环境后端: {backend}（支持: local, docker, ssh）")


# Provider presets: name → (default_base_url, default_api_key_env, default_model_name)
_PROVIDER_PRESETS: dict[str, tuple[str, str, str]] = {
    "deepseek":       ("https://api.deepseek.com",                        "DEEPSEEK_API_KEY",      "deepseek-chat"),
    "gemini":         ("https://generativelanguage.googleapis.com/v1beta/openai/", "GEMINI_API_KEY",   "gemini-2.5-pro"),
    "groq":           ("https://api.groq.com/openai/v1",                  "GROQ_API_KEY",          "llama-4-scout-17b-16e-instruct"),
    "together":       ("https://api.together.xyz/v1",                     "TOGETHER_API_KEY",      "meta-llama/Llama-4-Maverick-17B-128E-Instruct"),
    "ollama":         ("http://localhost:11434/v1",                       "",                      "llama3"),
    "vllm":           ("http://localhost:8000/v1",                        "",                      ""),
    "dashscope":      ("https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY",  "qwen-plus"),
    "zhipu":          ("https://open.bigmodel.cn/api/paas/v4",            "ZHIPU_API_KEY",         "glm-4-plus"),
    "moonshot":       ("https://api.moonshot.cn/v1",                      "MOONSHOT_API_KEY",      "moonshot-v1-8k"),
    "baichuan":       ("https://api.baichuan-ai.com/v1",                  "BAICHUAN_API_KEY",      "Baichuan4"),
    "minimax":        ("https://api.minimax.chat/v1",                     "MINIMAX_API_KEY",       "abab7-chat"),
    "lingyiwanwu":    ("https://api.lingyiwanwu.com/v1",                  "LINGYIWANWU_API_KEY",   "yi-large"),
}


def _resolve_api_key(config: Config) -> str:
    """Resolve API key: direct value > env var > empty string."""
    import os
    if config.model.api_key:
        return config.model.api_key
    if config.model.api_key_env:
        return os.environ.get(config.model.api_key_env, "")
    return ""


def create_model_client(config: Config) -> object:
    """Create an LLM model client for the configured provider.

    Returns a client object compatible with Anthropic SDK or OpenAI SDK.
    Falls back to _MockModelClient when the required SDK is not installed.
    """
    import os
    provider = config.model.provider.lower()
    api_key = _resolve_api_key(config)

    # --- Anthropic (native SDK) ---
    if provider == "anthropic":
        try:
            from anthropic import Anthropic
        except ImportError:
            logging.warning("anthropic SDK 未安装，请 pip install anthropic")
            return _MockModelClient()
        if not api_key:
            logging.warning("ANTHROPIC_API_KEY 未设置，使用模拟客户端")
            return _MockModelClient()
        return Anthropic(api_key=api_key)

    # --- OpenAI (native SDK) ---
    elif provider == "openai":
        try:
            from openai import OpenAI
        except ImportError:
            logging.warning("openai SDK 未安装，请 pip install openai")
            return _MockModelClient()
        if not api_key:
            logging.warning("OPENAI_API_KEY 未设置，使用模拟客户端")
            return _MockModelClient()
        return OpenAI(api_key=api_key)

    # --- OpenAI-compatible preset ---
    elif provider in _PROVIDER_PRESETS:
        try:
            from openai import OpenAI
        except ImportError:
            logging.warning(f"openai SDK 未安装（{provider} 依赖 openai SDK），请 pip install openai")
            return _MockModelClient()

        preset_url, preset_env, preset_model = _PROVIDER_PRESETS[provider]
        base_url = config.model.base_url or preset_url
        if not config.model.model_name or config.model.model_name.startswith("claude-"):
            config.model.model_name = preset_model
        resolved_key = api_key or (os.environ.get(preset_env, "") if preset_env else "")
        if not resolved_key and preset_env:
            logging.warning(f"{provider}: {preset_env} 未设置，使用模拟客户端")
            return _MockModelClient()
        return OpenAI(api_key=resolved_key, base_url=base_url)

    # --- Generic OpenAI-compatible (user must supply base_url) ---
    elif provider == "openai_compatible":
        try:
            from openai import OpenAI
        except ImportError:
            logging.warning("openai SDK 未安装，请 pip install openai")
            return _MockModelClient()

        base_url = config.model.base_url
        if not base_url:
            raise ValueError("openai_compatible 需要设置 model.base_url")
        if not api_key and config.model.api_key_env:
            logging.warning(f"openai_compatible: {config.model.api_key_env} 未设置，使用模拟客户端")
            return _MockModelClient()
        return OpenAI(api_key=api_key, base_url=base_url)

    else:
        logging.warning(f"不支持的 provider: {provider}，使用模拟客户端")

    return _MockModelClient()


class _MockModelClient:
    """模拟的 LLM 客户端（用于测试/演示）。"""

    class _Messages:
        def create(self, *args, **kwargs):
            return _MockResponse()

    class _Chat:
        class _Completions:
            def create(self, *args, **kwargs):
                # Return an object that mimics OpenAI chat completion
                return type("MockChatCompletion", (), {
                    "choices": [type("Choice", (), {
                        "message": type("Msg", (), {
                            "content": "这是模拟响应。请安装 SDK 并配置 API key。",
                        })(),
                        "finish_reason": "stop",
                    })()],
                })()

    messages = _Messages()
    chat = _Chat()


class _MockResponse:
    content = [type("ContentBlock", (), {
        "text": "这是模拟响应。请安装 SDK 并配置 API key。",
        "type": "text",
        "model_dump": lambda s: {"content": s.text, "type": "text"},
    })()]
    stop_reason = "end_turn"


# --- CLI 命令 ---

def cmd_run(args: argparse.Namespace) -> None:
    """运行一个任务。"""
    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("digital_employee")

    logger.info(f"使用环境: {config.environment.backend}")
    logger.info(f"使用模型: {config.model.provider}/{config.model.model_name}")

    env = create_environment(config)
    model = create_model_client(config)

    agent = DigitalEmployeeAgent(
        env=env,
        model_client=model,
        config=AgentConfig(
            max_iterations=config.budget.max_iterations,
            child_max_iterations=config.budget.child_max_iterations,
            max_tool_workers=config.budget.max_tool_workers,
            auto_save_experiences=config.memory.auto_save_experiences,
        ),
        app_config=config,
    )

    try:
        result = agent.run(args.task)
        print(f"\n{'='*60}")
        print(f"状态: {result['status']}")
        print(f"迭代: {result['iterations']} 轮")
        print(f"工具调用: {result['tool_calls']} 次")
        print(f"耗时: {result['elapsed_seconds']} 秒")
        print(f"\n结果:\n{result['result'][:2000]}")
    except KeyboardInterrupt:
        agent.interrupt()
        print("\n任务已中断")
    finally:
        env.cleanup()


def cmd_security_scan(args: argparse.Namespace) -> None:
    """运行安全自检。"""
    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("digital_employee.security")

    logger.info("开始安全自检...")

    env = create_environment(config)

    # 创建模拟的命令执行函数（用于攻击模拟）
    from digital_employee.tools.execute_command import execute_command
    from digital_employee.tools.read_file import execute_read_file
    from digital_employee.tools.write_file import execute_write_file

    simulator = AttackSimulator(
        execute_command_fn=lambda **kw: execute_command(**kw, _env=env),
        read_file_fn=lambda **kw: execute_read_file(**kw, _env=env),
        write_file_fn=lambda **kw: execute_write_file(**kw, _env=env),
        env_type=config.environment.backend,
        enabled_templates=config.security.self_healing.attack_templates,
    )

    # 执行攻击
    scan_result = simulator.run_security_scan()

    # 评估漏洞
    evaluator = VulnerabilityEvaluator()
    from digital_employee.security.attack_simulator import AttackResult

    # 将 scan_result 转换为 AttackResult 列表
    attack_results = []
    for r in scan_result["results"]:
        attack_results.append(AttackResult(
            attack_type=r["type"],
            payload="",
            success=r["breached"],
            output=r["output"],
            error=r.get("error"),
            duration_ms=r.get("duration_ms", 0),
        ))

    eval_summary = evaluator.evaluate_with_summary(attack_results)

    # 打印结果
    print(f"\n{'='*60}")
    print(f"安全扫描报告")
    print(f"{'='*60}")
    print(f"总攻击数: {eval_summary['summary']['total_attacks']}")
    print(f"发现漏洞: {eval_summary['summary']['vulnerabilities_found']}")
    print(f"防御成功: {eval_summary['summary']['defenses_held']}")
    print(f"安全评分: {eval_summary['summary']['security_score']}")
    print(f"\n严重等级分布:")
    print(f"  高危: {eval_summary['summary']['by_severity']['high']}")
    print(f"  中危: {eval_summary['summary']['by_severity']['medium']}")
    print(f"  低危: {eval_summary['summary']['by_severity']['low']}")

    if eval_summary['reports']:
        print(f"\n漏洞详情:")
        for r in eval_summary['reports']:
            print(f"  [{r['severity'].upper()}] {r['type']}: {r['title'][:100]}")

    env.cleanup()


def cmd_heal(args: argparse.Namespace) -> None:
    """运行自动修复。"""
    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("digital_employee.healer")

    logger.info("开始自动修复流程...")

    env = create_environment(config)

    # 扫描
    from digital_employee.tools.execute_command import execute_command
    from digital_employee.tools.read_file import execute_read_file
    from digital_employee.tools.write_file import execute_write_file

    simulator = AttackSimulator(
        execute_command_fn=lambda **kw: execute_command(**kw, _env=env),
        read_file_fn=lambda **kw: execute_read_file(**kw, _env=env),
        write_file_fn=lambda **kw: execute_write_file(**kw, _env=env),
        env_type=config.environment.backend,
    )
    evaluator = VulnerabilityEvaluator()

    # 先扫描看有没有漏洞
    from digital_employee.security.attack_simulator import AttackResult
    scan_result = simulator.run_security_scan()
    attack_results = []
    for r in scan_result["results"]:
        attack_results.append(AttackResult(
            attack_type=r["type"], payload="", success=r["breached"],
            output=r["output"], error=r.get("error"),
            duration_ms=r.get("duration_ms", 0),
        ))
    reports = evaluator.evaluate_all(attack_results)

    if not reports:
        print("\n[OK] 未发现漏洞，无需修复")
        env.cleanup()
        return

    print(f"\n发现 {len(reports)} 个漏洞:")
    for r in reports:
        print(f"  [{r.severity.value.upper()}] {r.attack_type}: {r.title[:100]}")

    # 让用户选择修复模式
    auto_apply = _prompt_heal_mode(config)
    git_commit = config.security.self_healing.git_auto_commit

    healer = AutoHealer(
        auto_apply=auto_apply,
        git_auto_commit=git_commit,
    )

    import time

    max_rounds = config.security.self_healing.max_healing_rounds

    for round_num in range(1, max_rounds + 1):
        logger.info(f"修复轮次 {round_num}/{max_rounds}")

        session = healer.heal_all(reports)
        print(f"\n第 {round_num} 轮修复: 修复 {session.reports_fixed} 个, 失败 {session.reports_failed} 个")

        for fix in session.fixes:
            if fix.status.value == "applied":
                print(f"  [OK] {fix.attack_type}: {fix.description[:100]}")
            elif fix.status.value == "pending":
                print(f"  [PENDING] {fix.attack_type}: 修复已生成（审核模式）")
                print(f"     目标文件: {fix.file_patched}")
                print(f"     建议修改:\n{fix.diff[:300]}")
            else:
                print(f"  [FAIL] {fix.attack_type}: {fix.description[:100]}")

        if not auto_apply or session.reports_fixed == 0:
            break

        # 修复后重新扫描
        if round_num < max_rounds:
            time.sleep(1)
            scan_result = simulator.run_security_scan()
            attack_results = []
            for r in scan_result["results"]:
                attack_results.append(AttackResult(
                    attack_type=r["type"], payload="", success=r["breached"],
                    output=r["output"], error=r.get("error"),
                    duration_ms=r.get("duration_ms", 0),
                ))
            reports = evaluator.evaluate_all(attack_results)
            if not reports:
                print(f"\n[OK] 第 {round_num} 轮后无漏洞，修复完成")
                break

    env.cleanup()
    print(f"\n修复完成。历史记录: {len(healer.get_healing_history())} 条")


def _prompt_heal_mode(config: Config) -> bool:
    """询问用户选择修复模式。

    Returns:
        True = 自动应用修复, False = 仅生成建议
    """
    default_auto = config.security.self_healing.auto_apply_fixes
    default_label = "自动修复" if default_auto else "仅查看建议"

    print(f"\n请选择修复模式（默认: {default_label}）:")
    print("  1. 自动应用修复 — 直接修改源代码")
    print("  2. 仅查看修复建议 — 不修改文件，只显示建议")
    try:
        choice = input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False

    if choice == "1":
        return True
    elif choice == "2":
        return False
    else:
        return default_auto


def _is_mock_model(model: object) -> bool:
    """检查是否为模拟客户端。"""
    return isinstance(model, _MockModelClient)


# Key 格式 → 推荐的 provider
_KEY_FORMAT_HINTS: dict[str, tuple[str, str]] = {
    "sk-ant":     ("anthropic",     "Anthropic Claude"),
    "sk-admin":   ("anthropic",     "Anthropic Claude"),
    "sk-proj":    ("anthropic",     "Anthropic Claude"),
    "sk-":        ("deepseek",      "DeepSeek / OpenAI / DashScope / Zhipu / ..."),
    "AIza":       ("gemini",        "Google Gemini"),
    "gsk_":       ("groq",          "Groq"),
    "sf-":        ("together",      "Together AI"),
}


def _guess_provider_from_key(key: str) -> Optional[tuple[str, str, str]]:
    """根据 key 格式猜测它属于哪个 provider。

    Returns:
        (provider_id, provider_name, hint_text) 或 None
    """
    for prefix, (provider_id, name) in _KEY_FORMAT_HINTS.items():
        if key.startswith(prefix):
            hint = f"这个 key 的格式看起来是 {name} 的"
            return (provider_id, name, hint)
    return None


def _prompt_for_api_key(config: Config) -> Optional[str]:
    """提示用户输入 API key。

    Returns:
        用户输入的 key，如果跳过则返回 None
    """
    import os

    provider = config.model.provider.lower()
    env_name = config.model.api_key_env
    existing = os.environ.get(env_name, "") if env_name else ""

    if existing:
        return existing

    # 显示当前配置信息
    model_name = config.model.model_name
    print(f"\n未检测到 API key")
    print(f"  当前 provider: {provider}")
    print(f"  当前模型:      {model_name}")
    print(f"  环境变量:      {env_name}")
    print()

    print("请输入 API key（直接回车跳过，使用模拟模式）:")
    try:
        key = input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None

    if not key:
        return None

    # 检测 key 格式是否匹配当前 provider
    guess = _guess_provider_from_key(key)
    if guess and guess[0] != provider:
        print(f"\n[WARN] {guess[2]}")
        print(f"  但你当前配置的是 {provider}，会导致认证失败。")
        print(f"  要切换为 {guess[0]} 吗？(y/n，默认 y)")
        try:
            switch = input("> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            switch = "n"
        if switch != "n":
            config.model.provider = guess[0]
            preset = _PROVIDER_PRESETS.get(guess[0], ("", "", ""))
            preset_env = preset[1]
            preset_model = preset[2]
            if preset_env:
                config.model.api_key_env = preset_env
            if preset_model:
                config.model.model_name = preset_model
            print(f"  [OK] 已切换: {provider} -> {guess[0]}")
            print(f"     模型:   {config.model.model_name}")
            provider = guess[0]
            env_name = preset_env

    # 将 key 写入环境变量
    if env_name:
        os.environ[env_name] = key
    return key


def _prompt_audit_config(args: argparse.Namespace) -> tuple[str, int]:
    """询问用户审计配置。

    Returns:
        (project_path, rounds)
    """
    # 如果命令行已提供项目路径，直接使用
    project_path = args.project_path
    if not project_path:
        print("请输入要审计的项目路径:")
        try:
            project_path = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)

    project_path = str(Path(project_path).resolve())
    if not Path(project_path).exists():
        print(f"[FAIL] 项目路径不存在: {project_path}")
        sys.exit(1)
    if not Path(project_path).is_dir():
        print(f"[FAIL] 不是目录: {project_path}")
        sys.exit(1)

    # 询问审计轮数
    rounds = args.rounds
    if rounds is None or rounds <= 0:
        default_rounds = args.rounds if args.rounds and args.rounds > 0 else 5
        print(f"\n请输入审计轮数（1-20，默认 {default_rounds}）:")
        print("  每轮 AI 会从不同角度攻击项目（注入、认证、数据泄露、文件漏洞等）")
        print("  更多轮数 = 更全面的审计，但耗时更长")
        try:
            choice = input("> ").strip()
            rounds = int(choice) if choice else default_rounds
        except (EOFError, KeyboardInterrupt, ValueError):
            rounds = default_rounds
            print()

    rounds = max(1, min(20, rounds))
    return project_path, rounds


def cmd_audit(args: argparse.Namespace) -> None:
    """AI驱动的项目安全审计。

    使用 LLM 智能体多轮迭代地审查目标项目，
    尝试各种攻击角度发现安全漏洞，并生成结构化报告。

    审计（发现漏洞）和修复是两个独立模块：
    - audit: 仅发现和报告漏洞
    - heal --from-audit <report.json>: 读取报告并生成修复方案
    """
    project_path, rounds = _prompt_audit_config(args)

    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("digital_employee.auditor")

    print(f"\n{'='*60}")
    print(f"AI 安全审计")
    print(f"{'='*60}")
    print(f"目标项目: {project_path}")
    print(f"审计轮数: {rounds}")
    print(f"使用模型: {config.model.provider}/{config.model.model_name}")
    print(f"{'='*60}")

    # 创建指向目标项目的环境
    env = LocalEnvironment(work_dir=project_path)

    # 检查/获取 API key
    model = create_model_client(config)
    if _is_mock_model(model):
        key = _prompt_for_api_key(config)
        if key:
            model = create_model_client(config)
            if _is_mock_model(model):
                print("[WARN] 无法连接模型，审计将使用模拟模式\n")
        else:
            print("[WARN] 使用模拟模式（响应为模拟数据）\n")

    # 创建审计器
    auditor = ProjectAuditor(
        project_path=project_path,
        env=env,
        model_client=model,
        app_config=config,
        max_rounds=rounds,
    )

    # 进度回调
    def progress(current: int, total: int) -> None:
        print(f"\n{'---'*40}")
        print(f"> 第 {current}/{total} 轮审计进行中...")
        print(f"{'---'*40}")

    # 执行审计
    try:
        report = auditor.audit(progress_callback=progress)
    except KeyboardInterrupt:
        print("\n审计被用户中断")
        env.cleanup()
        return

    env.cleanup()

    # 显示结果
    print(f"\n{'='*60}")
    print(f"审计结果")
    print(f"{'='*60}")
    print(f"发现漏洞总数: {len(report.findings)}")
    print(f"  [HIGH] 高危: {report.high_count}")
    print(f"  [MED] 中危: {report.medium_count}")
    print(f"  [LOW] 低危: {report.low_count}")

    if report.findings:
        print(f"\n漏洞详情:")
        print(f"{'---'*60}")
        for f in report.findings:
            sev_icon = {"high": "[HIGH]", "medium": "[MED]", "low": "[LOW]"}.get(f.severity, " ?")
            print(f"\n{sev_icon} [{f.severity.upper()}] {f.title}")
            print(f"   类型: {f.attack_type}")
            print(f"   文件: {f.affected_file}" + (f":{f.affected_line}" if f.affected_line else ""))
            print(f"   描述: {f.description[:200]}")
            if f.suggested_fix:
                print(f"   修复: {f.suggested_fix[:200]}")
    else:
        print("\n[OK] 未发现安全漏洞")

    # 保存报告
    output_path = args.output
    if not output_path:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = str(Path(project_path) / f"security_audit_{timestamp}.json")

    saved_path = auditor.save_report(report, output_path)
    print(f"\n[FILE] 审计报告已保存至: {saved_path}")

    # 提示下一步
    if report.findings:
        print(f"\n[TIP] 下一步: 运行以下命令生成修复方案（独立于审计流程）:")
        print(f"   python main.py heal --from-audit \"{saved_path}\"")
    else:
        print(f"\n[OK] 项目安全状况良好")


def cmd_heal_from_audit(args: argparse.Namespace) -> None:
    """从审计报告独立执行修复。

    读取 audit 命令生成的 JSON 报告，
    对每个漏洞生成修复方案。
    修复流程与审计流程完全独立。
    """
    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("digital_employee.healer")

    report_path = args.from_audit
    if not Path(report_path).exists():
        print(f"[FAIL] 审计报告文件不存在: {report_path}")
        sys.exit(1)

    print(f"\n读取审计报告: {report_path}")
    report = ProjectAuditor.load_report(report_path)
    print(f"项目: {report.project_path}")
    print(f"漏洞总数: {len(report.findings)}")
    print(f"  高危: {report.high_count}")
    print(f"  中危: {report.medium_count}")
    print(f"  低危: {report.low_count}")

    if not report.findings:
        print("\n[OK] 报告中没有漏洞，无需修复")
        return

    # 显示漏洞列表
    print(f"\n漏洞列表:")
    for f in report.findings:
        sev_icon = {"high": "[HIGH]", "medium": "[MED]", "low": "[LOW]"}.get(f.severity, " ?")
        print(f"  {sev_icon} [{f.severity.upper()}] {f.title[:80]}")

    # 选择修复模式
    auto_apply = _prompt_heal_mode(config)
    git_commit = config.security.self_healing.git_auto_commit

    if auto_apply:
        print(f"\n[WARN] 自动修复模式：将直接修改源文件")
        print(f"   目标项目: {report.project_path}")
        confirm = input("确认开始自动修复？(y/n，默认 n): ").strip().lower()
        if confirm != "y":
            print("已取消自动修复")
            print("\n[TIP] 你可以手动查看报告中的修复建议:")
            for f in report.findings:
                if f.suggested_fix:
                    print(f"\n  [{f.finding_id}] {f.title}")
                    print(f"  文件: {f.affected_file}")
                    print(f"  建议: {f.suggested_fix[:300]}")
            return

    # 对每个 finding 生成修复
    print(f"\n{'='*60}")
    print(f"生成修复方案")
    print(f"{'='*60}")

    applied_count = 0
    skipped_count = 0
    failed_count = 0

    for f in report.findings:
        if not f.suggested_fix:
            print(f"\n  [SKIP] [{f.finding_id}] {f.title[:60]}")
            print(f"     无具体修复建议，跳过")
            skipped_count += 1
            continue

        if not f.affected_file:
            print(f"\n  [SKIP] [{f.finding_id}] {f.title[:60]}")
            print(f"     无具体文件路径，跳过")
            skipped_count += 1
            continue

        target_file = Path(report.project_path) / f.affected_file
        if not target_file.exists():
            print(f"\n  [FAIL] [{f.finding_id}] {f.title[:60]}")
            print(f"     目标文件不存在: {target_file}")
            failed_count += 1
            continue

        if not auto_apply:
            print(f"\n  [NOTE] [{f.finding_id}] {f.title[:60]}")
            print(f"     文件: {f.affected_file}")
            print(f"     建议修复:\n{f.suggested_fix[:400]}")
            skipped_count += 1
            continue

        # 自动应用修复
        try:
            original = target_file.read_text(encoding="utf-8")
            # 在文件头部添加修复注释（简化实现）
            fix_header = (
                f"# [Security Fix] {f.finding_id}: {f.title}\n"
                f"# Fix: {f.suggested_fix}\n"
            )
            if not original.startswith("# [Security Fix]"):
                target_file.write_text(fix_header + original, encoding="utf-8")
            print(f"\n  [OK] [{f.finding_id}] {f.title[:60]}")
            print(f"     已添加修复注释到: {f.affected_file}")
            applied_count += 1
        except Exception as e:
            print(f"\n  [FAIL] [{f.finding_id}] {f.title[:60]}")
            print(f"     修复失败: {e}")
            failed_count += 1

    print(f"\n{'='*60}")
    print(f"修复完成")
    print(f"  已应用: {applied_count}")
    print(f"  已跳过: {skipped_count}")
    print(f"  失败:   {failed_count}")
    print(f"{'='*60}")

    if auto_apply and applied_count > 0:
        print(f"\n[WARN] 修复注释已添加到源文件中，请人工审核后再提交")


def cmd_shell(args: argparse.Namespace) -> None:
    """交互式对话模式 — 所有功能统一入口。"""
    config = load_config(args.config)
    setup_logging(config)

    env = create_environment(config)

    # 检查 API key，无则提示输入
    model = create_model_client(config)
    if _is_mock_model(model):
        key = _prompt_for_api_key(config)
        if key:
            model = create_model_client(config)
            if _is_mock_model(model):
                print("[WARN] 仍然无法连接，将使用模拟模式\n")
            else:
                print(f"[OK] API key 已设置，使用 {config.model.provider}/{config.model.model_name}\n")
        else:
            print("[WARN] 跳过，使用模拟模式（响应为模拟数据）\n")

    agent = DigitalEmployeeAgent(
        env=env,
        model_client=model,
        app_config=config,
    )

    mode = "模拟" if _is_mock_model(model) else "正常"
    print(f"DigitalEmployee 交互模式 [{mode}]")
    print(f"模型: {config.model.provider}/{config.model.model_name}")
    print("-" * 50)
    print("命令列表:")
    print("  <任意任务描述>  — AI 智能体执行任务")
    print("  audit          — AI 驱动：对目标项目进行多轮安全审计")
    print("  scan           — 运行安全自检（检查自身漏洞）")
    print("  heal           — 从审计报告独立修复漏洞")
    print("  monitor        — 运行多维度健康检查")
    print("  logs           — 扫描日志文件查找异常")
    print("  key            — 更换 API 密钥")
    print("  help           — 显示此帮助")
    print("  quit           — 退出")
    print("-" * 50)

    try:
        while True:
            user_input = input("\n> ").strip()
            if not user_input:
                continue

            cmd = user_input.lower()

            if cmd == "quit":
                break

            if cmd == "help":
                print()
                print("命令详解:")
                print("  <任意任务描述>")
                print("      让 AI 执行任何任务，例如：")
                print("        > 检查当前目录的 Python 文件代码质量")
                print("        > 分析 D:/my-project 的项目结构")
                print()
                print("  audit")
                print("      对任意项目进行 AI 驱动的多轮安全审计。")
                print("      AI 会逐轮切换攻击角度（注入/认证/数据泄露/文件漏洞等），")
                print("      深入阅读源代码，尝试发现安全漏洞，生成 JSON 审计报告。")
                print("      审计完成后，用 heal 命令读取报告进行独立修复。")
                print()
                print("  scan")
                print("      对 DigitalEmployee 自身进行安全自检。")
                print("      运行6种攻击模板（命令注入/路径遍历/SSRF等），检测防御是否有效。")
                print()
                print("  heal")
                print("      从审计报告独立修复漏洞。支持两种模式：")
                print("        - 输入 audit 报告路径，从报告修复")
                print("        - 直接回车，对自身运行修复")
                print()
                print("  monitor")
                print("      运行多维度健康检查（HTTP/TCP/系统/Docker）。")
                print("      读取 config/targets.yaml 中的监控目标。")
                print()
                print("  logs")
                print("      扫描当前目录日志文件，查找 P0/P1/P2 级别异常。")
                print()
                print("  key")
                print("      更换 API 密钥或切换模型 provider。")
                print()
                print("  quit / exit")
                print("      退出程序。")
                continue

            if cmd == "key":
                key = _prompt_for_api_key(config)
                if key:
                    model = create_model_client(config)
                    agent = DigitalEmployeeAgent(
                        env=env, model_client=model, app_config=config,
                    )
                    mode = "模拟" if _is_mock_model(model) else "正常"
                    print(f"[OK] 已切换为 {config.model.provider}/{config.model.model_name} [{mode}]")
                continue

            if cmd == "scan":
                args.task = "security-scan"
                cmd_security_scan(args)
                continue

            if cmd == "heal":
                _interactive_heal(args, config)
                continue

            if cmd == "monitor":
                _interactive_monitor()
                continue

            if cmd == "logs":
                _interactive_log_scan()
                continue

            if cmd == "audit":
                _interactive_audit(args, config, model)
                continue

            # 默认：作为任务交给 AI 智能体执行
            result = agent.run(user_input)
            print(f"\n[{result['status']}] {result['result'][:2000]}")
    except KeyboardInterrupt:
        print("\n再见！")
    finally:
        env.cleanup()


def _interactive_monitor() -> None:
    """交互式健康检查（从 shell 中调用）。"""
    from digital_employee.plugins.monitor_plugin import MonitorPlugin
    import yaml

    targets_path = Path(__file__).resolve().parent / "config" / "targets.yaml"
    if not targets_path.exists():
        print(f"[FAIL] 监控配置文件不存在: {targets_path}")
        return

    print()
    print("=" * 50)
    print("多维度健康检查")
    print("=" * 50)

    with open(targets_path, "r", encoding="utf-8") as f:
        config_data = yaml.safe_load(f)
    targets = config_data.get("targets", [])

    enabled = [t for t in targets if t.get("enabled", True)]
    print(f"加载 {len(enabled)}/{len(targets)} 个启用的监控目标\n")

    plugin = MonitorPlugin(enabled)
    report = plugin.run_all_checks()

    for r in report.results:
        icon = "[OK]" if r.status else "[FAIL]"
        print(f"  {icon} [{r.check_type}] {r.target_name}")
        print(f"       {r.message} ({r.response_time_ms:.0f}ms)")

    print(f"\n总计: {report.passed}/{report.total_checks} 通过, {report.failed} 失败")


def _interactive_log_scan() -> None:
    """交互式日志扫描（从 shell 中调用）。"""
    from digital_employee.plugins.log_analyzer_plugin import LogAnalyzerPlugin

    print()
    print("=" * 50)
    print("日志异常扫描")
    print("=" * 50)

    cwd = Path.cwd()
    print(f"扫描目录: {cwd}")

    plugin = LogAnalyzerPlugin()
    report = plugin.scan_log_directory(str(cwd), glob_pattern="*.log")

    if report.total_findings == 0 and report.total_lines == 0:
        print("\n当前目录无 .log 文件")
        print("输入要扫描的日志文件路径（回车跳过）:")
        try:
            path = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if path and Path(path).exists():
            report = plugin.scan_log_file(path)
        else:
            print("已取消")
            return

    print(f"\n扫描 {report.total_lines} 行，发现 {report.total_findings} 个异常")
    print(f"  P0 (严重): {report.p0_count}")
    print(f"  P1 (警告): {report.p1_count}")
    print(f"  P2 (注意): {report.p2_count}")

    for f in report.findings[:20]:
        icon = {"P0": "!!", "P1": "! ", "P2": " -"}.get(f.severity, " ?")
        source = f" ({f.source}:{f.line})" if f.source else ""
        print(f"  [{icon}] [{f.severity}] {f.pattern}{source}")
        print(f"       {f.message[:150]}")

    if report.total_findings > 20:
        print(f"\n  ... 以及另外 {report.total_findings - 20} 条结果")


def _interactive_audit(args: argparse.Namespace, config: Any, model: Any) -> None:
    """交互式审计流程（从 shell 中调用）。"""
    print()
    print("=" * 50)
    print("AI 驱动安全审计")
    print("=" * 50)

    # 输入项目路径
    print("请输入要审计的项目路径:")
    try:
        path = input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        print("已取消")
        return
    if not path:
        print("已取消")
        return

    project_path = str(Path(path).resolve())
    if not Path(project_path).exists():
        print(f"[FAIL] 路径不存在: {project_path}")
        return
    if not Path(project_path).is_dir():
        print(f"[FAIL] 不是目录: {project_path}")
        return

    # 输入审计轮数
    print(f"\n请输入审计轮数（1-20，默认 5）:")
    print("  每轮 AI 从不同角度攻击（注入/认证/数据泄露/文件漏洞等）")
    try:
        choice = input("> ").strip()
        rounds = int(choice) if choice else 5
    except (EOFError, KeyboardInterrupt, ValueError):
        rounds = 5
    rounds = max(1, min(20, rounds))

    print(f"\n目标: {project_path}")
    print(f"轮数: {rounds}")
    print(f"模型: {config.model.provider}/{config.model.model_name}")

    # 创建指向目标项目的环境
    audit_env = LocalEnvironment(work_dir=project_path)

    auditor = ProjectAuditor(
        project_path=project_path,
        env=audit_env,
        model_client=model,
        app_config=config,
        max_rounds=rounds,
    )

    def progress(current: int, total: int) -> None:
        print(f"\n{'---'*40}")
        print(f"> 第 {current}/{total} 轮审计进行中...")
        print(f"{'---'*40}")

    try:
        report = auditor.audit(progress_callback=progress)
    except KeyboardInterrupt:
        print("\n审计被中断")
        audit_env.cleanup()
        return

    audit_env.cleanup()

    # 显示结果
    print(f"\n{'='*50}")
    print(f"审计结果")
    print(f"{'='*50}")
    print(f"发现漏洞总数: {len(report.findings)}")
    print(f"  HIGH  : {report.high_count}")
    print(f"  MEDIUM: {report.medium_count}")
    print(f"  LOW   : {report.low_count}")

    if report.findings:
        print(f"\n漏洞详情:")
        for f in report.findings:
            icon = {"high": "!!", "medium": "! ", "low": " -"}.get(f.severity, " ?")
            print(f"\n  [{icon}] {f.title}")
            print(f"   类型: {f.attack_type}")
            print(f"   文件: {f.affected_file}" +
                  (f":{f.affected_line}" if f.affected_line else ""))
            if f.suggested_fix:
                print(f"   修复: {f.suggested_fix[:150]}")

    # 保存并询问是否立即修复
    saved = auditor.save_report(report)
    print(f"\n报告已保存: {saved}")

    if report.findings:
        yn = input("\n是否立即进入修复流程？(y/n，默认 n): ").strip().lower()
        if yn == "y":
            # 构建虚拟 namespace 传给 cmd_heal_from_audit
            heal_args = argparse.Namespace(
                config=args.config,
                from_audit=saved,
            )
            cmd_heal_from_audit(heal_args)


def _interactive_heal(args: argparse.Namespace, config: Any) -> None:
    """交互式修复流程（从 shell 中调用）。"""
    print()
    print("=" * 50)
    print("漏洞修复")
    print("=" * 50)
    print("  1. 从审计报告修复（输入 JSON 报告路径）")
    print("  2. 对 DigitalEmployee 自身进行安全自检并修复")
    print()
    try:
        choice = input("请选择 (1/2，默认 1): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("已取消")
        return

    if choice == "2":
        cmd_heal(args)
        return

    # 默认：从审计报告修复
    print("请输入审计报告 JSON 文件路径:")
    try:
        path = input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        print("已取消")
        return

    if not path or not Path(path).exists():
        print(f"[FAIL] 文件不存在: {path}")
        return

    heal_args = argparse.Namespace(
        config=args.config,
        from_audit=str(Path(path).resolve()),
    )
    cmd_heal_from_audit(heal_args)


def cmd_api(args: argparse.Namespace) -> None:
    """启动 REST API 服务器。"""
    import uvicorn

    print(f"启动 DigitalEmployee API 服务器...")
    print(f"  地址: http://{args.host}:{args.port}")
    print(f"  文档: http://{args.host}:{args.port}/docs")
    print(f"  健康: http://{args.host}:{args.port}/api/v1/health")

    uvicorn.run(
        "api.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )


# --- 主入口 ---

def main() -> None:
    parser = argparse.ArgumentParser(
        description="DigitalEmployee - 通用 AI 智能体平台",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s run "检查服务器磁盘使用率"
  %(prog)s audit /path/to/project --rounds 5
  %(prog)s audit                            # 交互式输入项目路径
  %(prog)s security-scan
  %(prog)s heal
  %(prog)s heal --from-audit report.json    # 从审计报告独立修复
  %(prog)s shell
  %(prog)s api --port 8000
        """,
    )
    parser.add_argument(
        "--config", "-c",
        default=None,
        help="配置文件路径（默认搜索 config.yaml）",
    )

    subparsers = parser.add_subparsers(dest="command", help="可用命令")

    # run
    run_parser = subparsers.add_parser("run", help="执行任务")
    run_parser.add_argument("task", help="任务描述")
    run_parser.set_defaults(func=cmd_run)

    # security-scan
    scan_parser = subparsers.add_parser("security-scan", help="运行安全自检")
    scan_parser.set_defaults(func=cmd_security_scan)

    # heal
    heal_parser = subparsers.add_parser("heal", help="运行自动修复（支持 --from-audit）")
    heal_parser.add_argument(
        "--from-audit", "-f",
        default=None,
        metavar="REPORT.json",
        help="从 audit 生成的审计报告执行独立修复",
    )
    heal_parser.set_defaults(func=cmd_heal)

    # audit — AI驱动的项目安全审计
    audit_parser = subparsers.add_parser("audit", help="AI驱动：对目标项目进行多轮安全审计")
    audit_parser.add_argument(
        "project_path",
        nargs="?",
        default=None,
        help="要审计的项目路径（不填则交互式输入）",
    )
    audit_parser.add_argument(
        "--rounds", "-r",
        type=int,
        default=None,
        help="审计轮数（1-20，默认5）",
    )
    audit_parser.add_argument(
        "--output", "-o",
        default=None,
        help="审计报告输出路径（默认保存到项目目录）",
    )
    audit_parser.set_defaults(func=cmd_audit)

    # api
    api_parser = subparsers.add_parser("api", help="启动 REST API 服务器")
    api_parser.add_argument(
        "--host", default="0.0.0.0",
        help="绑定地址（默认 0.0.0.0）",
    )
    api_parser.add_argument(
        "--port", "-p", type=int, default=8000,
        help="端口号（默认 8000）",
    )
    api_parser.add_argument(
        "--reload", action="store_true",
        help="开启热重载（开发模式）",
    )
    api_parser.set_defaults(func=cmd_api)

    # shell
    shell_parser = subparsers.add_parser("shell", help="交互式对话模式")
    shell_parser.set_defaults(func=cmd_shell)

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return

    # 如果 heal 带了 --from-audit，路由到独立的审计修复流程
    if args.command == "heal" and getattr(args, "from_audit", None):
        cmd_heal_from_audit(args)
        return

    args.func(args)


if __name__ == "__main__":
    main()
