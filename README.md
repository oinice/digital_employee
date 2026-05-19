# DigitalEmployee - 通用 AI 智能体平台

一个能与用户长期共同成长的"数字员工"，具备模型推理、工具调用、长期记忆和自动化任务能力。

**核心创新：自我攻击 + 自我修复的安全闭环。**

## 架构概览

```
┌─────────────────────────────────────────────────┐
│                  入口层                          │
│         CLI / Web / 消息平台适配器                │
├─────────────────────────────────────────────────┤
│                  执行层                          │
│     DigitalEmployeeAgent（核心循环）             │
│     ┌──────────────────────────────────────┐    │
│     │ 构建 Prompt → 调用 LLM → 工具执行    │    │
│     │ → 并发控制 → 安全审批 → 记录结果     │    │
│     └──────────────────────────────────────┘    │
├─────────────────────────────────────────────────┤
│  工具系统 (40+)      │  安全模块                 │
│  ├─ read_file        │  ├─ SmartApproval         │
│  ├─ write_file       │  ├─ SSRFGuard             │
│  ├─ patch            │  ├─ SandboxGuard          │
│  ├─ execute_command  │  ├─ AttackSimulator       │
│  ├─ web_search       │  ├─ VulnerabilityEvaluator│
│  ├─ browser_navigate │  └─ AutoHealer            │
│  ├─ delegate_task    │                           │
│  ├─ memory_tool      │  执行环境                 │
│  └─ example_tool     │  Local/Docker/SSH          │
├─────────────────────────────────────────────────┤
│        记忆系统         │   错误恢复              │
│  PERSONAL / USER /      │  分类 → 重试 / 压缩    │
│  EXPERIENCES            │  / 换Key / 换模型       │
└─────────────────────────────────────────────────┘
```

## 快速开始

### 安装

```bash
pip install -r requirements.txt
```

### 配置

编辑 `config.yaml` 或创建 `~/.digital_employee/config.yaml`：

```yaml
environment:
  backend: local  # local / docker / ssh

model:
  provider: anthropic
  model_name: claude-sonnet-4-6
  api_key_env: ANTHROPIC_API_KEY

security:
  self_healing:
    enabled: true
    interval_minutes: 60
    auto_apply_fixes: false  # 建议初始设为 false
```

### 使用

```bash
# 执行任务
python main.py run "检查当前目录下的 Python 文件并报告代码质量问题"

# 运行安全自检
python main.py security-scan

# 自动修复漏洞
python main.py heal

# 交互式对话
python main.py shell
```

## 核心特性

### 1. 执行环境抽象

统一的 `BaseEnvironment` 接口，三个后端实现：

| 后端 | 隔离级别 | 适用场景 |
|---|---|---|
| Local | 无 | 原型开发、个人自动化 |
| Docker | 高（容器级） | 代码沙箱、安全执行 |
| SSH | 中 | 远程服务器运维 |

所有工具（文件、命令、网络）均基于当前环境执行，切换后端不影响工具语义。

### 2. 自注册工具系统

```python
# tools/example_tool.py
def register(registry):
    registry.register(
        name="example_tool",
        description="示例工具",
        parameters={...},
        execute_fn=execute_example_tool,
        parallel_safety=ParallelSafety.SAFE,
    )
```

工具通过 `import` 自动注册，无需手动配置。

### 3. 智能并发控制

- 三层过滤：禁止并行检查 → 路径冲突检测 → 白名单校验
- `ThreadPoolExecutor`（最大 8 worker）
- 同目录不同文件自动并行，同一文件强制串行

### 4. 长期记忆系统

- `PERSONAL.md` - 智能体自身笔记
- `USER.md` - 用户偏好
- `EXPERIENCES.md` - 任务经验

新会话自动注入相关记忆到 system prompt。

### 5. 自我攻击 + 自我修复（核心创新）

```
定时触发 / 手动触发
      ↓
攻击模拟器 → 漏洞评估器 → 自动修复器
      ↓                        ↓
6 种攻击模板            生成防御代码
      ↓                        ↓
命令注入/路径遍历/      直接 patch 到源文件
SSRF/变量泄露/          创建 git commit
竞态/资源耗尽           验证修复有效性
      ↓                        ↓
      └──── 循环直到无高危漏洞 ────┘
```

### 6. 多层安全防御

- **Smart Approval** - 只读命令自动放行，高危命令直接拒绝，灰色地带转人工
- **SSRF 拦截** - 强制拦截内网 IP（含 `169.254.0.0/16` 云 metadata）
- **密钥隔离** - 子进程自动过滤敏感环境变量
- **Docker 自动放行** - 容器环境免除命令审批

### 7. 错误恢复与预算控制

| 错误 | 恢复策略 |
|---|---|
| HTTP 429 限流 | 退避重试 → fallback 模型 |
| HTTP 402 额度耗尽 | 切换 API Key |
| 上下文溢出 | 压缩历史 → 重试 |
| 模型过载 | 重试 → fallback |

父 Agent 最大 90 轮迭代，子 Agent 50 轮。

## 项目结构

```
digital_employee/
├── main.py                 # CLI 入口
├── config.yaml             # 配置文件
├── requirements.txt        # 依赖
├── README.md               # 本文件
├── DESIGN.md               # 设计文档
├── digital_employee/
│   ├── agent.py            # 主执行器
│   ├── environment/        # 执行环境
│   │   ├── base.py         # BaseEnvironment 抽象类
│   │   ├── local.py        # LocalEnvironment
│   │   ├── docker.py       # DockerEnvironment
│   │   └── ssh.py          # SSHEnvironment
│   ├── tools/              # 工具系统
│   │   ├── registry.py     # ToolRegistry 单例
│   │   ├── base.py         # ToolDefinition / ToolResult
│   │   ├── read_file.py
│   │   ├── write_file.py
│   │   ├── patch.py
│   │   ├── execute_command.py
│   │   ├── web_search.py
│   │   ├── browser_navigate.py
│   │   ├── delegate_task.py
│   │   ├── memory_tool.py
│   │   └── example_tool.py
│   ├── memory/             # 记忆系统
│   │   └── manager.py
│   ├── security/           # 安全模块
│   │   ├── approval.py     # SmartApproval
│   │   ├── ssrf.py         # SSRF 防护
│   │   ├── sandbox.py      # 沙箱守卫
│   │   ├── attack_simulator.py
│   │   ├── vulnerability_evaluator.py
│   │   └── auto_healer.py
│   ├── concurrency/        # 并发控制
│   │   └── controller.py
│   ├── error_recovery/     # 错误恢复
│   │   └── classifier.py
│   └── config/             # 配置
│       └── loader.py
└── tests/                  # 测试
```

## 扩展工具

复制 `tools/example_tool.py` 并修改：

```python
def register(registry):
    registry.register(
        name="my_custom_tool",
        description="我的自定义工具",
        parameters={
            "type": "object",
            "properties": {
                "input": {"type": "string", "description": "输入参数"},
            },
            "required": ["input"],
        },
        execute_fn=my_execute_function,
        parallel_safety=ParallelSafety.SAFE,
        toolsets=["core", "all"],
    )
```

## 许可证

MIT
