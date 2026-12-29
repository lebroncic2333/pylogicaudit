# PyLogicAudit (`V1.1`)

**简体中文** | [English](./README_EN.md)

[![Release](https://img.shields.io/badge/release-V1.1-0ea5e9)](./CHANGELOG.md)
[![MCP](https://img.shields.io/badge/primary%20product-MCP%20Server-0f766e)](./examples/mcp_configs/README.md)
[![Web Demo](https://img.shields.io/badge/web%20demo-online-2563eb)](http://123.56.205.14:8000/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-32%20passed-22c55e)](./tests/)
[![Coverage](https://img.shields.io/badge/coverage-78%25-16a34a)](./tests/)
[![License](https://img.shields.io/badge/license-MIT-a78bfa)](./LICENSE)

> **面向 AI 编程代理的 Python 神经-符号形式化验证 MCP 引擎（附 Web 可视化验证工作台与 CLI）**  
> *Neuro-Symbolic Python Formal Verification MCP Engine for AI Coding Agents — Zero-False-Positive Bug Hunting, Custom Contract Proving, and Refactor Equivalence Checking.*

**PyLogicAudit 的核心产品形态是标准本地 `stdio` MCP 插件（`pylogicaudit-mcp`）**：内置封装 `LibCST`、`icontract`、`CrossHair`（`z3-solver`）、`PySnooper` 与免检出 `git cat-file -p` 挖掘引擎。宿主 IDE（**Antigravity / Cursor / Claude Code / Claude Desktop / Windsurf**）中的大模型直接充当 **神经推导器（Neuro）**，本地 MCP 插件充当 **Z3 数学求解器（Symbolic）**，所有验证算力 100% 运行在开发者本机，**零额外大模型 API 费用**。

此外，项目同步提供 **Web 可视化工作台**（公网演示：[http://123.56.205.14:8000/](http://123.56.205.14:8000/)）与 **CLI 命令行工具**，作为人类审查、演示体验和 CI/CD 集成的辅助访问与验证途径；Web 端支持一键切换 **DeepSeek / OpenAI / Claude（Anthropic 兼容）/ Gemini / 通义千问 Qwen / Ollama 本地模型 / 自定义 OpenAI 兼容端点**。

---

## 一、 核心产品：标准本地 MCP 插件（`pylogicaudit-mcp`）

### 1. 一行配置接入主流 AI IDE（推荐 `uvx` 免手动配环境）

将以下配置加入 **Cursor**（`.cursor/mcp.json`）、**Claude Desktop**（`claude_desktop_config.json`）、**Antigravity** 或 **Windsurf**（更多模板见 [`examples/mcp_configs/`](./examples/mcp_configs/README.md)）：

```json
{
  "mcpServers": {
    "pylogicaudit": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/lebroncic2333/pylogicaudit.git",
        "pylogicaudit-mcp"
      ]
    }
  }
}
```

**Claude Code CLI 一行命令接入：**
```bash
claude mcp add pylogicaudit -- uvx --from git+https://github.com/lebroncic2333/pylogicaudit.git pylogicaudit-mcp
```

**本地已克隆仓库自检：**
```powershell
pip install -e .
pylogicaudit-mcp --check
```

### 2. 提供的 5 个 MCP 工具、2 个资源与 1 个工作流 Prompt

| 工具名 | 适用场景（Agent 自主调用时机） | 核心能力 |
| :--- | :--- | :--- |
| **`pylogicaudit_audit_code`** | Agent 刚写完一个 Python 函数或类方法 | 支持宿主 Agent 注入自拟 `preconditions` / `postconditions` 交给 Z3 证明，CPython 回放确认 0 误报，可选两轮 CEGIR 自动修复 |
| **`pylogicaudit_verify_refactor`** | Agent 重构或修改旧代码之后 | 同步执行【新版自身漏洞排查】+【新旧版本全路径 Z3 语义等价性比对】，捕获隐式逻辑漂移 |
| **`pylogicaudit_audit_file`** | 提交代码前整文件体检 | 批量验证多个函数/类方法，输出 `0–100` 健康度评分与整文件合并补丁 Diff |
| **`pylogicaudit_scan_repo_hotspots`** | Agent 接手陌生 Python 仓库 | 纯内存驱动 `git log` 与 `git cat-file -p`（无需 `git checkout`），输出高频修 Bug 与高复杂度热点分页排行 |
| **`pylogicaudit_search_peps`** | 查询 Python 规范辅助推导契约 | 秒级检索本地 SQLite 中的 749 条官方 PEP 与 73 条类型/契约映射规则 |

- **只读上下文资源（Resources）**：`pylogicaudit://status`（本地 Z3 引擎与沙箱状态）、`pylogicaudit://peps/{pep_number}`
- **工作流指令模板（Prompt）**：`pylogicaudit_verify_before_commit`（引导 Agent 自动完成“推导契约 → Z3 验算 → 反例修复 → 复验通过”闭环）

---

## 二、 系统架构流水线

```mermaid
flowchart LR
    A["AI 编程代理 / 开发者<br/>(Antigravity / Cursor / Claude / Web / CLI)"] --> B["MCP stdio 插件 / FastAPI<br/>(多模型兼容 + 云端安全沙箱)"]
    B --> C["规范与仓库挖掘<br/>(BS4 抓 PEP + git cat-file 免检出挖掘)"]
    C --> D["LibCST 语法树微创手术<br/>(类方法包装 + 多行 I/O 隔离 + 缺失依赖虚拟化)"]
    D --> E["神经-符号契约织入<br/>(Agent 自拟 / 多模型 API / 离线规则 + coverage 去幻觉)"]
    E --> F["Z3 形式化双检引擎<br/>(自身边界排雷 + 重构前后语义等价证明)"]
    F --> G["故障显微镜与可信修复<br/>(PySnooper + Graphviz/lolviz + 两轮 CEGIR 复核)"]
```

---

## 三、 其他访问与验证途径：Web 工作台与 CLI

### 方式 A：直接体验公网 Web 可视化演示站
- **在线体验地址（阿里云 ECS，默认开启安全沙箱）**：[http://123.56.205.14:8000/](http://123.56.205.14:8000/)
- 内置 Monaco 高亮编辑器、精确故障行红标、左右分栏 Split Diff、客户端 Viz.js 图表渲染、SSE 实时进度与 Markdown/HTML 报告导出。
- **Web 端多模型接口兼容**：右上角「设置」内置一键服务商预设 —— **DeepSeek**（默认）、**OpenAI**、**Claude（Anthropic OpenAI 兼容）**、**Gemini（Google OpenAI 兼容）**、**通义千问 Qwen**、**Ollama 本地模型**及**自定义 OpenAI 兼容端点**；留空 API Key 时自动使用零成本本地规则引擎。

### 方式 B：本地一键启动 Web 工作台
- **Windows**：双击 `run_local.bat`（自动创建 `pyenv`、清华镜像装依赖、启动并打开浏览器；停止双击 `stop_local.bat`）。
- **macOS / Linux**：`chmod +x run_local.sh && ./run_local.sh`

### 方式 C：Docker / 阿里云 Ubuntu ECS 部署
```bash
# 本地 Docker
docker compose up --build -d

# 阿里云 Ubuntu ECS 一键部署（自动配置 2GB Swap、Docker 与国内镜像源）
bash deploy_aliyun.sh
```

### 方式 D：CLI 命令行与 CI/CD 门禁
```powershell
python cli.py --version
python cli.py sync-peps
python cli.py scan-code examples/slugify_truncation_bug.py --repair --offline
python cli.py scan-repo . --max-commits 50 --top-k 5 --verify-top 2 --offline
python cli.py diff-check examples/safe_clamp_old.py examples/safe_clamp_ai_new.py --function safe_clamp
```

---

## 四、 真实开源仓库实测与测试验证

在 **8 个真实 GitHub 开源 Python 仓库**（`parrt/lolviz`、`rr-/docstring_parser`、`un33k/python-slugify`、`mangiucugna/json_repair`、`hukkin/tomli`、`jmespath/jmespath.py`、`python-humanize/humanize` 与本仓库自身）上完成实证评测，成功复现多处 0 误报边界缺陷与历史提交语义差异：
- **`parrt/lolviz`**：检出 `string_html("")` 触发 `IndexError: list index out of range`，接入 `DeepSeek-V4.1-Flash` 后自动推导 11 条有效契约并一次合成通过 Z3 复核的修复补丁；
- **`un33k/python-slugify`**：检出 `smart_truncate` 在空分隔符下的 `ValueError: empty separator`，并自动关联历史修复提交（Issue `#217` / `#194`）；
- **`rr-/docstring_parser`**：检出历史提交 `b81ef97` 在 `Parser.try_parse(None)` 下的参数契约差异。

运行全量单元测试与覆盖率报告：
```powershell
coverage run --source=engine,app,mcp_server -m unittest discover -s tests -v
coverage report -m
```
当前 `V1.1` 共包含 **32 项单元与端到端集成测试**（含真实 `stdio` MCP 子进程 JSON-RPC 联调），全部通过（`OK`），总体语句覆盖率 **78%**（`git_miner.py` 93%、`symbolic_runner.py` 88%、`cst_surgeon.py` 与 `sandbox.py` 87%）。

---

## 五、 项目目录结构

```text
pylogicaudit/
├── mcp_server/                   # [核心主产品] 标准本地 stdio MCP 软件包 (`pylogicaudit-mcp`)
│   ├── __init__.py
│   ├── __main__.py               # 支持 `python -m mcp_server` 直接启动
│   └── server.py                 # 5 个形式化验证工具 + 2 个资源 + 工作流 Prompt
├── engine/                       # 核心分析与形式化验证引擎
│   ├── pep_crawler.py            # PEP 官方规范爬虫 (BS4) 与 SQLite 知识库
│   ├── git_miner.py              # 免检出 Git plumbing 挖掘与热点排序
│   ├── cst_surgeon.py            # LibCST 语法树转换、类方法包装与 I/O 隔离
│   ├── contract_synth.py         # 多模型 OpenAI 兼容契约推导与 coverage 去幻觉
│   ├── symbolic_runner.py        # CrossHair (Z3) 符号执行与 0 误报回放确认
│   ├── visualizer.py             # PySnooper、Graphviz/lolviz 与两轮 CEGIR 自动修复
│   ├── report_exporter.py        # Markdown / HTML 独立报告导出器
│   └── sandbox.py                # AST 安全沙箱、环境变量脱敏、SSRF 防护与并发限流
├── app/                          # [辅助验证途径] FastAPI Web 可视化工作台
│   ├── main.py
│   └── static/index.html         # 浅/深双主题、多模型服务商预设、Monaco + Split Diff
├── examples/                     # 8 个可复现漏洞样例 + `mcp_configs/` 主流 IDE 配置模板
├── benchmarks/                   # 多仓库实证评估与图表生成脚本
├── tests/                        # 32 项单元与集成测试套件
├── cli.py                        # CLI 命令行工具入口
├── pyproject.toml                # 注册 `pylogicaudit-mcp` 与 `pylogicaudit` 控制台命令
├── Dockerfile / docker-compose.yml / deploy_aliyun.sh
├── run_local.bat / run_local.sh / stop_local.bat
├── README.md / README_EN.md / CHANGELOG.md / SECURITY.md / LICENSE
```

---

## 六、 开源许可

本项目采用 [MIT License](./LICENSE) 开源协议发布。
