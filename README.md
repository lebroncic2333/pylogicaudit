# PyLogicAudit (`V1.1`)

[![Release](https://img.shields.io/badge/release-V1.1-0ea5e9)](./CHANGELOG.md)
[![Live Demo](https://img.shields.io/badge/demo-online-2563eb)](http://123.56.205.14:8000/)
[![MCP](https://img.shields.io/badge/MCP-stdio%20package-0f766e)](./examples/mcp_configs/README.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-32%20passed-22c55e)](./tests/)
[![Coverage](https://img.shields.io/badge/coverage-78%25-16a34a)](./tests/)
[![License](https://img.shields.io/badge/license-MIT-a78bfa)](./LICENSE)

> **面向 Python 与 AI 工具生态的神经-符号自动化漏洞挖掘与形式化加固平台**  
> *Neuro-Symbolic Automated Vulnerability Mining & Formal Hardening Platform for Python and AI-Upgraded Codebases*  
>
> **在线体验（Live Demo）**：[http://123.56.205.14:8000/](http://123.56.205.14:8000/)（阿里云 ECS 部署，已默认开启公网安全沙箱；无需 API Key 即可直接试跑内置测试案例）

`PyLogicAudit` 将 **大模型语义契约推导（Neuro）** 与 **基于 `LibCST` + `icontract` + `CrossHair (Z3)` 的形式化符号执行（Symbolic）** 深度融合，专门解决两类工程痛点：
1. **常规 / 半成品 Python 代码的隐蔽边界崩溃与安全暗雷**：无需人工手写契约或 Mock 测试桩，自动剥离网络/文件 I/O、自动虚拟化未完成工程的缺失 `import`，用 Z3 数学求解器算出触发除零、空值越界、路径穿越或命令注入的真实输入（**CPython 实机复核，0 误报**）。
2. **AI 修复 / 重构升级代码的“隐式逻辑漂移”双检**：针对经过 AI 修改的代码或 GitHub 历史更新提交，同步执行 **【新版自身漏洞排查】+【修改前后全路径等价性比对】**，并直接生成经 Z3 二次验证的可替换改写代码。

---

## 一、 系统架构流水线

```mermaid
flowchart LR
    A["Step 1: 统一输入自动识别<br/>(.py 代码片段 / 半成品 / GitHub 仓库)"] --> B["规范与仓库挖掘<br/>(BS4 抓 PEP 规范 + git cat-file 免检出挖掘)"]
    B --> C["LibCST 语法树微创手术<br/>(Class 方法包装 + 多行 I/O 隔离 + 缺失依赖虚拟化)"]
    C --> D["神经-符号契约织入<br/>(DeepSeek-V4.1-Flash / 本地规则 + coverage 去幻觉)"]
    D --> E["Step 2 & 3: Z3 形式化双检引擎<br/>(自身边界排雷 + AI 升级前后语义差异比对)"]
    E --> F["故障显微镜与可信改写<br/>(PySnooper + Graphviz/lolviz + 两轮 CEGIR 验证改写)"]
```

---

## 二、 核心特性（`V1.1`）

- **标准本地 MCP 插件包（`pylogicaudit-mcp`）**：
  - 将 `LibCST` + `icontract` + `CrossHair (z3-solver)` 完整封装为标准本地 `stdio` MCP 服务，支持通过 `uvx` 或 `pip install -e .` 一键接入 **Cursor、Claude Code、Claude Desktop、Antigravity、Windsurf**；
  - 宿主 IDE 中的 Agent 直接充当“神经推导器（Neuro）”，可向 `pylogicaudit_audit_code` 动态注入自拟前置/后置契约交由本地 Z3 数学证明，**0 API 成本、算力 100% 运行在开发者本机**，实现“写代码 → Z3 反例验算 → 自动自愈复验”闭环。

- **现代化交互式 Web 安全工作台**：
  - 定制矢量盾牌徽标、**浅色 / 深色双主题**、左栏固定控制台与**本次运行历史**、支持**拖拽上传 `.py` 文件**与 **`Ctrl+Enter` 快捷键**；
  - 内置 **Monaco 语法高亮编辑器**、精确故障行红标、左右分栏 **Split Diff 对比**与**一键替换复验**；
  - **SSE 实时流式进度条**、**单函数 / 全文件多函数健康度评分体检**、以及分组式 **「测试案例」下拉菜单**。
- **云端安全沙箱与报告导出**：
  - 子进程自动剥离 API Key / Token，AST 拦截高危系统调用与内存炸弹，Git 克隆内置 SSRF 防护与并发排队限流；
  - 支持将单函数、全文件或仓库体检结果一键导出为 **Markdown (`.md`)** 或可打印 **HTML (`.html`)** 独立报告。
- **免切换分支 Git 底层对象挖掘**：通过 `subprocess.run` 直接驱动 `git log --all --oneline --no-abbrev-commit` 与 `git cat-file -p`，纯内存解析 `Commit → Tree → Blob` DAG，秒级定位高频修改与历史修 Bug 热点函数。
- **高兼容代码手术刀（`AST` + `LibCST`）**：
  - 支持普通顶层函数与面向对象 `Class` 方法（实例方法、`@staticmethod`、`@classmethod`）；
  - 自动隔离多行 `requests` / `httpx` / `open` / `subprocess.run` 外部副作用；
  - 自动虚拟化半成品文件中尚未编写的第三方或内部模块依赖。
- **双模驱动（支持零密钥离线运行）**：默认对接 OpenAI 兼容的 `DeepSeek-V4.1-Flash-1214`（内置 SQLite AST 哈希缓存避免重复计费）；未配置 API Key 时自动无缝切换至本地 AST 语义与安全规则引擎。

---

## 三、 完整项目目录结构

```text
pylogicaudit/
├── app/
│   ├── __init__.py               # Web 服务包版本标识 (V1.1)
│   ├── main.py                   # FastAPI 后端接口 (含 SSE 流式、批量扫描、报告导出)
│   └── static/
│       └── index.html            # 交互式浅/深双主题工作台 (Monaco + Split Diff + Viz.js)
├── mcp_server/
│   ├── __init__.py               # 标准本地 MCP 软件包导出入口
│   ├── __main__.py               # 支持 `python -m mcp_server` 直接启动
│   └── server.py                 # 5 个形式化验证 MCP 工具 + 2 个资源 + 工作流 Prompt
├── engine/
│   ├── __init__.py               # 核心引擎版本标识 (V1.1)
│   ├── sandbox.py                # 云端安全沙箱、环境变量脱敏、SSRF 防护与并发限流
│   ├── report_exporter.py        # Markdown (.md) 与独立 HTML (.html) 报告导出器
│   ├── pep_crawler.py            # Python 官方 PEP 规范爬虫 (BS4) 与 SQLite 知识库
│   ├── git_miner.py              # 免检出 Git 底层对象挖掘与远程 GitHub 仓库浅克隆分析
│   ├── cst_surgeon.py            # LibCST 语法树转换、类方法包装、I/O 隔离与差分测试桩生成
│   ├── contract_synth.py         # DeepSeek / 离线规则契约推导与 coverage 动态去幻觉
│   ├── symbolic_runner.py        # CrossHair (Z3) 符号执行、混合边界探索与实机 0 误报回放
│   └── visualizer.py             # PySnooper 追踪、行号精确映射、Graphviz/lolviz 与 CEGIR 自动改写
├── examples/                     # 内置 8 个可复现漏洞样例 + `mcp_configs/` 主流 Agent 接入配置
├── benchmarks/
│   ├── showcase_cases.py         # 内置典型漏洞与 AI 升级逻辑漂移演示案例库
│   ├── run_empirical_study.py    # 真实开源项目实证评估与 Matplotlib 统计绘图脚本
│   └── spot_check_v3_coverage.py # 开源仓库函数/类方法兼容性抽检脚本
├── docs/
│   └── v3_spot_check.json        # 开源项目抽检实测数据记录
├── tests/                        # 28 项全链路单元与集成测试套件
│   ├── test_step2_mining.py
│   ├── test_step3_cst_surgeon.py
│   ├── test_step4_neuro_symbolic.py
│   ├── test_step5_visualizer.py
│   ├── test_step6_web_api.py
│   ├── test_step7_v3_upgrades.py
│   └── test_step8_backend_freeze.py
├── .github/
│   ├── workflows/ci.yml          # GitHub Actions 自动化测试、覆盖率门禁与仓库自检流水线
│   ├── ISSUE_TEMPLATE/           # Bug 反馈与功能建议模板
│   └── PULL_REQUEST_TEMPLATE.md  # PR 审查清单模板
├── cli.py                        # 命令行工具 (sync-peps / scan-code / scan-repo / diff-check)
├── run_local.bat                 # Windows 零配置一键建环境、装依赖并启动工作台
├── run_local.sh                  # macOS / Linux 零配置一键建环境、装依赖并启动工作台
├── stop_local.bat                # Windows 一键释放 8000 端口关闭服务脚本
├── Dockerfile                    # 容器化部署镜像构建文件 (内置 Python 3.11 + Git + Graphviz)
├── docker-compose.yml            # Docker Compose 本地/服务器一键编排配置
├── deploy_aliyun.sh              # 阿里云 Ubuntu ECS 一键部署脚本 (含 2GB Swap 与国内镜像)
├── render.yaml                   # Render 云平台部署清单 (已默认开启公网安全沙箱)
├── railway.json                  # Railway 云平台部署清单
├── pyproject.toml                # PEP 621 标准 Python 工程元数据与覆盖率配置
├── requirements.txt              # Python 依赖清单
├── .gitattributes                # 跨平台换行符规范 (.bat=CRLF / .sh=.py=LF)
├── .env.example                  # 环境变量配置模板 (DeepSeek / 云端沙箱配置)
├── VERSION                       # 当前发布版本号 (V1.1)
├── SECURITY.md                   # 安全披露策略与公网部署清单
├── CHANGELOG.md                  # 版本演进日志
├── CONTRIBUTING.md               # 开发与贡献指南
└── LICENSE                       # MIT 开源许可证
```

---

## 四、 快速启动指南

> **环境前提**：**Python 3.11+** 与 **`git`** 命令行（仓库挖掘模块所需）。DeepSeek API Key **非必需**，未配置时默认使用离线 AST 规则引擎 + Z3 求解。若处于完全断网环境，Web 界面的 Monaco 高亮编辑器与 Viz.js 矢量图会自动优雅降级为纯文本显示，核心审查能力不受影响。

### 方式 A：零配置一键启动（推荐）

- **Windows**：双击运行 **`run_local.bat`**（自动检查/创建 `pyenv` 虚拟环境、优先走清华镜像安装依赖、生成 `.env` 并自动打开浏览器访问 `http://127.0.0.1:8000`；停止时双击 **`stop_local.bat`**）。
- **macOS / Linux**：
  ```bash
  chmod +x run_local.sh && ./run_local.sh
  ```

### 方式 B：命令行手动启动（Windows / Linux / macOS）

```powershell
# 1. 创建并激活 Python 3.11+ 虚拟环境
python -m venv pyenv
# Windows PowerShell:
.\pyenv\Scripts\Activate.ps1
# Linux / macOS:
# source pyenv/bin/activate

# 2. 使用清华 PyPI 镜像安装依赖
pip install -r requirements.txt -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple

# 3. (可选) 配置 DeepSeek API Key；不配置亦可直接离线运行，或在网页右上角「API 设置」随时填入
copy .env.example .env

# 4. 启动 Web 可视化审查工作台
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 方式 C：Docker 容器化一键运行

```bash
docker compose up --build -d
# 浏览器访问 http://127.0.0.1:8000

# 阿里云 Ubuntu ECS 一键部署（自动配置 2GB Swap、Docker 与国内加速镜像）:
bash deploy_aliyun.sh
```

### 方式 D：作为标准本地 MCP 插件接入 AI 编程工具（Cursor / Claude Code / Antigravity）

本包已将 `z3-solver` 等全部形式化验证依赖封装在内，算力 100% 在本机运行（完整配置模板见 [`examples/mcp_configs/`](./examples/mcp_configs/README.md)）：

- **`uvx` 免手动建环境一键接入**（填入 `.cursor/mcp.json` 或 `claude_desktop_config.json`）：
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
- **本地虚拟环境直连接入**（在工程目录执行 `pip install -e .` 后）：
  ```powershell
  # 自检本地 MCP 工具注册与 Z3 引擎状态
  pylogicaudit-mcp --check
  ```

---

## 五、 CLI 命令行工具用法

除 Web 界面外，`cli.py` 支持在终端或 CI/CD 流水线中直接调用：

```powershell
# 查看当前版本号 (pylogicaudit V1.1)
python cli.py --version

# 1. 联网同步官方 Python PEP 类型与契约规范库至本地 SQLite
python cli.py sync-peps

# 2. 对内置测试用例执行形式化漏洞挖掘并自动合成验证修复代码
python cli.py scan-code examples/slugify_truncation_bug.py --repair --offline

# 3. 免切换分支扫描 Git 仓库历史热点函数并验证 Top 高危目标
python cli.py scan-repo . --max-commits 50 --top-k 5 --verify-top 2 --offline

# 4. 验证重构或 AI 升级前后两个文件版本的数学等价性
python cli.py diff-check examples/safe_clamp_old.py examples/safe_clamp_ai_new.py --function safe_clamp
```

---

## 六、 真实开源仓库实测发现与单元测试验证

在真实 GitHub 开源仓库上运行 `PyLogicAudit`，系统成功自动定位并复现了多处隐蔽边界缺陷（0 误报）：
- **`parrt/lolviz`**：检出 `string_html("")` / `strviz("")` 在空字符串输入下触发未捕获 `IndexError: list index out of range`，以及 `gr_1darray_html` 二维数组分支递归拼写缺陷与短字符串 `<` 破坏 Graphviz HTML 标签问题。
- **`rr-/docstring_parser`**：检出 `assign_types` 在非字典 `vartypes` 边界下触发 `AttributeError`，以及 `Parser.try_parse(None)` 空输入异常穿透。

运行全量单元测试与覆盖率报告：

```powershell
coverage run --source=engine,app,mcp_server -m unittest discover -s tests -v
coverage report -m
```

当前 `V1.1` 版本共包含 **32 项单元与端到端集成测试**（含真实 `stdio` MCP 子进程 JSON-RPC 联调），全部通过（`OK`），核心引擎、后端与 MCP 模块总体语句覆盖率达 **78%**。

---

## 七、 开源许可

本项目采用 [MIT License](./LICENSE) 开源协议发布。
