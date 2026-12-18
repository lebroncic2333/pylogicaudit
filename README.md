# VeriPy-Shield (`demo1.0`)

[![Release](https://img.shields.io/badge/release-demo1.0-0ea5e9)](./CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-24%20passed-22c55e)](./tests/)
[![Coverage](https://img.shields.io/badge/coverage-83%25-16a34a)](./tests/)
[![License](https://img.shields.io/badge/license-MIT-a78bfa)](./LICENSE)

> **面向 Python 与 AI 工具生态的神经-符号自动化漏洞挖掘与形式化加固平台**  
> *Neuro-Symbolic Automated Vulnerability Mining & Formal Hardening Platform for Python and AI-Upgraded Codebases*

`VeriPy-Shield` 将 **大模型语义契约推导（Neuro）** 与 **基于 `LibCST` + `icontract` + `CrossHair (Z3)` 的形式化符号执行（Symbolic）** 深度融合，专门解决两类工程痛点：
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

## 二、 核心特性（`demo1.0`）

- **三步引导式 Web 智能审查工作台**：
  1. **统一入口自动识别**：粘贴代码、上传 `.py` 文件或输入 GitHub 仓库网址（如 `https://github.com/parrt/lolviz`），自动切换单文件模式或仓库挖掘模式。
  2. **AI 代码双检分流**：支持勾选是否经过 AI 修复/升级；开启后自动对比原版代码，揪出“表面不报错、实则改歪业务边界”的逻辑暗病。
  3. **三合一改写输出**：一键输出触发反例、中文根因诊断、修改方案建议、**经 Z3 复查通过的完整重写代码**，以及 AST 故障路径图（`Graphviz`）与参数内存结构图（`lolviz`）。
- **免切换分支 Git 底层对象挖掘**：通过 `subprocess.run` 直接驱动 `git log --all --oneline --no-abbrev-commit` 与 `git cat-file -p`，纯内存解析 `Commit → Tree → Blob` DAG，秒级定位高频修改与历史修 Bug 热点函数。
- **高兼容代码手术刀（`AST` + `LibCST`）**：
  - 支持普通顶层函数与面向对象 `Class` 方法（实例方法、`@staticmethod`、`@classmethod`）；
  - 自动隔离多行 `requests` / `httpx` / `open` / `subprocess.run` 外部副作用；
  - 自动虚拟化半成品文件中尚未编写的第三方或内部模块依赖。
- **双模驱动（支持零密钥离线运行）**：默认对接 OpenAI 兼容的 `DeepSeek-V4.1-Flash-1214`（内置 SQLite AST 哈希缓存避免重复计费）；未配置 API Key 时自动无缝切换至本地 AST 语义与安全规则引擎。

---

## 三、 完整项目目录结构

```text
veripy-shield/
├── app/
│   ├── __init__.py               # Web 服务包版本标识 (demo1.0)
│   ├── main.py                   # FastAPI 后端接口 (/api/audit/unified, /api/mine/repo 等)
│   └── static/
│       └── index.html            # 三步引导式可视化审查工作台 (含 Viz.js WASM 渲染)
├── engine/
│   ├── __init__.py               # 核心引擎版本标识 (demo1.0)
│   ├── pep_crawler.py            # Python 官方 PEP 规范爬虫 (BS4) 与 SQLite 知识库
│   ├── git_miner.py              # 免检出 Git 底层对象挖掘与远程 GitHub 仓库浅克隆分析
│   ├── cst_surgeon.py            # LibCST 语法树转换、类方法包装、I/O 隔离与差分测试桩生成
│   ├── contract_synth.py         # DeepSeek / 离线规则契约推导与 coverage 动态去幻觉
│   ├── symbolic_runner.py        # CrossHair (Z3) 符号执行、混合边界探索与实机 0 误报回放
│   └── visualizer.py             # PySnooper 追踪、Graphviz/lolviz 绘图与两轮 CEGIR 自动改写
├── benchmarks/
│   ├── showcase_cases.py         # 内置典型漏洞与 AI 升级逻辑漂移演示案例库
│   ├── run_empirical_study.py    # 真实开源项目实证评估与 Matplotlib 统计绘图脚本
│   └── spot_check_v3_coverage.py # 开源仓库函数/类方法兼容性抽检脚本
├── docs/
│   └── v3_spot_check.json        # 开源项目抽检实测数据记录
├── tests/                        # 24 项全链路单元与集成测试套件 (总覆盖率 83%)
│   ├── test_step2_mining.py
│   ├── test_step3_cst_surgeon.py
│   ├── test_step4_neuro_symbolic.py
│   ├── test_step5_visualizer.py
│   ├── test_step6_web_api.py
│   └── test_step7_v3_upgrades.py
├── .github/workflows/ci.yml      # GitHub Actions 自动化测试、覆盖率门禁与仓库自检流水线
├── cli.py                        # 命令行工具 (sync-peps / scan-code / scan-repo / diff-check)
├── run_local.bat                 # Windows 一键环境自检与 Web 工作台启动脚本
├── stop_local.bat                # Windows 一键释放 8000 端口关闭服务脚本
├── Dockerfile                    # 容器化部署镜像构建文件 (内置 Python 3.11 + Git + Graphviz)
├── docker-compose.yml            # Docker Compose 本地/服务器一键编排配置
├── render.yaml                   # Render 云平台部署清单
├── railway.json                  # Railway 云平台部署清单
├── pyproject.toml                # PEP 621 标准 Python 工程元数据与覆盖率配置
├── requirements.txt              # Python 依赖清单
├── .env.example                  # 环境变量配置模板 (DeepSeek / OpenAI 兼容接口)
├── VERSION                       # 当前发布版本号 (demo1.0)
├── CHANGELOG.md                  # 版本演进日志
├── CONTRIBUTING.md               # 开发与贡献指南
└── LICENSE                       # MIT 开源许可证
```

---

## 四、 快速启动指南

### 方式 A：Windows 一键启动（最简推荐）

1. 双击运行 **`run_local.bat`**（自动创建 `pyenv` 虚拟环境、通过清华镜像安装依赖并自动打开浏览器访问 `http://127.0.0.1:8000`）。
2. 使用完毕后，双击运行 **`stop_local.bat`** 即可干净关闭后台服务进程。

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
```

---

## 五、 CLI 命令行工具用法

除 Web 界面外，`cli.py` 支持在终端或 CI/CD 流水线中直接调用：

```powershell
# 查看当前版本号 (veripy-shield demo1.0)
python cli.py --version

# 1. 联网同步官方 Python PEP 类型与契约规范库至本地 SQLite
python cli.py sync-peps

# 2. 对单个 Python 文件执行形式化漏洞挖掘并自动合成验证修复代码
python cli.py scan-code benchmarks/showcase_cases.py --repair --offline

# 3. 免切换分支扫描 Git 仓库历史热点函数并验证 Top 高危目标
python cli.py scan-repo . --max-commits 50 --top-k 5 --verify-top 2 --offline

# 4. 验证重构或 AI 升级前后两个文件版本的数学等价性
python cli.py diff-check old_ver.py new_ver.py --function safe_clamp
```

---

## 六、 真实开源仓库实测发现与单元测试验证

在真实 GitHub 开源仓库上运行 `VeriPy-Shield`，系统成功自动定位并复现了多处隐蔽边界缺陷（0 误报）：
- **`parrt/lolviz`**：检出 `string_html("")` / `strviz("")` 在空字符串输入下触发未捕获 `IndexError: list index out of range`，以及 `gr_1darray_html` 二维数组分支递归拼写缺陷与短字符串 `<` 破坏 Graphviz HTML 标签问题。
- **`rr-/docstring_parser`**：检出 `assign_types` 在非字典 `vartypes` 边界下触发 `AttributeError`，以及 `Parser.try_parse(None)` 空输入异常穿透。

运行全量单元测试与覆盖率报告：

```powershell
coverage run --source=engine,app -m unittest discover -s tests -v
coverage report -m
```

当前 `demo1.0` 版本共包含 **24 项单元与端到端集成测试**，全部通过（`OK`），核心引擎与后端总体语句覆盖率达 **83%**。

---

## 七、 开源许可

本项目采用 [MIT License](./LICENSE) 开源协议发布。
