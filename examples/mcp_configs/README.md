# PyLogicAudit 本地 MCP 插件接入指南

`PyLogicAudit` 已将 `LibCST`、`icontract`、`CrossHair`（**内置封装 `z3-solver` 数学求解器**）、`PySnooper` 与 `git cat-file` 打包为标准本地 **`stdio` MCP 软件包（`pylogicaudit-mcp`）**。

所有形式化验证算力 **100% 在本机运行**，代码无需上传外网，且**无需配置任何大模型 API Key**（宿主 IDE 中的 Agent 即充当“神经推导器 Neuro”，本插件充当“Z3 符号证明器 Symbolic”）。

---

## 方式一：`uvx` 零手动配环境一键拉起（推荐分享给他人）

只要电脑装有 [`uv`](https://docs.astral.sh/uv/)，无需手动 `git clone` 或手动安装 `z3-solver`，`uvx` 会在后台隔离环境中自动拉取并封装全部依赖。

### 1. Cursor / Claude Desktop / Antigravity / Windsurf
将 [`uvx_mcp.json`](./uvx_mcp.json) 的内容合并进对应客户端的 MCP 配置文件：

- **Cursor**：项目根目录 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`
- **Claude Desktop (Windows)**：`%APPDATA%\Claude\claude_desktop_config.json`
- **Claude Desktop (macOS)**：`~/Library/Application Support/Claude/claude_desktop_config.json`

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

### 2. Claude Code CLI 一行命令添加
```bash
claude mcp add pylogicaudit -- uvx --from git+https://github.com/lebroncic2333/pylogicaudit.git pylogicaudit-mcp
```

---

## 方式二：使用本地已克隆工程虚拟环境（零首次拉取等待，适合本机日常开发）

如果你已经克隆了本仓库并运行过 `run_local.bat` / `pip install -e .`：

1. 先在终端自检确认 5 个 MCP 工具就绪：
   ```powershell
   .\pyenv\Scripts\pylogicaudit-mcp.exe --check
   ```
2. 在客户端配置文件中填入你的虚拟环境 Python 路径（参考 [`local_venv_mcp.json`](./local_venv_mcp.json)，将路径替换为你本机的实际绝对路径）：
   ```json
   {
     "mcpServers": {
       "pylogicaudit": {
         "command": "D:/AgentGuard/veripy-shield/pyenv/Scripts/python.exe",
         "args": ["-m", "mcp_server"]
       }
     }
   }
   ```

---

## 提供的 MCP 能力清单

### 5 个核心验证工具（Tools）
1. **`pylogicaudit_audit_code`**：验证单个 Python 函数或 `Class.method` 的除零、越界、空值、路径穿越漏洞；支持宿主 Agent 通过 `preconditions` / `postconditions` 直接向 Z3 注入待证契约，并支持 `auto_repair=True` 两轮 CEGIR 自动合成验证补丁。
2. **`pylogicaudit_verify_refactor`**：针对 AI 修改或重构后的函数，同步执行 **【新版自身漏洞排查】+【修改前后全路径 Z3 语义等价性比对】**。
3. **`pylogicaudit_audit_file`**：对整个 `.py` 模块执行多函数批量体检，输出 `0–100` 健康分与整文件合并补丁。
4. **`pylogicaudit_scan_repo_hotspots`**：免 `git checkout` 纯内存扫描 Git 历史，挖掘高频修 Bug 与高复杂度热点函数排行榜。
5. **`pylogicaudit_search_peps`**：检索本地 SQLite 中的 Python 官方 PEP 类型与形式化契约规范。

### 2 个上下文资源（Resources）与 1 个工作流模板（Prompt）
- `pylogicaudit://status`：查看本地 Z3 引擎、SQLite PEP 缓存与并发沙箱状态
- `pylogicaudit://peps/{pep_number}`：按编号查看 PEP 契约映射规则（如 `pylogicaudit://peps/484`）
- Prompt `pylogicaudit_verify_before_commit`：引导 Agent 在提交代码前自动完成“推导契约 → Z3 验算 → 反例自愈复验”闭环
