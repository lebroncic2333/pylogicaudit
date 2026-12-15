"""
Curated Showcase Cases for VeriPy-Shield Interactive Web Workbench & CLI Demo.
Covers:
  1. Async AI Agent HTTP Tool with hidden empty-list ZeroDivisionError (LibCST I/O Auto-Mock + Z3)
  2. Open-Source URL Slugifier violating docstring hyphen postcondition on boundary truncation
  3. AI Agent File Tool vulnerable to `../` Path Traversal (PEP 593 Annotated + AI Security Contract)
  4. Differential Refactoring Audit catching subtle AI-optimization semantic drift (`lo > hi`)
"""

from __future__ import annotations

from typing import Any

SHOWCASE_CASES: list[dict[str, Any]] = [
    {
        "id": "mcp_http_aggregator",
        "title": "AI 工具 I/O 剥离 + 除零崩溃 (MCP HTTP Tool)",
        "category": "ai_tool_io",
        "function_name": "fetch_mean_score",
        "description": "典型的异步 @mcp.tool() 联网工具：LibCST 自动剥离 requests.get().json() 为符号参数 _mock_http_json，Z3 自动推演出远端返回空数组 {'scores': []} 时的除零崩溃并生成可信补丁。",
        "code": (
            "import requests\n\n"
            "@mcp.tool()\n"
            "async def fetch_mean_score(api_url: str, top_k: int = 5) -> float:\n"
            '    """Fetch remote scores from API and return average of first top_k items.\n'
            '    Requires top_k > 0.\n'
            '    """\n'
            "    payload = await requests.get(api_url).json()\n"
            '    scores = payload["scores"][:top_k]\n'
            "    return sum(scores) / len(scores)\n"
        ),
    },
    {
        "id": "slugify_truncation_bug",
        "title": "文档契约违约：截断后暴露末尾连字符 (Slugify Bug)",
        "category": "contract_violation",
        "function_name": "slugify_url",
        "description": "源自真实开源项目的经典边界逻辑 Bug：函数先 strip('-') 再按 max_length 切片，当输入 'a-b' 且 max_length=2 时返回 'a-'，直接违反注释承诺的后置条件。",
        "code": (
            "def slugify_url(text: str, max_length: int = 0) -> str:\n"
            '    """Convert string into clean URL slug.\n'
            "    Output never starts or ends with '-' and respects max_length.\n"
            '    """\n'
            '    cleaned = text.strip("-")\n'
            "    if max_length > 0:\n"
            "        cleaned = cleaned[:max_length]\n"
            "    return cleaned\n"
        ),
    },
    {
        "id": "mcp_path_traversal",
        "title": "AI Agent 文件工具路径穿越漏洞 (PEP 593 + Path Traversal)",
        "category": "ai_security",
        "function_name": "resolve_agent_artifact_path",
        "description": "利用 PEP 593 Annotated 定义参数约束的 Agent 文件路径构造函数：未过滤大模型传入的 '../' 相对路径与空字节，触发 AI 安全后置契约告警并自动合成脱敏加固补丁。",
        "code": (
            "from typing import Annotated\n\n"
            "@mcp.tool()\n"
            "def resolve_agent_artifact_path(\n"
            "    workspace_id: Annotated[str, 'min_length=1, max_length=32'],\n"
            "    rel_filepath: str,\n"
            ") -> str:\n"
            '    """Build sandboxed file path inside workspace directory."""\n'
            '    clean_ws = workspace_id.strip("/")\n'
            '    return f"/var/agent_sandbox/{clean_ws}/{rel_filepath.lstrip(\'/\')}"\n'
        ),
    },
]

DIFFERENTIAL_SHOWCASE: dict[str, str] = {
    "title": "AI 性能优化重构语义漂移审计 (safe_clamp)",
    "function_name": "safe_clamp",
    "description": "旧代码在 lo > hi 时会自动交换上下界；AI 简化重构为单行 min/max 嵌套后，在普通测试 (lo <= hi) 下完全一致，但 Z3 符号差分执行一秒揪出 lo > hi 时的返回值分歧！",
    "old_code": (
        "def safe_clamp(x: int, lo: int, hi: int) -> int:\n"
        '    """Clamp integer x into [min(lo, hi), max(lo, hi)]."""\n'
        "    if lo > hi:\n"
        "        lo, hi = hi, lo\n"
        "    return max(lo, min(hi, x))\n"
    ),
    "new_code": (
        "def safe_clamp(x: int, lo: int, hi: int) -> int:\n"
        '    """AI-simplified one-liner clamp."""\n'
        "    return min(hi, max(lo, x))\n"
    ),
}
