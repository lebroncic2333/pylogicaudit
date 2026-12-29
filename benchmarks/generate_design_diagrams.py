"""Generate clean high-DPI Chapter 2 Architecture & Database ER diagrams for the Word report."""

from __future__ import annotations

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "report" / "screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)


def draw_architecture() -> Path:
    fig, ax = plt.subplots(figsize=(10.5, 5.4), dpi=240)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 56)
    ax.axis("off")

    ax.text(
        50,
        53,
        "PyLogicAudit 面向 AI 编程代理的神经-符号形式化验证 MCP 引擎架构",
        ha="center",
        va="center",
        fontsize=12.5,
        fontweight="bold",
        color="#0f172a",
    )

    # Layer 1: Presentation & Interfaces
    l1 = mpatches.FancyBboxPatch((3, 41), 94, 8.5, boxstyle="round,pad=0.5,rounding_size=1.2", facecolor="#eff6ff", edgecolor="#2563eb", linewidth=1.4)
    ax.add_patch(l1)
    ax.text(6, 45.2, "交互与接入层", fontsize=10, fontweight="bold", color="#1e40af", va="center")
    for idx, (txt, is_primary) in enumerate([
        ("标准本地 MCP 主引擎\n(pylogicaudit-mcp / Agent 插件)", True),
        ("Web 可视化工作台\n(Monaco + 多模型预设 + SSE)", False),
        ("CLI 命令行 & CI 门禁\n(pylogicaudit / GitHub Actions)", False),
        ("阿里云 Docker 公网服务\n(ECS + Swap + 安全沙箱)", False),
    ]):
        bx = 19 + idx * 19.2
        b = mpatches.FancyBboxPatch(
            (bx, 42.1),
            17.8,
            6.3,
            boxstyle="round,pad=0.3,rounding_size=0.8",
            facecolor="#ecfdf5" if is_primary else "#ffffff",
            edgecolor="#0f766e" if is_primary else "#93c5fd",
            linewidth=1.5 if is_primary else 1.1,
        )
        ax.add_patch(b)
        ax.text(
            bx + 8.9,
            45.25,
            txt,
            ha="center",
            va="center",
            fontsize=8.1,
            fontweight="bold" if is_primary else "normal",
            color="#0f172a",
        )

    # Layer 2: Core Pipeline (5 stages)
    l2 = mpatches.FancyBboxPatch((3, 18.5), 94, 18.5, boxstyle="round,pad=0.5,rounding_size=1.2", facecolor="#f8fafc", edgecolor="#334155", linewidth=1.4)
    ax.add_patch(l2)
    ax.text(50, 34.8, "核心分析与形式化验证流水线 (engine/)", ha="center", va="center", fontsize=10, fontweight="bold", color="#0f172a")

    stages = [
        ("1. 规范与仓库挖掘", "pep_crawler.py (BS4)\ngit_miner.py\n(git cat-file -p 免检出)", "#dbeafe", "#1d4ed8"),
        ("2. LibCST 语法树手术", "cst_surgeon.py\n类方法包装 / 多行 I/O 隔离\n缺失依赖自动虚拟化", "#e0e7ff", "#4338ca"),
        ("3. 神经-符号契约合成", "contract_synth.py\n宿主大模型 / 多模型 API / PEP\ncoverage 动态去幻觉", "#fef3c7", "#b45309"),
        ("4. Z3 符号执行双检", "symbolic_runner.py\nCrossHair (Z3) + 边界探索\nCPython 实机复核 0 误报", "#fee2e2", "#b91c1c"),
        ("5. 显微镜与 CEGIR 修复", "visualizer.py\nPySnooper + Graphviz/lolviz\n两轮 Z3 二次验证补丁", "#dcfce7", "#15803d"),
    ]
    for i, (title, desc, bg, bd) in enumerate(stages):
        sx = 4.8 + i * 18.3
        sb = mpatches.FancyBboxPatch((sx, 20.5), 16.7, 11.8, boxstyle="round,pad=0.3,rounding_size=0.9", facecolor=bg, edgecolor=bd, linewidth=1.25)
        ax.add_patch(sb)
        ax.text(sx + 8.35, 29.8, title, ha="center", va="center", fontsize=8.6, fontweight="bold", color=bd)
        ax.text(sx + 8.35, 24.6, desc, ha="center", va="center", fontsize=7.6, color="#1e293b", linespacing=1.35)
        if i < 4:
            ax.annotate("", xy=(sx + 18.2, 26.4), xytext=(sx + 16.8, 26.4), arrowprops=dict(arrowstyle="->", lw=1.5, color="#475569"))

    # Layer 3: Sandbox & SQLite Persistence
    l3 = mpatches.FancyBboxPatch((3, 3.5), 94, 11.2, boxstyle="round,pad=0.5,rounding_size=1.2", facecolor="#f0fdf4", edgecolor="#16a34a", linewidth=1.3)
    ax.add_patch(l3)
    ax.text(6, 9.1, "安全与存储层", fontsize=10, fontweight="bold", color="#166534", va="center")

    s1 = mpatches.FancyBboxPatch((20, 4.9), 36, 8.4, boxstyle="round,pad=0.3,rounding_size=0.8", facecolor="#ffffff", edgecolor="#86efac", linewidth=1.1)
    s2 = mpatches.FancyBboxPatch((59, 4.9), 36, 8.4, boxstyle="round,pad=0.3,rounding_size=0.8", facecolor="#ffffff", edgecolor="#86efac", linewidth=1.1)
    ax.add_patch(s1)
    ax.add_patch(s2)
    ax.text(38, 9.1, "云端执行安全沙箱 (sandbox.py)\nAST 高危调用拦截 · 环境变量脱敏 · SSRF 防护 · Z3 并发限流锁", ha="center", va="center", fontsize=8.1, color="#0f172a", linespacing=1.35)
    ax.text(77, 9.1, "SQLite 本地持久化存储 (.pylogicaudit_cache/ 或 ~/.pylogicaudit/)\npep_specs 规范表 · llm_contract_cache 契约缓存表 · llm_usage_ledger 账本表", ha="center", va="center", fontsize=8.0, color="#0f172a", linespacing=1.35)

    ax.annotate("", xy=(50, 37.3), xytext=(50, 40.8), arrowprops=dict(arrowstyle="<->", lw=1.5, color="#2563eb"))
    ax.annotate("", xy=(50, 15.0), xytext=(50, 18.3), arrowprops=dict(arrowstyle="<->", lw=1.5, color="#16a34a"))

    out = SHOTS / "fig_2_1_architecture.png"
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)
    return out


def draw_db_schema() -> Path:
    fig, ax = plt.subplots(figsize=(9.5, 4.0), dpi=240)
    ax.set_xlim(0, 96)
    ax.set_ylim(0, 40)
    ax.axis("off")
    ax.text(48, 37, "SQLite 持久化数据库核心表结构设计图", ha="center", va="center", fontsize=11.5, fontweight="bold", color="#0f172a")

    tables = [
        (
            "pep_specs (官方 PEP 规范表)",
            "#dbeafe",
            "#1d4ed8",
            "PK number : INTEGER\n   title : TEXT\n   authors : TEXT\n   status_code : TEXT\n   url : TEXT\n   is_typing_or_contract : INT\n   category : TEXT\n   contract_rule : TEXT",
        ),
        (
            "llm_contract_cache (AST 契约缓存表)",
            "#fef3c7",
            "#b45309",
            "PK cache_key (AST SHA-256) : TEXT\n   model_name : TEXT\n   response_json : TEXT\n   created_at : REAL",
        ),
        (
            "llm_usage_ledger (Token 消耗账本表)",
            "#dcfce7",
            "#15803d",
            "PK id : INTEGER AUTOINCREMENT\n   task_type : TEXT\n   model_name : TEXT\n   prompt_tokens : INTEGER\n   completion_tokens : INTEGER\n   created_at : REAL",
        ),
    ]
    for idx, (head, bg, bd, cols) in enumerate(tables):
        tx = 3.5 + idx * 30.5
        box = mpatches.FancyBboxPatch((tx, 4), 28, 29, boxstyle="round,pad=0.3,rounding_size=0.9", facecolor="#ffffff", edgecolor=bd, linewidth=1.4)
        hbar = mpatches.FancyBboxPatch((tx, 27.5), 28, 5.5, boxstyle="round,pad=0.2,rounding_size=0.9", facecolor=bg, edgecolor=bd, linewidth=1.4)
        ax.add_patch(box)
        ax.add_patch(hbar)
        ax.text(tx + 14, 30.2, head, ha="center", va="center", fontsize=8.5, fontweight="bold", color=bd)
        ax.text(tx + 1.8, 15.8, cols, ha="left", va="center", fontsize=8.0, family="monospace", color="#1e293b", linespacing=1.42)

    out = SHOTS / "fig_2_2_db_schema.png"
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)
    return out


if __name__ == "__main__":
    p1 = draw_architecture()
    p2 = draw_db_schema()
    print(f"[OK] Generated {p1} and {p2}")
