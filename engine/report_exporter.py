"""
Standalone Audit Report Exporter (Markdown & Self-Contained HTML)
=================================================================
Converts PyLogicAudit unified single-function audit reports, whole-file batch
audit reports, or GitHub repository hotspot audit reports into downloadable
`.md` or standalone print/PDF-ready `.html` deliverables.
"""

from __future__ import annotations

from datetime import datetime
import html
import re
from typing import Any

from engine import __version__


def _safe_slug(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", (text or "audit").strip())
    return cleaned.strip("_")[:48] or "pylogicaudit_audit"


def _detect_report_kind(payload: dict[str, Any]) -> str:
    if "items" in payload and "health_score" in payload:
        return "batch"
    if "evolution" in payload and ("source_label" in payload or "git_dag_dot" in payload):
        return "repo"
    return "single"


def _render_single_markdown(data: dict[str, Any], title: str, ts: str) -> str:
    fn = data.get("function_name", "unknown_function")
    status = data.get("status", "unknown")
    elapsed = data.get("elapsed_seconds", 0)
    used_ai = bool(data.get("used_ai_upgrade"))
    ai_diff = data.get("ai_diff_report") or {}
    findings = data.get("findings") or []
    diff_findings = ai_diff.get("findings") or []
    orig_line = data.get("original_fault_line") or (data.get("fault_microscope") or {}).get("original_fault_line", 0)
    has_issue = bool(findings) or bool(diff_findings)

    verdict_cn = "发现缺陷 / 逻辑漂移 (实机回放 0 误报)" if has_issue else "形式化验证通过 (未发现边界崩溃或语义违约)"

    lines = [
        f"# PyLogicAudit 形式化代码审查报告 — `{fn}`",
        "",
        f"- **生成时间**：{ts}",
        f"- **引擎版本**：`PyLogicAudit {__version__}`",
        f"- **审查目标**：`{title or fn}`",
        f"- **审查模式**：{'AI 修复/升级双检模式 (自身漏洞 + 原版等价性比对)' if used_ai else '常规形式化边界与安全审查'}",
        f"- **综合结论**：**{verdict_cn}**",
        f"- **验证耗时**：`{elapsed}s`",
    ]
    if orig_line:
        lines.append(f"- **定位故障行号**：原文件第 **{orig_line}** 行")
    lines.append("")

    if used_ai:
        lines.extend(
            [
                "## 一、 AI 升级双检汇总",
                "",
                "| 检查维度 | 状态 | 说明 |",
                "| :--- | :--- | :--- |",
                f"| 新版代码自身崩溃与契约违约 | {'未通过 (发现反例)' if findings else '通过'} | 排查除零、越界、空键值、路径穿越与注释契约 |",
                f"| 相对原版代码全路径语义等价性 | {'发现隐式逻辑漂移' if diff_findings else ('100% 语义等价' if ai_diff.get('checked') else '未提供旧版代码')} | Z3 符号差分全路径比对 |",
                "",
            ]
        )

    if findings:
        f0 = findings[0]
        lines.extend(
            [
                "## 二、 零误报反例证据 (自身边界/安全缺陷)",
                "",
                f"- **异常/违约类型**：`{f0.get('exception_type')}` (`{f0.get('failure_kind')}`)",
                f"- **最小触发调用**：`{f0.get('call_expression')}`",
                f"- **实机运行结果**：`{f0.get('actual_return_or_error')}`",
                "",
            ]
        )

    if diff_findings:
        df0 = diff_findings[0]
        lines.extend(
            [
                "## 二（附）、 AI 升级语义分歧反例",
                "",
                f"- **分歧边界输入**：`{df0.get('call_expression')}`",
                "- **行为差异**：在此输入下，AI 修改后代码与原版代码的返回值或异常抛出行为不一致。",
                "",
            ]
        )

    repair = data.get("verified_repair")
    if repair:
        rechecked = repair.get("counterexample_eliminated", False)
        lines.extend(
            [
                "## 三、 根因诊断与经 Z3 验证改写方案",
                "",
                f"- **问题根因**：{repair.get('root_cause_cn', '')}",
                f"- **二次形式化复查**：{'已通过 Z3 复核，原有反例已彻底消除' if rechecked else '建议结合人工业务复核'} (轮次: `{repair.get('cegir_rounds_used', 1)}`)",
                "",
                "### 修改策略建议",
            ]
        )
        for st in repair.get("repair_strategies") or []:
            lines.append(f"- **{st.get('name')}**：{st.get('detail')}")
        lines.append("")

        if repair.get("unified_diff"):
            lines.extend(
                [
                    "### 代码修改对比 (Unified Diff)",
                    "```diff",
                    repair["unified_diff"].rstrip(),
                    "```",
                    "",
                ]
            )
        if repair.get("patched_code"):
            lines.extend(
                [
                    "### 可直接替换的完整改写代码",
                    "```python",
                    repair["patched_code"].rstrip(),
                    "```",
                    "",
                ]
            )

    if findings and findings[0].get("reproduction_unittest"):
        lines.extend(
            [
                "## 四、 最小回归单元测试脚本 (`unittest`)",
                "```python",
                findings[0]["reproduction_unittest"].rstrip(),
                "```",
                "",
            ]
        )

    return "\n".join(lines)


def _render_batch_markdown(data: dict[str, Any], title: str, ts: str) -> str:
    items = data.get("items") or []
    lines = [
        f"# PyLogicAudit 全文件多函数体检报告 — `{title or 'Python Module'}`",
        "",
        f"- **生成时间**：{ts}",
        f"- **引擎版本**：`PyLogicAudit {__version__}`",
        f"- **文件健康度得分**：**{data.get('health_score', 100)} / 100**",
        f"- **扫描函数总数**：`{data.get('total_functions', len(items))}`（通过: `{data.get('passed_count', 0)}` | 检出问题: `{data.get('issue_count', 0)}`）",
        f"- **总耗时**：`{data.get('elapsed_seconds', 0)}s`",
        "",
        "## 一、 函数级审查红绿灯总览",
        "",
        "| 序号 | 函数 / 类方法 | 起止行号 | 状态 | 故障行 | 关键发现 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for idx, it in enumerate(items, 1):
        fn = it.get("function_name", "")
        rng = f"L{it.get('function_start_line', '?')}-L{it.get('function_end_line', '?')}"
        has_bug = bool(it.get("findings")) or bool((it.get("ai_diff_report") or {}).get("findings"))
        st_label = "检出问题" if has_bug else ("静态降级" if it.get("status") == "degraded_static_only" else "通过")
        fline = f"L{it.get('original_fault_line')}" if it.get("original_fault_line") else "-"
        summary = "-"
        if it.get("findings"):
            f0 = it["findings"][0]
            summary = f"`{f0.get('exception_type')}` on `{f0.get('call_expression')}`"
        elif (it.get("ai_diff_report") or {}).get("findings"):
            df0 = it["ai_diff_report"]["findings"][0]
            summary = f"AI 逻辑漂移 on `{df0.get('call_expression')}`"
        elif it.get("degradation_note"):
            summary = it["degradation_note"]
        lines.append(f"| {idx} | `{fn}` | {rng} | **{st_label}** | {fline} | {summary} |")
    lines.append("")

    for it in items:
        has_bug = bool(it.get("findings")) or bool((it.get("ai_diff_report") or {}).get("findings"))
        if not has_bug:
            continue
        lines.append("---")
        lines.append(_render_single_markdown(it, it.get("function_name", ""), ts))

    if data.get("merged_patched_code") and data.get("issue_count", 0) > 0:
        lines.extend(
            [
                "---",
                "## 附：全文件合并修复后的完整代码",
                "```python",
                data["merged_patched_code"].rstrip(),
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def _render_repo_markdown(data: dict[str, Any], title: str, ts: str) -> str:
    evo = data.get("evolution") or {}
    label = data.get("source_label") or title or "Git Repository"
    summary = data.get("repo_health_summary") or {}
    lines = [
        f"# PyLogicAudit Git 仓库演化挖掘与形式化体检报告 — `{label}`",
        "",
        f"- **生成时间**：{ts}",
        f"- **引擎版本**：`PyLogicAudit {__version__}`",
        f"- **扫描历史提交数**：`{evo.get('total_commits_scanned', 0)}`（Bug 修复提交: `{evo.get('bugfix_commits_count', 0)}` | 重构提交: `{evo.get('refactor_commits_count', 0)}`）",
        f"- **当前 Python 文件 / 函数总数**：`{evo.get('python_files_count', 0)}` 个文件 / `{evo.get('total_functions_analyzed', 0)}` 个函数",
    ]
    if summary:
        lines.append(
            f"- **抽检高危热点健康分**：**{summary.get('health_score', 100)} / 100**（已深度形式化验证 `{summary.get('verified_count', 0)}` 个高危函数，检出 `{summary.get('buggy_count', 0)}` 个真实边界缺陷）"
        )
    lines.extend(
        [
            "",
            "## 一、 仓库高危热点函数排行榜 (基于 `git cat-file -p` 免检出挖掘)",
            "",
            "| 排名 | 函数 / 类方法 | 文件路径 | 风险热度分 | 圈复杂度 | 历史修改 / 修Bug次数 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for idx, h in enumerate(evo.get("top_hotspots") or [], 1):
        lines.append(
            f"| #{idx} | `{h.get('qualname')}` | `{h.get('file_path')}` | **{h.get('hotspot_score')}** | {h.get('cyclomatic_complexity')} | {h.get('commit_touches')} / {h.get('bugfix_touches')} |"
        )
    lines.append("")

    verified = data.get("verified_hotspots") or []
    if verified:
        lines.extend(["## 二、 Top 高危热点函数形式化验证结果", ""])
        for v in verified:
            fn = v.get("function", "")
            fp = v.get("file", "")
            rep = v.get("report") or {}
            st = rep.get("status", v.get("fallback_note", "unknown"))
            lines.append(f"### `{fp} :: {fn}` — 状态: `{st}`")
            for f in rep.get("findings") or []:
                lines.append(f"- **触发反例**：`{f.get('call_expression')}` → `{f.get('actual_return_or_error')}`")
            lines.append("")

    return "\n".join(lines)


def _markdown_to_standalone_html(md_text: str, page_title: str) -> str:
    """Render structured Markdown report into a crisp, print/PDF-ready standalone HTML file."""
    body_parts: list[str] = []
    in_code = False
    code_lang = ""
    code_buf: list[str] = []
    in_table = False
    table_rows: list[list[str]] = []

    def _flush_table() -> None:
        nonlocal in_table, table_rows
        if not table_rows:
            in_table = False
            return
        header = table_rows[0]
        rows = [r for r in table_rows[1:] if not all(set(c.strip()) <= {"-", ":"} for c in r)]
        th_html = "".join(f"<th>{_inline_fmt(c)}</th>" for c in header)
        tr_html = "".join(
            "<tr>" + "".join(f"<td>{_inline_fmt(c)}</td>" for c in r) + "</tr>" for r in rows
        )
        body_parts.append(f"<table><thead><tr>{th_html}</tr></thead><tbody>{tr_html}</tbody></table>")
        in_table = False
        table_rows = []

    def _inline_fmt(txt: str) -> str:
        esc = html.escape(txt.strip())
        esc = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", esc)
        esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
        return esc

    for raw_ln in md_text.splitlines():
        if raw_ln.startswith("```"):
            if in_table:
                _flush_table()
            if not in_code:
                in_code = True
                code_lang = raw_ln[3:].strip()
                code_buf = []
            else:
                escaped_code = html.escape("\n".join(code_buf))
                body_parts.append(
                    f'<div class="code-wrap"><div class="code-lang">{html.escape(code_lang or "code")}</div><pre><code>{escaped_code}</code></pre></div>'
                )
                in_code = False
            continue

        if in_code:
            code_buf.append(raw_ln)
            continue

        if raw_ln.strip().startswith("|") and raw_ln.strip().endswith("|"):
            in_table = True
            cells = [c.strip() for c in raw_ln.strip()[1:-1].split("|")]
            table_rows.append(cells)
            continue
        elif in_table:
            _flush_table()

        stripped = raw_ln.strip()
        if not stripped:
            continue
        if stripped == "---":
            body_parts.append("<hr/>")
        elif stripped.startswith("# "):
            body_parts.append(f"<h1>{_inline_fmt(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            body_parts.append(f"<h2>{_inline_fmt(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            body_parts.append(f"<h3>{_inline_fmt(stripped[4:])}</h3>")
        elif stripped.startswith("- "):
            body_parts.append(f'<div class="bullet">• {_inline_fmt(stripped[2:])}</div>')
        else:
            body_parts.append(f"<p>{_inline_fmt(stripped)}</p>")

    if in_table:
        _flush_table()

    joined_body = "\n".join(body_parts)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <title>{html.escape(page_title)}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      background: #0f172a; color: #e2e8f0; margin: 0; padding: 36px 20px; line-height: 1.65;
    }}
    .report-shell {{
      max-width: 980px; margin: 0 auto; background: #111827;
      border: 1px solid #334155; border-radius: 14px; padding: 32px 36px;
      box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    h1 {{ font-size: 23px; margin: 0 0 16px; color: #f8fafc; border-bottom: 1px solid #334155; padding-bottom: 12px; }}
    h2 {{ font-size: 18px; margin: 26px 0 10px; color: #38bdf8; }}
    h3 {{ font-size: 15px; margin: 18px 0 8px; color: #cbd5e1; }}
    .bullet {{ margin: 5px 0; font-size: 14px; }}
    code {{
      font-family: "JetBrains Mono", Consolas, monospace; font-size: 12.5px;
      background: #1e293b; color: #7dd3fc; padding: 2px 6px; border-radius: 4px;
    }}
    .code-wrap {{ margin: 12px 0 18px; border: 1px solid #334155; border-radius: 8px; overflow: hidden; background: #070d19; }}
    .code-lang {{ background: #1e293b; color: #94a3b8; font-size: 11px; padding: 4px 12px; font-family: Consolas, monospace; text-transform: uppercase; }}
    pre {{ margin: 0; padding: 14px; overflow-x: auto; }}
    pre code {{ background: transparent; color: #e2e8f0; padding: 0; }}
    table {{ width: 100%; border-collapse: collapse; margin: 12px 0 18px; font-size: 13.5px; }}
    th, td {{ border: 1px solid #334155; padding: 9px 12px; text-align: left; }}
    th {{ background: #1e293b; color: #94a3b8; }}
    hr {{ border: none; border-top: 1px solid #334155; margin: 26px 0; }}
    @media print {{
      body {{ background: #fff; color: #111; padding: 0; }}
      .report-shell {{ box-shadow: none; border: none; background: #fff; color: #111; }}
      h1, h2, h3 {{ color: #111; }}
      code {{ background: #f1f5f9; color: #0f172a; }}
      .code-wrap, pre {{ background: #f8fafc; color: #0f172a; border-color: #cbd5e1; }}
      pre code {{ color: #0f172a; }}
      th {{ background: #f1f5f9; color: #334155; }}
      th, td {{ border-color: #cbd5e1; }}
    }}
  </style>
</head>
<body>
  <div class="report-shell">
    {joined_body}
  </div>
</body>
</html>
"""


def export_audit_report(
    audit_data: dict[str, Any],
    fmt: str = "markdown",
    title: str = "",
) -> tuple[str, str, str]:
    """
    Build a downloadable `(filename, media_type, content)` report from any
    PyLogicAudit single, batch, or repository audit response.
    """
    kind = _detect_report_kind(audit_data)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    base_label = (
        title
        or audit_data.get("function_name")
        or audit_data.get("source_label")
        or f"pylogicaudit_{kind}"
    )
    slug = _safe_slug(str(base_label))

    if kind == "batch":
        md = _render_batch_markdown(audit_data, title, ts)
    elif kind == "repo":
        md = _render_repo_markdown(audit_data, title, ts)
    else:
        md = _render_single_markdown(audit_data, title, ts)

    norm_fmt = (fmt or "markdown").strip().lower()
    if norm_fmt == "html":
        html_doc = _markdown_to_standalone_html(md, f"PyLogicAudit Report - {base_label}")
        return f"pylogicaudit_report_{slug}.html", "text/html; charset=utf-8", html_doc

    return f"pylogicaudit_report_{slug}.md", "text/markdown; charset=utf-8", md
