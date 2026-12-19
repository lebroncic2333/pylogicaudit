# VeriPy-Shield 内置测试用例 (`examples/`)

本目录包含可直接拖拽上传至 Web 工作台或通过命令行 `cli.py` 复现的典型 Python 审查用例：

| 文件名 | 场景说明 | 预期检出问题 |
| :--- | :--- | :--- |
| `mcp_http_aggregator.py` | 异步 `@mcp.tool()` 联网聚合工具（自动剥离 `requests.get().json()`） | `ZeroDivisionError`（空数组 `scores=[]`） |
| `slugify_truncation_bug.py` | 截断逻辑违反文档后置契约（`text='a-b', max_length=2`） | `ViolationError`（返回 `'a-'` 暴露末尾连字符） |
| `mcp_path_traversal.py` | AI Agent 文件路径构造（PEP 593 `Annotated`） | `ViolationError`（未过滤 `../` 路径穿越） |
| `class_method_score_service.py` | 面向对象 `Class` 成员方法与 `__init__` 状态联合验证 | `ZeroDivisionError`（空列表除零） |
| `multiline_requests_keyerror.py` | 多行 `requests.get → status_code → resp.json()` 污点剥离 | `KeyError`（缺失 `birth_year`） |
| `order_wallet_module.py` | 多函数 + 类方法混合模块（全文件一键体检示例） | 健康度 `33/100`（检出 2 处除零隐患） |
| `safe_clamp_old.py` / `safe_clamp_ai_new.py` | AI 重构前后逻辑等价双检示例 | `lo > hi` 边界语义漂移 |

## CLI 快速复现

```bash
python cli.py scan-code examples/slugify_truncation_bug.py --repair --offline
python cli.py diff-check examples/safe_clamp_old.py examples/safe_clamp_ai_new.py --function safe_clamp
```
