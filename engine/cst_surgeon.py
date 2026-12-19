"""
Module 2: AST Signature Inspector & LibCST Program Transformation Surgeon (V3)
==============================================================================
Implements lossless source-to-source Python transformations using `ast` and `libcst`:
  1. **U1 Class Method Support**: Inspects both top-level functions and class methods
     (`instance`, `@staticmethod`, `@classmethod` via `Class.method` or `method`),
     lifting basic `__init__` constructor parameters into Z3 symbolic inputs (or falling
     back to `Cls.__new__(Cls)` empty-shell instantiation when `__init__` requires complex
     external objects) via an auto-generated top-level entry wrapper function.
  2. **U2 Intra-Procedural Multi-Line I/O Taint & Mock Isolation**: Rewrites single-line
     and multi-line HTTP (`requests` / `httpx` / `AsyncClient`), file (`with open(...)`,
     `Path.read_text`), and `subprocess.run` calls into controllable symbolic mock objects
     (`_PyLogicResponse`, `io.StringIO`, `_PyLogicCompleted`), while flagging unsupported
     database/socket I/O for graceful static degradation.
  3. **Contract Validation & Lossless Weaving**: Validates candidate boolean predicates
     via `ast`, auto-binds exact `lambda` parameter lists for `icontract`, stubs missing
     imports in unfinished partial `.py` files, and weaves `@icontract` decorators.
  4. **Differential Equivalence & Surgical Function/Method Splicing**: Supports both
     standalone functions and class methods in differential harnesses and CEGIR patching.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import builtins as _py_builtins
import importlib.util
from pathlib import Path
import re
import sys
import textwrap
from types import ModuleType
from typing import Any

import libcst as cst

SAFE_CONTRACT_BUILTINS = {
    "abs",
    "all",
    "any",
    "bool",
    "dict",
    "enumerate",
    "float",
    "frozenset",
    "hasattr",
    "int",
    "isinstance",
    "issubclass",
    "len",
    "list",
    "max",
    "min",
    "ord",
    "chr",
    "pow",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "sorted",
    "str",
    "sum",
    "tuple",
    "type",
    "zip",
    "True",
    "False",
    "None",
}

STRIP_EXTERNAL_DECORATOR_SUFFIXES = (
    ".tool",
    ".get",
    ".post",
    ".put",
    ".delete",
    ".route",
    "tool",
    "function_tool",
)

UNSUPPORTED_HEAVY_IO_PREFIXES = (
    "sqlite3.connect",
    "psycopg2.connect",
    "pymysql.connect",
    "mysql.connector.connect",
    "sqlalchemy.create_engine",
    "pymongo.MongoClient",
    "redis.Redis",
    "socket.socket",
)

BASIC_Z3_TYPE_PREFIXES = (
    "int",
    "float",
    "str",
    "bool",
    "bytes",
    "list",
    "dict",
    "set",
    "tuple",
    "Literal",
    "Annotated",
    "Optional",
    "Union",
)


@dataclass
class ContractSpec:
    """A single `@icontract.require` or `@icontract.ensure` predicate specification."""

    kind: str  # "require" or "ensure"
    expr: str  # pure Python boolean expression, e.g. "limit > 0" or "not result.endswith('-')"
    description: str = ""
    source: str = "static_pep"  # "static_pep", "ai_security", "llm_neuro", "differential"
    bound_args: list[str] = field(default_factory=list)

    def to_decorator_code(self) -> str:
        args_str = ", ".join(self.bound_args)
        lambda_str = f"lambda {args_str}: ({self.expr})" if args_str else f"lambda: ({self.expr})"
        if self.description:
            safe_desc = self.description.replace("\\", "\\\\").replace('"', '\\"')
            return f'@icontract.{self.kind}({lambda_str}, "{safe_desc}")'
        return f"@icontract.{self.kind}({lambda_str})"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["decorator"] = self.to_decorator_code()
        return d


@dataclass
class ParameterInfo:
    """Extracted metadata for a single function or constructor parameter."""

    name: str
    annotation: str
    has_default: bool
    default_repr: str = ""


@dataclass
class FunctionInspection:
    """Detailed static AST inspection of a target Python function or class method."""

    name: str
    qualname: str
    is_async: bool
    is_ai_tool: bool
    docstring: str
    return_annotation: str
    parameters: list[ParameterInfo]
    detected_io_calls: list[str]
    uses_path_or_file: bool
    uses_subprocess: bool
    baseline_contracts: list[ContractSpec]
    class_name: str = ""
    method_kind: str = "function"  # "function", "instance", "staticmethod", "classmethod"
    ctor_parameters: list[ParameterInfo] = field(default_factory=list)
    ctor_uses_empty_shell: bool = False
    unsupported_io_calls: list[str] = field(default_factory=list)

    @property
    def param_names(self) -> list[str]:
        return [p.name for p in self.parameters]


@dataclass
class TransformationResult:
    """Output of LibCST symbolic I/O isolation + class entry wrapping + `@icontract` weaving."""

    target_function: str
    entry_function_name: str
    qualname: str
    original_code: str
    transformed_code: str
    injected_mock_params: list[ParameterInfo]
    applied_contracts: list[ContractSpec]
    rejected_contracts: list[tuple[str, str]]  # (expr, rejection_reason)
    was_async_unwrapped: bool
    stripped_decorators: list[str]
    stubbed_imports: list[str] = field(default_factory=list)
    class_name: str = ""
    method_kind: str = "function"
    ctor_uses_empty_shell: bool = False
    class_method_note: str = ""
    unsupported_io_calls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_function": self.target_function,
            "entry_function_name": self.entry_function_name,
            "qualname": self.qualname,
            "class_name": self.class_name,
            "method_kind": self.method_kind,
            "ctor_uses_empty_shell": self.ctor_uses_empty_shell,
            "class_method_note": self.class_method_note,
            "unsupported_io_calls": self.unsupported_io_calls,
            "original_code": self.original_code,
            "transformed_code": self.transformed_code,
            "injected_mock_params": [asdict(p) for p in self.injected_mock_params],
            "applied_contracts": [c.to_dict() for c in self.applied_contracts],
            "rejected_contracts": [
                {"expr": e, "reason": r} for e, r in self.rejected_contracts
            ],
            "was_async_unwrapped": self.was_async_unwrapped,
            "stripped_decorators": self.stripped_decorators,
            "stubbed_imports": self.stubbed_imports,
        }


def normalize_partial_source(source_code: str) -> str:
    """Auto-dedent indented method snippets extracted from classes or Git diffs."""
    try:
        ast.parse(source_code)
        return source_code
    except IndentationError:
        dedented = textwrap.dedent(source_code)
        ast.parse(dedented)
        return dedented


def _is_basic_z3_annotation(ann: str) -> bool:
    clean = ann.strip()
    if not clean:
        return False
    if any(clean.startswith(prefix) for prefix in BASIC_Z3_TYPE_PREFIXES):
        return True
    # PEP 604 union e.g. `int | None` or `str | int`
    if "|" in clean:
        parts = [p.strip() for p in clean.split("|") if p.strip() != "None"]
        return bool(parts) and all(_is_basic_z3_annotation(p) for p in parts)
    return False


def _extract_ast_params(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ParameterInfo]:
    params: list[ParameterInfo] = []
    pos_args = [a for a in fn_node.args.args if a.arg not in {"self", "cls"}]
    total_all_pos = len(fn_node.args.args)
    defaults = fn_node.args.defaults
    all_default_offset = total_all_pos - len(defaults)

    for raw_idx, arg in enumerate(fn_node.args.args):
        if arg.arg in {"self", "cls"}:
            continue
        ann_str = ast.unparse(arg.annotation) if arg.annotation is not None else ""
        has_def = raw_idx >= all_default_offset
        def_repr = ast.unparse(defaults[raw_idx - all_default_offset]) if has_def else ""
        params.append(
            ParameterInfo(
                name=arg.arg,
                annotation=ann_str,
                has_default=has_def,
                default_repr=def_repr,
            )
        )
    return params


def _locate_target_ast_node(
    tree: ast.Module, target_fn_name: str | None
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]:
    """
    Locate either a top-level function or a class method matching `target_fn_name`.
    Supports:
      - `None`: first top-level function, or first non-dunder class method if only classes exist.
      - `"ClassName.method"`: exact method inside `ClassName`.
      - `"method"`: top-level function `"method"`, or first class method named `"method"`.
    """
    want_cls = ""
    want_fn = (target_fn_name or "").strip()
    if "." in want_fn:
        want_cls, want_fn = want_fn.split(".", 1)

    # Pass 1: top-level functions (when no explicit class prefix was requested)
    if not want_cls:
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not want_fn or stmt.name == want_fn:
                    return stmt, None

    # Pass 2: class methods
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            if want_cls and stmt.name != want_cls:
                continue
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not want_fn:
                        if item.name.startswith("__") and item.name.endswith("__") and item.name != "__call__":
                            continue
                        return item, stmt
                    if item.name == want_fn:
                        return item, stmt

    raise ValueError(f"Function or method '{target_fn_name or '<any>'}' not found in source code.")


def inspect_function_signature(source_code: str, target_fn_name: str | None = None) -> FunctionInspection:
    """
    Analyze a target function or class method in `source_code` via `ast` and derive
    PEP 484 / 586 (`Literal`) / 593 (`Annotated`), constructor parameters, I/O usage,
    and AI-tool security contracts.
    """
    clean_src = normalize_partial_source(source_code)
    tree = ast.parse(clean_src)
    fn_node, cls_node = _locate_target_ast_node(tree, target_fn_name)

    params = _extract_ast_params(fn_node)
    ret_ann = ast.unparse(fn_node.returns) if fn_node.returns is not None else ""
    docstring = ast.get_docstring(fn_node) or ""

    dec_names = []
    for dec in fn_node.decorator_list:
        raw_dec = ast.unparse(dec.func if isinstance(dec, ast.Call) else dec)
        dec_names.append(raw_dec)
    is_ai_tool = any(
        d == "tool" or d.endswith(".tool") or d == "function_tool" for d in dec_names
    )

    class_name = cls_node.name if cls_node is not None else ""
    qualname = f"{class_name}.{fn_node.name}" if class_name else fn_node.name
    method_kind = "function"
    ctor_parameters: list[ParameterInfo] = []
    ctor_uses_empty_shell = False

    if cls_node is not None:
        if "staticmethod" in dec_names:
            method_kind = "staticmethod"
        elif "classmethod" in dec_names:
            method_kind = "classmethod"
        else:
            method_kind = "instance"
            # Inspect `__init__` of the enclosing class
            init_node: ast.FunctionDef | None = None
            for item in cls_node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "__init__":
                    init_node = item
                    break
            if init_node is not None:
                raw_init_params = _extract_ast_params(init_node)
                for ip in raw_init_params:
                    eff_ann = ip.annotation
                    if not eff_ann and ip.has_default and ip.default_repr:
                        eff_ann = _infer_type_from_literal_str(ip.default_repr, ip.name)
                    elif not eff_ann:
                        eff_ann = _infer_type_from_literal_str("", ip.name, fallback="")

                    if _is_basic_z3_annotation(eff_ann):
                        ctor_parameters.append(
                            ParameterInfo(
                                name=f"_ctor_{ip.name}",
                                annotation=eff_ann,
                                has_default=ip.has_default,
                                default_repr=ip.default_repr,
                            )
                        )
                    elif not ip.has_default:
                        # Complex un-mockable required constructor arg -> empty shell fallback!
                        ctor_uses_empty_shell = True
                        ctor_parameters = []
                        break

    io_calls: set[str] = set()
    unsupported_io: set[str] = set()
    uses_path = False
    uses_subproc = False

    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Call):
            call_txt = ast.unparse(sub.func)
            if any(call_txt.startswith(u) for u in UNSUPPORTED_HEAVY_IO_PREFIXES):
                unsupported_io.add(call_txt)
                io_calls.add(call_txt)
            if any(
                call_txt.startswith(p)
                for p in ("requests.", "httpx.", "urllib.request.")
            ):
                io_calls.add(call_txt)
            if call_txt in {"open", "Path"} or call_txt.endswith((".read_text", ".write_text", ".open")):
                io_calls.add(call_txt)
                uses_path = True
            if call_txt.startswith("subprocess.") or call_txt in {"os.system", "os.popen"}:
                io_calls.add(call_txt)
                uses_subproc = True

    all_contract_params = [*ctor_parameters, *params]
    baseline = _synthesize_pep_and_security_contracts(
        fn_name=fn_node.name,
        params=all_contract_params,
        ret_ann=ret_ann,
        is_ai_tool=is_ai_tool,
        uses_path=uses_path,
        uses_subproc=uses_subproc,
    )

    return FunctionInspection(
        name=fn_node.name,
        qualname=qualname,
        is_async=isinstance(fn_node, ast.AsyncFunctionDef),
        is_ai_tool=is_ai_tool,
        docstring=docstring,
        return_annotation=ret_ann,
        parameters=params,
        detected_io_calls=sorted(io_calls),
        uses_path_or_file=uses_path,
        uses_subprocess=uses_subproc,
        baseline_contracts=baseline,
        class_name=class_name,
        method_kind=method_kind,
        ctor_parameters=ctor_parameters,
        ctor_uses_empty_shell=ctor_uses_empty_shell,
        unsupported_io_calls=sorted(unsupported_io),
    )


def _infer_type_from_literal_str(default_repr: str, param_name: str, fallback: str = "str") -> str:
    raw = default_repr.strip()
    if raw in {"True", "False"}:
        return "bool"
    if re.fullmatch(r"-?\d+", raw):
        return "int"
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return "float"
    if raw.startswith(("'", '"')):
        return "str"
    if raw.startswith("["):
        return "list[int]"
    if raw.startswith("{"):
        return "dict[str, int]"

    low = param_name.lower()
    if any(
        k in low
        for k in ("count", "limit", "idx", "index", "num", "size", "len", "max_", "min_", "top_k", "bonus", "offset", "port")
    ):
        return "int"
    if any(k in low for k in ("ratio", "rate", "score", "weight", "price", "threshold")):
        return "float"
    if low.startswith(("is_", "has_", "enable_", "allow_")):
        return "bool"
    if any(k in low for k in ("items", "nums", "scores", "values", "rows")):
        return "list[int]"
    return fallback


def _infer_mock_json_value_type(source_code: str, fn_name: str) -> str:
    """
    Inspect how subscripted JSON dictionary values (`data["key"]`) are used in the
    function body so `_mock_http_json` gets an accurate PEP 484 value type for Z3!
    """
    try:
        tree = ast.parse(normalize_partial_source(source_code))
        fn_node, _ = _locate_target_ast_node(tree, fn_name)
    except Exception:
        return "dict[str, list[int]]"

    body_src = ast.unparse(fn_node)
    # Sliced `payload["scores"][:top_k]` or iterated `for x in data["items"]` or `sum(data["..."])`
    if re.search(r'\[\s*["\'][^"\']+["\']\s*\]\s*\[', body_src) or re.search(
        r'\b(sum|len)\(\s*\w+\[\s*["\'][^"\']+["\']\s*\]\s*\)', body_src
    ):
        return "dict[str, list[int]]"
    # String methods on JSON value: `data["name"].strip()` / `.lower()` / `.split()`
    if re.search(r'\[\s*["\'][^"\']+["\']\s*\]\.(strip|lower|upper|split|replace)\b', body_src):
        return "dict[str, str]"
    # Default scalar int (covers arithmetic like `2026 - data["birth_year"]` and key lookups)
    return "dict[str, int]"


def _synthesize_pep_and_security_contracts(
    fn_name: str,
    params: list[ParameterInfo],
    ret_ann: str,
    is_ai_tool: bool,
    uses_path: bool,
    uses_subproc: bool,
) -> list[ContractSpec]:
    """Derive deterministic PEP typing & AI-tool security contracts from signature metadata."""
    contracts: list[ContractSpec] = []

    for p in params:
        ann = p.annotation.strip()
        m_lit = re.search(r"\bLiteral\[(.+)\]", ann)
        if m_lit:
            lit_items = m_lit.group(1)
            contracts.append(
                ContractSpec(
                    kind="require",
                    expr=f"{p.name} in ({lit_items},)",
                    description=f"PEP 586 Literal domain constraint on '{p.name}'",
                    source="static_pep",
                )
            )

        if "Annotated[" in ann:
            for op_key, py_op in (("gt", ">"), ("ge", ">="), ("lt", "<"), ("le", "<=")):
                m_bound = re.search(rf"\b{op_key}\s*=\s*(-?\d+(?:\.\d+)?)", ann)
                if m_bound:
                    val = m_bound.group(1)
                    contracts.append(
                        ContractSpec(
                            kind="require",
                            expr=f"{p.name} {py_op} {val}",
                            description=f"PEP 593 Annotated {op_key}={val} bound on '{p.name}'",
                            source="static_pep",
                        )
                    )
            for len_key, py_op in (("min_length", ">="), ("max_length", "<=")):
                m_len = re.search(rf"\b{len_key}\s*=\s*(\d+)", ann)
                if m_len:
                    val = m_len.group(1)
                    contracts.append(
                        ContractSpec(
                            kind="require",
                            expr=f"len({p.name}) {py_op} {val}",
                            description=f"PEP 593 Annotated {len_key}={val} on '{p.name}'",
                            source="static_pep",
                        )
                    )

        low_name = p.name.lower()
        if (is_ai_tool or uses_path) and any(k in low_name for k in ("path", "file", "filename")):
            if ret_ann in {"str", "Path"} or "path" in fn_name.lower():
                contracts.append(
                    ContractSpec(
                        kind="ensure",
                        expr='".." not in str(result) and "\\x00" not in str(result)',
                        description="AI-Tool Security: output path must not allow '../' traversal or null-byte injection",
                        source="ai_security",
                    )
                )

        if (is_ai_tool or uses_subproc) and any(k in low_name for k in ("cmd", "command", "shell", "arg")):
            if ret_ann == "str":
                contracts.append(
                    ContractSpec(
                        kind="ensure",
                        expr='not any(ch in result for ch in (";", "&&", "||", "`", "$("))',
                        description="AI-Tool Security: constructed shell string must not contain unescaped command separators",
                        source="ai_security",
                    )
                )

    if ret_ann and "None" not in ret_ann and ret_ann not in {"Any", "object"}:
        contracts.append(
            ContractSpec(
                kind="ensure",
                expr="result is not None",
                description=f"PEP 484 return annotation '{ret_ann}' forbids returning None",
                source="static_pep",
            )
        )

    return contracts


def validate_and_bind_contract(
    contract: ContractSpec,
    allowed_params: list[str],
    extra_callable_names: set[str] | None = None,
) -> tuple[ContractSpec | None, str]:
    """Validate `contract.expr` with `ast` and auto-bind exact `lambda` parameter lists."""
    if contract.kind not in {"require", "ensure"}:
        return None, f"Unsupported contract kind: {contract.kind}"

    expr_str = contract.expr.strip()
    if expr_str.startswith("lambda"):
        _, sep, body = expr_str.partition(":")
        if not sep:
            return None, "Malformed lambda expression"
        expr_str = body.strip()

    try:
        parsed = ast.parse(expr_str, mode="eval")
    except SyntaxError as exc:
        return None, f"SyntaxError in contract expression: {exc.msg}"

    internal_bound: set[str] = set()
    used_names: set[str] = set()

    for node in ast.walk(parsed):
        if isinstance(node, ast.comprehension):
            for target_node in ast.walk(node.target):
                if isinstance(target_node, ast.Name):
                    internal_bound.add(target_node.id)
        elif isinstance(node, ast.Lambda):
            for a in node.args.args:
                internal_bound.add(a.arg)
        elif isinstance(node, ast.NamedExpr):
            return None, "Assignment expressions (:=) are not allowed inside contracts"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)

    free_vars = used_names - internal_bound
    valid_arg_pool = set(allowed_params)
    if contract.kind == "ensure":
        valid_arg_pool.add("result")

    allowed_globals = SAFE_CONTRACT_BUILTINS | (extra_callable_names or set())
    unknown = free_vars - valid_arg_pool - allowed_globals
    if unknown:
        return None, f"References unknown identifiers: {sorted(unknown)}"

    ordered_bound: list[str] = [p for p in allowed_params if p in free_vars]
    if contract.kind == "ensure" and "result" in free_vars:
        ordered_bound.append("result")

    if contract.kind == "require" and not ordered_bound:
        return None, "Precondition (@require) does not reference any function parameter"

    return (
        ContractSpec(
            kind=contract.kind,
            expr=expr_str,
            description=contract.description,
            source=contract.source,
            bound_args=ordered_bound,
        ),
        "",
    )


_IO_RUNTIME_HELPERS_DEF = """class _PyLogicResponse:
    def __init__(self, status_code: int, json_data: dict, text: str = ""):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text
        self.content = text.encode("utf-8", errors="replace")
        self.headers: dict[str, str] = {}
    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400
    def json(self):
        return self._json_data
    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP Error {self.status_code}")
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False

class _PyLogicMockClient:
    def __init__(self, status_code: int, json_data: dict, text: str = ""):
        self._resp = _PyLogicResponse(status_code, json_data, text)
    def get(self, *args, **kwargs): return self._resp
    def post(self, *args, **kwargs): return self._resp
    def put(self, *args, **kwargs): return self._resp
    def delete(self, *args, **kwargs): return self._resp
    def request(self, *args, **kwargs): return self._resp
    def __enter__(self): return self
    def __exit__(self, exc_type, exc, tb): return False

class _PyLogicCompleted:
    def __init__(self, returncode: int, stdout: str):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ""
    def check_returncode(self) -> None:
        if self.returncode != 0:
            raise RuntimeError(f"Subprocess exited with {self.returncode}")
"""


class _SymbolicIOAndContractTransformer(cst.CSTTransformer):
    """
    LibCST surgery transformer operating on a target top-level function OR class method:
      - Tracks enclosing class scope so `"Class.method"` targets are matched accurately
      - Unwraps `async def`, `await`, and `async with` when `unwrap_async=True`
      - Strips external framework decorators (`@mcp.tool()`, `@app.post()`, etc.)
      - Performs BOTH single-line fast-path and **U2 multi-line intra-procedural I/O isolation**
        (`_PyLogicResponse`, `io.StringIO`, `_PyLogicCompleted`, `_PyLogicMockClient`)
      - Fills missing PEP 484 parameter type annotations
      - Weaves `@icontract` decorators (directly onto top-level functions, or defers them to
        the synthesized top-level entry wrapper for class methods!)
    """

    def __init__(
        self,
        target_fn_name: str,
        target_class_name: str = "",
        weave_decorators_directly: bool = True,
        mock_json_type: str = "dict[str, list[int]]",
        enable_io_mock: bool = True,
        unwrap_async: bool = True,
        strip_framework_decorators: bool = True,
        default_untyped_annotation: str = "str",
    ) -> None:
        self.target_fn_name = target_fn_name
        self.target_class_name = target_class_name
        self.weave_decorators_directly = weave_decorators_directly
        self.mock_json_type = mock_json_type
        self.enable_io_mock = enable_io_mock
        self.unwrap_async = unwrap_async
        self.strip_framework_decorators = strip_framework_decorators
        self.default_untyped_annotation = default_untyped_annotation

        self._class_stack: list[str] = []
        self._inside_target = False
        self._nested_depth = 0
        self._in_single_line_chain = 0

        self.injected_mocks: dict[str, ParameterInfo] = {}
        self.needs_io_helpers = False
        self.needs_io_import = False
        self.was_async_unwrapped = False
        self.stripped_decorators: list[str] = []
        self.final_param_names: list[str] = []
        self.final_method_params: list[ParameterInfo] = []

        self.pending_contracts: list[ContractSpec] = []
        self.applied_contracts: list[ContractSpec] = []
        self.rejected_contracts: list[tuple[str, str]] = []

    def visit_ClassDef(self, node: cst.ClassDef) -> bool | None:
        self._class_stack.append(node.name.value)
        return True

    def leave_ClassDef(self, original_node: cst.ClassDef, updated_node: cst.ClassDef) -> cst.ClassDef:
        if self._class_stack:
            self._class_stack.pop()
        return updated_node

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool | None:
        curr_cls = self._class_stack[-1] if self._class_stack else ""
        if not self._inside_target and node.name.value == self.target_fn_name and curr_cls == self.target_class_name:
            self._inside_target = True
            self._nested_depth = 0
            return True
        if self._inside_target:
            self._nested_depth += 1
        return True

    def visit_Call(self, node: cst.Call) -> bool | None:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return True
        code_txt = cst.Module([]).code_for_node(node).strip()
        # Prevent inner `requests.get(...)` from being converted to `_PyLogicResponse`
        # when the outer expression is already the single-line `requests.get(...).json()` fast path!
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\b.*\.json\(\s*\)$", code_txt) or re.match(
            r"^open\(.*\)\.read\(\s*\)$", code_txt
        ):
            self._in_single_line_chain += 1
        return True

    def visit_Attribute(self, node: cst.Attribute) -> bool | None:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return True
        code_txt = cst.Module([]).code_for_node(node).strip()
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\(.*\)\.text$", code_txt):
            self._in_single_line_chain += 1
        return True

    def leave_Await(self, original_node: cst.Await, updated_node: cst.Await) -> cst.BaseExpression:
        if self._inside_target and self._nested_depth == 0 and self.unwrap_async:
            return updated_node.expression
        return updated_node

    def leave_With(self, original_node: cst.With, updated_node: cst.With) -> cst.With:
        if self._inside_target and self._nested_depth == 0 and self.unwrap_async and updated_node.asynchronous is not None:
            self.was_async_unwrapped = True
            return updated_node.with_changes(asynchronous=None)
        return updated_node

    def _register_http_response_mocks(self) -> None:
        self.needs_io_helpers = True
        self.injected_mocks.setdefault(
            "_mock_http_status",
            ParameterInfo(name="_mock_http_status", annotation="int", has_default=False),
        )
        self.injected_mocks.setdefault(
            "_mock_http_json",
            ParameterInfo(name="_mock_http_json", annotation=self.mock_json_type, has_default=False),
        )
        self.injected_mocks.setdefault(
            "_mock_http_text",
            ParameterInfo(name="_mock_http_text", annotation="str", has_default=False),
        )

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.BaseExpression:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return updated_node

        orig_txt = cst.Module([]).code_for_node(original_node).strip()
        code_txt = cst.Module([]).code_for_node(updated_node).strip()

        is_outer_json_fast = bool(
            re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\b.*\.json\(\s*\)$", orig_txt)
        )
        is_outer_open_fast = bool(re.match(r"^open\(.*\)\.read\(\s*\)$", orig_txt))

        if is_outer_json_fast:
            self._in_single_line_chain = max(0, self._in_single_line_chain - 1)
            mock_name = "_mock_http_json"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(name=mock_name, annotation=self.mock_json_type, has_default=False),
            )
            return cst.Name(mock_name)

        if is_outer_open_fast:
            self._in_single_line_chain = max(0, self._in_single_line_chain - 1)
            mock_name = "_mock_file_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(name=mock_name, annotation="str", has_default=False),
            )
            return cst.Name(mock_name)

        if re.match(r"^.*\.read_text\(.*\)$", code_txt):
            mock_name = "_mock_file_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(name=mock_name, annotation="str", has_default=False),
            )
            return cst.Name(mock_name)

        # If we are currently inside the inner Call of a single-line fast-path chain, leave it for the outer node!
        if self._in_single_line_chain > 0:
            return updated_node

        func_txt = cst.Module([]).code_for_node(updated_node.func).strip()

        # U2 Pattern A: Multi-line HTTP Client context (`httpx.AsyncClient(...)`, `httpx.Client(...)`, `requests.Session(...)`)
        if func_txt in {"httpx.AsyncClient", "httpx.Client", "requests.Session"}:
            self._register_http_response_mocks()
            return cst.parse_expression(
                "_PyLogicMockClient(_mock_http_status, _mock_http_json, _mock_http_text)"
            )

        # U2 Pattern B: Multi-line HTTP Request (`resp = requests.get(url, ...)` / `httpx.post(...)`)
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|patch|request)$", func_txt) or func_txt == "urllib.request.urlopen":
            self._register_http_response_mocks()
            return cst.parse_expression(
                "_PyLogicResponse(_mock_http_status, _mock_http_json, _mock_http_text)"
            )

        # U2 Pattern C: Multi-line File Open (`with open(path, ...) as f:` / `f = open(...)`)
        if func_txt == "open":
            is_write = False
            if len(updated_node.args) >= 2:
                m_raw = cst.Module([]).code_for_node(updated_node.args[1].value).strip().strip("\"'")
                if any(ch in m_raw for ch in ("w", "a", "x")):
                    is_write = True
            for arg in updated_node.args:
                if arg.keyword and arg.keyword.value == "mode":
                    m_raw = cst.Module([]).code_for_node(arg.value).strip().strip("\"'")
                    if any(ch in m_raw for ch in ("w", "a", "x")):
                        is_write = True
            self.needs_io_import = True
            if is_write:
                return cst.parse_expression("_pylogicaudit_io.StringIO()")
            mock_name = "_mock_file_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(name=mock_name, annotation="str", has_default=False),
            )
            return cst.parse_expression("_pylogicaudit_io.StringIO(_mock_file_text)")

        # U2 Pattern D: Multi-line Subprocess (`proc = subprocess.run(...)`)
        if func_txt == "subprocess.run":
            self.needs_io_helpers = True
            self.injected_mocks.setdefault(
                "_mock_proc_rc",
                ParameterInfo(name="_mock_proc_rc", annotation="int", has_default=False),
            )
            self.injected_mocks.setdefault(
                "_mock_proc_stdout",
                ParameterInfo(name="_mock_proc_stdout", annotation="str", has_default=False),
            )
            return cst.parse_expression("_PyLogicCompleted(_mock_proc_rc, _mock_proc_stdout)")

        return updated_node

    def leave_Attribute(
        self, original_node: cst.Attribute, updated_node: cst.Attribute
    ) -> cst.BaseExpression:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return updated_node

        orig_txt = cst.Module([]).code_for_node(original_node).strip()
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\(.*\)\.text$", orig_txt):
            self._in_single_line_chain = max(0, self._in_single_line_chain - 1)
            mock_name = "_mock_http_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(name=mock_name, annotation="str", has_default=False),
            )
            return cst.Name(mock_name)

        return updated_node

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.FunctionDef:
        if not self._inside_target:
            return updated_node
        if self._nested_depth > 0:
            self._nested_depth -= 1
            return updated_node

        self._inside_target = False

        asynchronous = updated_node.asynchronous
        if asynchronous is not None and self.unwrap_async:
            asynchronous = None
            self.was_async_unwrapped = True

        self_or_cls_params: list[cst.Param] = []
        new_params_without_default: list[cst.Param] = []
        new_params_with_default: list[cst.Param] = []

        for p in updated_node.params.params:
            p_name = p.name.value
            if p_name in {"self", "cls"}:
                self_or_cls_params.append(p)
                continue
            ann = p.annotation
            if ann is None:
                inferred_type = _infer_type_from_param_name_or_default(
                    p_name, p.default, fallback=self.default_untyped_annotation
                )
                ann = cst.Annotation(annotation=cst.parse_expression(inferred_type))
            rebuilt_p = p.with_changes(annotation=ann)
            if rebuilt_p.default is None:
                new_params_without_default.append(rebuilt_p)
            else:
                new_params_with_default.append(rebuilt_p)

        for mock_info in self.injected_mocks.values():
            mock_param = cst.Param(
                name=cst.Name(mock_info.name),
                annotation=cst.Annotation(
                    annotation=cst.parse_expression(mock_info.annotation)
                ),
            )
            new_params_without_default.append(mock_param)

        merged_non_self = new_params_without_default + new_params_with_default
        merged_params_list = self_or_cls_params + merged_non_self

        self.final_param_names = [p.name.value for p in merged_non_self]
        self.final_method_params = [
            ParameterInfo(
                name=p.name.value,
                annotation=cst.Module([]).code_for_node(p.annotation.annotation).strip()
                if p.annotation
                else "str",
                has_default=p.default is not None,
                default_repr=cst.Module([]).code_for_node(p.default).strip() if p.default else "",
            )
            for p in merged_non_self
        ]
        updated_params = updated_node.params.with_changes(params=merged_params_list)

        kept_decorators: list[cst.Decorator] = []
        for dec in updated_node.decorators:
            dec_expr = dec.decorator
            target_expr = dec_expr.func if isinstance(dec_expr, cst.Call) else dec_expr
            dec_name = cst.Module([]).code_for_node(target_expr).strip()
            if self.strip_framework_decorators and (
                dec_name in {"tool", "function_tool"}
                or any(dec_name.endswith(sfx) for sfx in STRIP_EXTERNAL_DECORATOR_SUFFIXES if sfx.startswith("."))
            ):
                self.stripped_decorators.append(dec_name)
                continue
            kept_decorators.append(dec)

        contract_decorators: list[cst.Decorator] = []
        if self.weave_decorators_directly:
            seen_keys: set[tuple[str, str]] = set()
            for spec in self.pending_contracts:
                bound, err = validate_and_bind_contract(
                    spec,
                    allowed_params=self.final_param_names,
                    extra_callable_names={self.target_fn_name},
                )
                if bound is None:
                    self.rejected_contracts.append((spec.expr, err))
                    continue
                dedup_key = (bound.kind, bound.expr)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                self.applied_contracts.append(bound)

                dec_stmt = cst.parse_statement(f"{bound.to_decorator_code()}\ndef _placeholder(): pass\n")
                assert isinstance(dec_stmt, cst.FunctionDef)
                contract_decorators.append(dec_stmt.decorators[0])

        return updated_node.with_changes(
            asynchronous=asynchronous,
            params=updated_params,
            decorators=[*kept_decorators, *contract_decorators],
        )


def _infer_type_from_param_name_or_default(
    param_name: str, default_expr: cst.BaseExpression | None, fallback: str = "str"
) -> str:
    raw = cst.Module([]).code_for_node(default_expr).strip() if default_expr is not None else ""
    return _infer_type_from_literal_str(raw, param_name, fallback=fallback)


def _find_header_insert_pos(module: cst.Module) -> int:
    insert_pos = 0
    for idx, stmt in enumerate(module.body):
        if idx == 0 and isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1:
            if isinstance(stmt.body[0], cst.Expr) and isinstance(
                stmt.body[0].value, (cst.SimpleString, cst.ConcatenatedString)
            ):
                insert_pos = 1
                continue
        if isinstance(stmt, cst.SimpleStatementLine):
            code = cst.Module([]).code_for_node(stmt).strip()
            if code.startswith("from __future__ import"):
                insert_pos = idx + 1
                continue
        break
    return insert_pos


def _ensure_icontract_import(module: cst.Module) -> cst.Module:
    for stmt in module.body:
        if isinstance(stmt, cst.SimpleStatementLine):
            for small in stmt.body:
                if isinstance(small, cst.Import):
                    for alias in small.names:
                        if cst.Module([]).code_for_node(alias.name).strip() == "icontract":
                            return module

    import_stmt = cst.parse_statement("import icontract\n")
    pos = _find_header_insert_pos(module)
    return module.with_changes(body=[*module.body[:pos], import_stmt, *module.body[pos:]])


def _inject_io_helpers(module: cst.Module, need_io_mod: bool, need_classes: bool) -> cst.Module:
    pos = _find_header_insert_pos(module)
    extra_stmts: list[cst.BaseStatement] = []
    if need_io_mod and "import io as _pylogicaudit_io" not in module.code:
        extra_stmts.append(cst.parse_statement("import io as _pylogicaudit_io\n"))
    if need_classes and "class _PyLogicResponse:" not in module.code:
        extra_stmts.extend(cst.parse_module(_IO_RUNTIME_HELPERS_DEF).body)
    if not extra_stmts:
        return module
    return module.with_changes(body=[*module.body[:pos], *extra_stmts, *module.body[pos:]])


def _is_module_available(top_level_pkg: str) -> bool:
    if not top_level_pkg:
        return False
    if top_level_pkg in sys.builtin_module_names or top_level_pkg in sys.modules:
        return True
    try:
        return importlib.util.find_spec(top_level_pkg) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


class _MissingImportStubber(cst.CSTTransformer):
    """Rewrites unresolvable imports in partial `.py` files into `_PyLogicAutoStub` placeholders."""

    def __init__(self) -> None:
        self.stubbed_modules: list[str] = []
        self._seen_stub_names: set[str] = set()

    def _record(self, label: str) -> None:
        if label not in self.stubbed_modules:
            self.stubbed_modules.append(label)

    def leave_SimpleStatementLine(
        self,
        original_node: cst.SimpleStatementLine,
        updated_node: cst.SimpleStatementLine,
    ) -> cst.BaseStatement | cst.FlattenSentinel[cst.BaseStatement]:
        if len(updated_node.body) != 1:
            return updated_node
        stmt = updated_node.body[0]

        if isinstance(stmt, cst.Import):
            missing_bindings: list[str] = []
            kept_aliases: list[cst.ImportAlias] = []
            for alias in stmt.names:
                mod_name = cst.Module([]).code_for_node(alias.name).strip()
                top_pkg = mod_name.split(".")[0]
                if _is_module_available(top_pkg):
                    kept_aliases.append(alias)
                else:
                    self._record(mod_name)
                    bind_name = (
                        cst.Module([]).code_for_node(alias.asname.name).strip()
                        if alias.asname is not None
                        else top_pkg
                    )
                    missing_bindings.append(bind_name)

            if not missing_bindings:
                return updated_node

            replacements: list[cst.BaseStatement] = []
            if kept_aliases:
                replacements.append(
                    updated_node.with_changes(body=[stmt.with_changes(names=kept_aliases)])
                )
            for bname in missing_bindings:
                if bname not in self._seen_stub_names:
                    self._seen_stub_names.add(bname)
                    replacements.append(
                        cst.parse_statement(
                            f"{bname} = _PyLogicAutoStub({bname!r})  # Auto-stubbed missing import\n"
                        )
                    )
            return cst.FlattenSentinel(replacements)

        if isinstance(stmt, cst.ImportFrom):
            is_relative = len(stmt.relative) > 0
            mod_name = (
                cst.Module([]).code_for_node(stmt.module).strip()
                if stmt.module is not None
                else ""
            )
            top_pkg = mod_name.split(".")[0] if mod_name else ""
            if not is_relative and top_pkg == "__future__":
                return updated_node
            if not is_relative and _is_module_available(top_pkg):
                return updated_node

            label = ("." * len(stmt.relative)) + mod_name
            self._record(label or "<relative>")
            if isinstance(stmt.names, cst.ImportStar):
                return cst.parse_statement(f"pass  # Auto-stubbed missing wildcard import: {label}\n")

            replacements = []
            for alias in stmt.names:
                orig_sym = cst.Module([]).code_for_node(alias.name).strip()
                bind_name = (
                    cst.Module([]).code_for_node(alias.asname.name).strip()
                    if alias.asname is not None
                    else orig_sym
                )
                if bind_name not in self._seen_stub_names:
                    self._seen_stub_names.add(bind_name)
                    replacements.append(
                        cst.parse_statement(
                            f"{bind_name} = _PyLogicAutoStub({bind_name!r})  # Auto-stubbed from {label}\n"
                        )
                    )
            return cst.FlattenSentinel(replacements) if replacements else cst.parse_statement("pass\n")

        return updated_node


_AUTO_STUB_CLASS_DEF = (
    "class _PyLogicAutoStub:\n"
    '    """Placeholder for unresolvable imports in partial/unfinished Python files."""\n'
    "    def __init__(self, name='stub', *args, **kwargs): self._name = name\n"
    "    def __getattr__(self, item):\n"
    "        if item.startswith('__') and item.endswith('__'): raise AttributeError(item)\n"
    "        return _PyLogicAutoStub(f'{self._name}.{item}')\n"
    "    def __call__(self, *args, **kwargs): return _PyLogicAutoStub(f'{self._name}()')\n"
    "    def __iter__(self): return iter(())\n"
    "    def __getitem__(self, key):\n"
    "        if isinstance(key, int): raise IndexError(key)\n"
    "        return self\n"
    "    def __bool__(self): return False\n"
    "    def __mro_entries__(self, bases): return (object,)\n"
)


def _inject_auto_stub_class(module: cst.Module) -> cst.Module:
    if "_PyLogicAutoStub" in module.code and "class _PyLogicAutoStub" in module.code:
        return module
    stub_stmt = cst.parse_statement(_AUTO_STUB_CLASS_DEF)
    pos = _find_header_insert_pos(module)
    return module.with_changes(body=[*module.body[:pos], stub_stmt, *module.body[pos:]])


def _build_class_method_entry_wrapper(
    inspection: FunctionInspection,
    method_params: list[ParameterInfo],
    candidates: list[ContractSpec],
) -> tuple[str, str, list[ContractSpec], list[tuple[str, str]], str]:
    """
    Synthesize a top-level entry wrapper `_pylogicaudit_entry__<Class>__<method>(...)` so
    CrossHair/Z3 can instantiate the class (or call `@staticmethod`/`@classmethod`)
    and symbolically explore both constructor state and method arguments!
    """
    cls_name = inspection.class_name
    fn_name = inspection.name
    entry_name = f"_pylogicaudit_entry__{cls_name}__{fn_name}"

    no_def: list[ParameterInfo] = []
    with_def: list[ParameterInfo] = []
    for p in [*inspection.ctor_parameters, *method_params]:
        if p.has_default and p.default_repr:
            with_def.append(p)
        else:
            no_def.append(p)

    ordered_entry_params = [*no_def, *with_def]
    allowed_names = [p.name for p in ordered_entry_params]

    applied: list[ContractSpec] = []
    rejected: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    dec_lines: list[str] = []

    for spec in candidates:
        bound, err = validate_and_bind_contract(
            spec,
            allowed_params=allowed_names,
            extra_callable_names={entry_name, cls_name},
        )
        if bound is None:
            rejected.append((spec.expr, err))
            continue
        key = (bound.kind, bound.expr)
        if key in seen:
            continue
        seen.add(key)
        applied.append(bound)
        dec_lines.append(bound.to_decorator_code())

    sig_parts: list[str] = []
    for p in ordered_entry_params:
        ann = p.annotation or "str"
        if p.has_default and p.default_repr:
            sig_parts.append(f"{p.name}: {ann} = {p.default_repr}")
        else:
            sig_parts.append(f"{p.name}: {ann}")

    ret_str = f" -> {inspection.return_annotation}" if inspection.return_annotation else ""
    method_call_args = ", ".join(f"{p.name}={p.name}" for p in method_params)
    note = ""

    if inspection.method_kind in {"staticmethod", "classmethod"}:
        body_lines = [f"    return {cls_name}.{fn_name}({method_call_args})"]
        note = f"已自动生成 {inspection.method_kind} 顶层验证入口 `{cls_name}.{fn_name}`"
    elif inspection.ctor_uses_empty_shell:
        body_lines = [
            f"    _obj = {cls_name}.__new__({cls_name})",
            f"    return _obj.{fn_name}({method_call_args})",
        ]
        note = (
            f"`{cls_name}.__init__` 含无法直接符号化的复杂外部对象，已降级使用 `{cls_name}.__new__` "
            "空壳实例验证（若方法内强依赖 self 复杂属性，结果仅供参考）"
        )
    else:
        ctor_kwargs = ", ".join(
            f"{p.name[len('_ctor_'):]}={p.name}" for p in inspection.ctor_parameters
        )
        body_lines = [
            f"    _obj = {cls_name}({ctor_kwargs})",
            f"    return _obj.{fn_name}({method_call_args})",
        ]
        note = f"已自动生成实例方法验证入口 `{cls_name}({ctor_kwargs}).{fn_name}(...)`，构造参数一并交由 Z3 符号搜索"

    wrapper_code = (
        "\n\n"
        + ("\n".join(dec_lines) + "\n" if dec_lines else "")
        + f"def {entry_name}({', '.join(sig_parts)}){ret_str}:\n"
        + "\n".join(body_lines)
        + "\n"
    )
    return entry_name, wrapper_code, applied, rejected, note


def _find_undefined_type_names(source_code: str) -> list[str]:
    """
    Detect undefined identifiers referenced in type annotations or base classes
    (common when a user pastes a partial class/function snippet without its imports)
    so we can bind them to `typing.Any` / `_PyLogicAutoStub` and prevent `NameError`.
    """
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return []

    defined: set[str] = set(dir(_py_builtins)) | {"self", "cls"}
    referenced_in_types: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for a in node.args.args + node.args.kwonlyargs:
                    defined.add(a.arg)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                defined.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    defined.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)

    def _collect_names(expr: ast.AST | None) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                if sub.id not in defined and sub.id not in referenced_in_types:
                    referenced_in_types.append(sub.id)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for a in node.args.args + node.args.kwonlyargs:
                _collect_names(a.annotation)
            _collect_names(node.returns)
        elif isinstance(node, ast.AnnAssign):
            _collect_names(node.annotation)

    return referenced_in_types


def _inject_undefined_type_stubs(module: cst.Module, undef_names: list[str]) -> cst.Module:
    if not undef_names:
        return module
    pos = _find_header_insert_pos(module)
    lines = ["from typing import Any as _PyLogicAny\n"]
    for name in undef_names:
        lines.append(f"{name} = _PyLogicAny\n")
    extra_body = cst.parse_module("".join(lines)).body
    return module.with_changes(body=[*module.body[:pos], *extra_body, *module.body[pos:]])


def transform_for_symbolic_verification(
    source_code: str,
    target_fn_name: str | None = None,
    extra_contracts: list[ContractSpec] | None = None,
    include_baseline_contracts: bool = True,
    enable_io_mock: bool = True,
    unwrap_async: bool = True,
    strip_framework_decorators: bool = True,
    auto_stub_missing_imports: bool = True,
) -> TransformationResult:
    """
    End-to-end V3 LibCST surgery pipeline supporting top-level functions, class methods,
    partial files with missing imports, and single/multi-line I/O taint mocking.
    """
    clean_source = normalize_partial_source(source_code)
    inspection = inspect_function_signature(clean_source, target_fn_name=target_fn_name)
    candidates: list[ContractSpec] = []
    if include_baseline_contracts:
        candidates.extend(inspection.baseline_contracts)
    if extra_contracts:
        candidates.extend(extra_contracts)

    cst_mod = cst.parse_module(clean_source)
    stubbed_imports: list[str] = []

    if auto_stub_missing_imports:
        stubber = _MissingImportStubber()
        cst_mod = cst_mod.visit(stubber)
        stubbed_imports = stubber.stubbed_modules
        if stubbed_imports:
            cst_mod = _inject_auto_stub_class(cst_mod)
        undef_types = _find_undefined_type_names(cst_mod.code)
        if undef_types:
            cst_mod = _inject_undefined_type_stubs(cst_mod, undef_types)
            for ut in undef_types:
                if f"type:{ut}" not in stubbed_imports:
                    stubbed_imports.append(f"type:{ut}")

    is_class_method = bool(inspection.class_name)
    mock_json_type = _infer_mock_json_value_type(clean_source, inspection.qualname)

    transformer = _SymbolicIOAndContractTransformer(
        target_fn_name=inspection.name,
        target_class_name=inspection.class_name,
        weave_decorators_directly=not is_class_method,
        mock_json_type=mock_json_type,
        enable_io_mock=enable_io_mock,
        unwrap_async=unwrap_async,
        strip_framework_decorators=strip_framework_decorators,
    )
    transformer.pending_contracts = candidates

    modified_mod = cst_mod.visit(transformer)
    if transformer.needs_io_import or transformer.needs_io_helpers:
        modified_mod = _inject_io_helpers(
            modified_mod,
            need_io_mod=transformer.needs_io_import,
            need_classes=transformer.needs_io_helpers,
        )

    entry_fn_name = inspection.name
    applied = transformer.applied_contracts
    rejected = transformer.rejected_contracts
    method_note = ""

    if is_class_method:
        entry_fn_name, wrapper_src, applied, rejected, method_note = _build_class_method_entry_wrapper(
            inspection=inspection,
            method_params=transformer.final_method_params,
            candidates=candidates,
        )
        if applied:
            modified_mod = _ensure_icontract_import(modified_mod)
        final_code = modified_mod.code.rstrip() + wrapper_src
    else:
        if applied:
            modified_mod = _ensure_icontract_import(modified_mod)
        final_code = modified_mod.code

    return TransformationResult(
        target_function=inspection.name,
        entry_function_name=entry_fn_name,
        qualname=inspection.qualname,
        original_code=clean_source,
        transformed_code=final_code,
        injected_mock_params=list(transformer.injected_mocks.values()),
        applied_contracts=applied,
        rejected_contracts=rejected,
        was_async_unwrapped=transformer.was_async_unwrapped,
        stripped_decorators=transformer.stripped_decorators,
        stubbed_imports=stubbed_imports,
        class_name=inspection.class_name,
        method_kind=inspection.method_kind,
        ctor_uses_empty_shell=inspection.ctor_uses_empty_shell,
        class_method_note=method_note,
        unsupported_io_calls=inspection.unsupported_io_calls,
    )


def format_human_readable_call(
    raw_call: str,
    entry_fn_name: str,
    qualname: str,
    class_name: str = "",
    method_kind: str = "function",
) -> str:
    """
    Convert internal wrapper call `_pylogicaudit_entry__ScoreService__calc_average(_ctor_bonus=0, scores=[])`
    into readable Python `ScoreService(bonus=0).calc_average(scores=[])`!
    """
    if not class_name or not raw_call.startswith(f"{entry_fn_name}("):
        return raw_call
    method_short = qualname.split(".")[-1]
    try:
        tree = ast.parse(raw_call, mode="eval")
        if not isinstance(tree.body, ast.Call):
            return raw_call
        ctor_parts: list[str] = []
        meth_parts: list[str] = []
        for a in tree.body.args:
            meth_parts.append(ast.unparse(a))
        for kw in tree.body.keywords:
            if kw.arg and kw.arg.startswith("_ctor_"):
                ctor_parts.append(f"{kw.arg[len('_ctor_'):]}={ast.unparse(kw.value)}")
            elif kw.arg:
                meth_parts.append(f"{kw.arg}={ast.unparse(kw.value)}")
        if method_kind in {"staticmethod", "classmethod"}:
            return f"{class_name}.{method_short}({', '.join(meth_parts)})"
        return f"{class_name}({', '.join(ctor_parts)}).{method_short}({', '.join(meth_parts)})"
    except SyntaxError:
        return raw_call


def verify_signature_compatibility(
    original_source: str,
    candidate_patch_source: str,
    target_qualname: str,
) -> tuple[bool, str]:
    """
    U3 Signature Guard: verify that an LLM-proposed replacement function/module
    parses cleanly and preserves the exact function/method name and parameter names.
    """
    try:
        orig_info = inspect_function_signature(original_source, target_qualname)
    except Exception as exc:
        return False, f"Failed to inspect original signature: {exc}"

    try:
        cand_clean = normalize_partial_source(candidate_patch_source)
        try:
            cand_info = inspect_function_signature(cand_clean, target_qualname)
        except ValueError:
            try:
                cand_info = inspect_function_signature(cand_clean, orig_info.name)
            except ValueError:
                cand_info = inspect_function_signature(cand_clean, None)
    except Exception as exc:
        return False, f"Candidate patch has invalid syntax or missing function '{orig_info.name}': {exc}"

    if cand_info.name != orig_info.name:
        return False, f"Function name mismatch: expected '{orig_info.name}', got '{cand_info.name}'"

    if cand_info.param_names != orig_info.param_names:
        return (
            False,
            f"Parameter signature altered: expected {orig_info.param_names}, got {cand_info.param_names}",
        )
    return True, ""


def replace_function_or_method_in_source(
    original_module_code: str,
    target_qualname: str,
    replacement_code: str,
) -> str:
    """
    U3 Surgical Splicer: if `replacement_code` is a single function/method snippet,
    losslessly splice ONLY that target function/method back into `original_module_code`
    using LibCST, leaving all other classes, methods, imports, and comments untouched!
    If `replacement_code` already contains the full module structure, return it normalized.
    """
    orig_clean = normalize_partial_source(original_module_code)
    rep_clean = normalize_partial_source(replacement_code)
    orig_info = inspect_function_signature(orig_clean, target_qualname)

    # Check if replacement_code is just a standalone function/method def
    rep_cst = cst.parse_module(rep_clean)
    fn_defs_at_top = [s for s in rep_cst.body if isinstance(s, cst.FunctionDef)]
    cls_defs_at_top = [s for s in rep_cst.body if isinstance(s, cst.ClassDef)]

    # If LLM returned the entire class/module containing the target, and original had <=1 top statement, use it
    if cls_defs_at_top and orig_info.class_name:
        for cdef in cls_defs_at_top:
            if cdef.name.value == orig_info.class_name:
                # Extract the method from inside the returned class so sibling methods in original aren't lost!
                for b_item in cdef.body.body:
                    if isinstance(b_item, cst.FunctionDef) and b_item.name.value == orig_info.name:
                        fn_defs_at_top = [b_item]
                        break

    target_replacement_fn: cst.FunctionDef | None = None
    for fdef in fn_defs_at_top:
        if fdef.name.value == orig_info.name:
            target_replacement_fn = fdef
            break

    if target_replacement_fn is None:
        return rep_clean

    class _MethodSplicer(cst.CSTTransformer):
        def __init__(self) -> None:
            self._cls_stack: list[str] = []
            self.replaced = False

        def visit_ClassDef(self, node: cst.ClassDef) -> bool | None:
            self._cls_stack.append(node.name.value)
            return True

        def leave_ClassDef(self, original_node: cst.ClassDef, updated_node: cst.ClassDef) -> cst.ClassDef:
            if self._cls_stack:
                self._cls_stack.pop()
            return updated_node

        def leave_FunctionDef(
            self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
        ) -> cst.FunctionDef:
            curr_c = self._cls_stack[-1] if self._cls_stack else ""
            if not self.replaced and original_node.name.value == orig_info.name and curr_c == orig_info.class_name:
                self.replaced = True
                assert target_replacement_fn is not None
                return target_replacement_fn
            return updated_node

    orig_cst = cst.parse_module(orig_clean)
    splicer = _MethodSplicer()
    spliced = orig_cst.visit(splicer)
    return spliced.code if splicer.replaced else rep_clean


def build_differential_harness(
    old_source: str,
    new_source: str,
    target_fn_name: str | None = None,
) -> str:
    """
    Synthesize a self-contained Python module with an `@icontract.ensure` differential
    equivalence harness comparing old vs new versions across all symbolic inputs.
    Supports BOTH top-level functions AND class methods (or dedented `def m(self, ...)` snippets)!
    """
    old_clean = normalize_partial_source(old_source)
    new_clean = normalize_partial_source(new_source)

    old_tx = transform_for_symbolic_verification(
        old_clean,
        target_fn_name=target_fn_name,
        include_baseline_contracts=False,
    )
    new_tx = transform_for_symbolic_verification(
        new_clean,
        target_fn_name=target_fn_name,
        include_baseline_contracts=False,
    )

    def _namespace_module(code: str, prefix: str, entry_name: str, cls_name: str) -> tuple[str, str]:
        target_new_entry = f"{prefix}_{entry_name}"
        target_new_cls = f"{prefix}_{cls_name}" if cls_name else ""

        class _Namespacer(cst.CSTTransformer):
            def leave_ClassDef(self, original_node: cst.ClassDef, updated_node: cst.ClassDef) -> cst.ClassDef:
                if cls_name and original_node.name.value == cls_name:
                    return updated_node.with_changes(name=cst.Name(target_new_cls))
                return updated_node

            def leave_FunctionDef(
                self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
            ) -> cst.FunctionDef:
                if original_node.name.value == entry_name:
                    return updated_node.with_changes(name=cst.Name(target_new_entry))
                return updated_node

            def leave_Name(self, original_node: cst.Name, updated_node: cst.Name) -> cst.Name:
                if cls_name and original_node.value == cls_name:
                    return updated_node.with_changes(value=target_new_cls)
                return updated_node

        ns_code = cst.parse_module(code).visit(_Namespacer()).code
        return ns_code, target_new_entry

    old_mod_code, old_alias = _namespace_module(
        old_tx.transformed_code, "_pylogicaudit_old", old_tx.entry_function_name, old_tx.class_name
    )
    new_mod_code, new_alias = _namespace_module(
        new_tx.transformed_code, "_pylogicaudit_new", new_tx.entry_function_name, new_tx.class_name
    )

    new_entry_info = inspect_function_signature(new_tx.transformed_code, new_tx.entry_function_name)
    old_entry_info = inspect_function_signature(old_tx.transformed_code, old_tx.entry_function_name)
    old_param_set = set(old_entry_info.param_names)

    # Also handle standalone `def m(self, x: int)` snippet extracted from Git diff without its enclosing class!
    raw_new_tree = ast.parse(new_clean)
    needs_dummy_self = False
    if not new_tx.class_name:
        fn_ast, _ = _locate_target_ast_node(raw_new_tree, target_fn_name)
        if fn_ast.args.args and fn_ast.args.args[0].arg == "self":
            needs_dummy_self = True

    sig_parts: list[str] = []
    new_call_args: list[str] = []
    old_call_args: list[str] = []

    for p in new_entry_info.parameters:
        ann = p.annotation if p.annotation else _infer_type_from_literal_str("", p.name)
        sig_parts.append(f"{p.name}: {ann}")
        new_call_args.append(f"{p.name}={p.name}")
        if p.name in old_param_set:
            old_call_args.append(f"{p.name}={p.name}")

    dummy_self_setup = ""
    if needs_dummy_self:
        dummy_self_setup = "    _self = _PyLogicAutoStub('self')\n"
        new_call_args.insert(0, "_self")
        old_call_args.insert(0, "_self")

    short_label = re.sub(r"[^a-zA-Z0-9_]", "_", new_tx.qualname)
    harness = (
        "import icontract\n\n"
        f"{_AUTO_STUB_CLASS_DEF}\n"
        f"{old_mod_code}\n\n"
        f"{new_mod_code}\n\n"
        '@icontract.ensure(lambda result: result is True, "Refactored function/method must remain semantically equivalent")\n'
        f"def verify_equivalence_{short_label}({', '.join(sig_parts)}) -> bool:\n"
        f"{dummy_self_setup}"
        "    try:\n"
        f"        old_res = {old_alias}({', '.join(old_call_args)})\n"
        "        old_exc = None\n"
        "    except Exception as exc:\n"
        "        old_res = None\n"
        "        old_exc = type(exc)\n"
        "    try:\n"
        f"        new_res = {new_alias}({', '.join(new_call_args)})\n"
        "        new_exc = None\n"
        "    except Exception as exc:\n"
        "        new_res = None\n"
        "        new_exc = type(exc)\n"
        "    if old_exc is not None or new_exc is not None:\n"
        "        return old_exc is new_exc\n"
        "    return old_res == new_res\n"
    )
    return harness


def write_and_load_module(source_code: str, file_path: str | Path, module_name: str = "_pylogicaudit_mod") -> ModuleType:
    """
    Write transformed source code to disk and dynamically import it so both
    `icontract` (`inspect.findsource`) and `CrossHair` have real file line numbers.
    """
    target = Path(file_path)
    target.write_text(source_code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(module_name, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod
