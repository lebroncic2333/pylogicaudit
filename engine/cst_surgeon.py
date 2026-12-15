"""
Module 2: AST Signature Inspector & LibCST Program Transformation Surgeon
=========================================================================
Implements lossless source-to-source Python transformations using `ast` and `libcst`:
  1. Inspects function signatures, PEP 484/586/593/604 type annotations, and docstrings
     to synthesize baseline type/range/AI-security contracts.
  2. Performs **Symbolic Auto-Mocking (Side-Effect Isolation)**: rewrites blocking
     external HTTP/file calls (`requests.get(...).json()`, `Path.read_text()`, `open().read()`)
     and `async/await` wrappers into pure symbolic parameters controllable by CrossHair/Z3.
  3. Validates candidate boolean predicates via `ast`, auto-binds exact `lambda` parameter
     lists required by `icontract`, and losslessly weaves `@icontract.require` / `@ensure`
     decorators onto target functions via `LibCST`.
  4. Synthesizes **Differential Equivalence Harnesses** comparing `(old_fn, new_fn)` for
     historical Git refactoring commits or AI-refactored code verification.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import importlib.util
from pathlib import Path
import re
import sys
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
    """Extracted metadata for a single function parameter."""

    name: str
    annotation: str
    has_default: bool
    default_repr: str = ""


@dataclass
class FunctionInspection:
    """Detailed static AST inspection of a target Python function."""

    name: str
    is_async: bool
    is_ai_tool: bool
    docstring: str
    return_annotation: str
    parameters: list[ParameterInfo]
    detected_io_calls: list[str]
    uses_path_or_file: bool
    uses_subprocess: bool
    baseline_contracts: list[ContractSpec]

    @property
    def param_names(self) -> list[str]:
        return [p.name for p in self.parameters]


@dataclass
class TransformationResult:
    """Output of LibCST symbolic I/O isolation + `@icontract` weaving."""

    target_function: str
    original_code: str
    transformed_code: str
    injected_mock_params: list[ParameterInfo]
    applied_contracts: list[ContractSpec]
    rejected_contracts: list[tuple[str, str]]  # (expr, rejection_reason)
    was_async_unwrapped: bool
    stripped_decorators: list[str]
    stubbed_imports: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_function": self.target_function,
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


def inspect_function_signature(source_code: str, target_fn_name: str | None = None) -> FunctionInspection:
    """
    Analyze a target function in `source_code` via `ast` and derive baseline
    PEP 484 / 586 (`Literal`) / 593 (`Annotated`) & AI-tool security contracts.
    If `target_fn_name` is None, inspects the first top-level function in `source_code`.
    """
    tree = ast.parse(source_code)
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if target_fn_name is None or node.name == target_fn_name:
                fn_node = node
                break

    if fn_node is None:
        raise ValueError(f"Function '{target_fn_name or '<any>'}' not found in source code.")

    params: list[ParameterInfo] = []
    pos_args = [a for a in fn_node.args.args if a.arg not in {"self", "cls"}]
    defaults = fn_node.args.defaults
    default_offset = len(pos_args) - len(defaults)

    for idx, arg in enumerate(pos_args):
        ann_str = ast.unparse(arg.annotation) if arg.annotation is not None else ""
        has_def = idx >= default_offset
        def_repr = ast.unparse(defaults[idx - default_offset]) if has_def else ""
        params.append(
            ParameterInfo(
                name=arg.arg,
                annotation=ann_str,
                has_default=has_def,
                default_repr=def_repr,
            )
        )

    ret_ann = ast.unparse(fn_node.returns) if fn_node.returns is not None else ""
    docstring = ast.get_docstring(fn_node) or ""

    dec_names = []
    for dec in fn_node.decorator_list:
        raw_dec = ast.unparse(dec.func if isinstance(dec, ast.Call) else dec)
        dec_names.append(raw_dec)
    is_ai_tool = any(
        d == "tool" or d.endswith(".tool") or d == "function_tool" for d in dec_names
    )

    io_calls: set[str] = set()
    uses_path = False
    uses_subproc = False

    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Call):
            call_txt = ast.unparse(sub.func)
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

    baseline = _synthesize_pep_and_security_contracts(
        fn_name=fn_node.name,
        params=params,
        ret_ann=ret_ann,
        is_ai_tool=is_ai_tool,
        uses_path=uses_path,
        uses_subproc=uses_subproc,
    )

    return FunctionInspection(
        name=fn_node.name,
        is_async=isinstance(fn_node, ast.AsyncFunctionDef),
        is_ai_tool=is_ai_tool,
        docstring=docstring,
        return_annotation=ret_ann,
        parameters=params,
        detected_io_calls=sorted(io_calls),
        uses_path_or_file=uses_path,
        uses_subprocess=uses_subproc,
        baseline_contracts=baseline,
    )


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
        # PEP 586: Literal['a', 'b'] -> @icontract.require(lambda x: x in ('a', 'b'))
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

        # PEP 593: Annotated[int, Field(gt=0, le=100)] / metadata constraints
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

        # AI Tool Security Guard: Path Traversal / Null-byte check on returned or processed paths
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

    # PEP 484 non-None return postcondition when return annotation explicitly excludes None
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
    """
    Parse `contract.expr` with `ast` to ensure:
      1. It is a single syntactically valid Python expression (not statements/imports/exec).
      2. Every free variable referenced in the expression belongs strictly to:
         - `allowed_params` (for `require`), or `allowed_params + ['result']` (for `ensure`),
         - or `SAFE_CONTRACT_BUILTINS` / `extra_callable_names` (e.g. function name itself for idempotency).
      3. Automatically populates `contract.bound_args` in deterministic parameter order
         so `@icontract` never crashes with `TypeError: unexpected argument` or `NameError`.
    """
    if contract.kind not in {"require", "ensure"}:
        return None, f"Unsupported contract kind: {contract.kind}"

    expr_str = contract.expr.strip()
    # Strip accidental leading `lambda ...:` if an LLM returned a full lambda instead of body
    if expr_str.startswith("lambda"):
        _, sep, body = expr_str.partition(":")
        if not sep:
            return None, "Malformed lambda expression"
        expr_str = body.strip()

    try:
        parsed = ast.parse(expr_str, mode="eval")
    except SyntaxError as exc:
        return None, f"SyntaxError in contract expression: {exc.msg}"

    # Collect local comprehension / lambda target variables inside the expression so they aren't flagged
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

    bound_spec = ContractSpec(
        kind=contract.kind,
        expr=expr_str,
        description=contract.description,
        source=contract.source,
        bound_args=ordered_bound,
    )
    return bound_spec, ""


class _SymbolicIOAndContractTransformer(cst.CSTTransformer):
    """
    LibCST surgery transformer operating on a target function:
      - Unwraps `async def` & `await` when `unwrap_async=True`
      - Strips external framework decorators (`@mcp.tool()`, `@app.post()`, etc.)
      - Replaces blocking HTTP/File I/O expressions with injected symbolic mock parameters
      - Fills missing PEP 484 parameter type annotations (required by CrossHair!)
      - Prepends validated `@icontract.require` / `@icontract.ensure` decorators
    """

    def __init__(
        self,
        target_fn_name: str,
        enable_io_mock: bool = True,
        unwrap_async: bool = True,
        strip_framework_decorators: bool = True,
        default_untyped_annotation: str = "str",
    ) -> None:
        self.target_fn_name = target_fn_name
        self.enable_io_mock = enable_io_mock
        self.unwrap_async = unwrap_async
        self.strip_framework_decorators = strip_framework_decorators
        self.default_untyped_annotation = default_untyped_annotation

        self._inside_target = False
        self._nested_depth = 0
        self.injected_mocks: dict[str, ParameterInfo] = {}
        self.was_async_unwrapped = False
        self.stripped_decorators: list[str] = []
        self.final_param_names: list[str] = []

        # Populated in two passes or via callback once final mock params are known
        self.pending_contracts: list[ContractSpec] = []
        self.applied_contracts: list[ContractSpec] = []
        self.rejected_contracts: list[tuple[str, str]] = []

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool | None:
        if not self._inside_target and node.name.value == self.target_fn_name:
            self._inside_target = True
            self._nested_depth = 0
            return True
        if self._inside_target:
            self._nested_depth += 1
        return True

    def leave_Await(self, original_node: cst.Await, updated_node: cst.Await) -> cst.BaseExpression:
        if self._inside_target and self._nested_depth == 0 and self.unwrap_async:
            return updated_node.expression
        return updated_node

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.BaseExpression:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return updated_node

        code_txt = cst.Module([]).code_for_node(updated_node).strip()

        # Pattern 1: requests.get(...).json() / httpx.get(...).json()
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\b.*\.json\(\s*\)$", code_txt):
            mock_name = "_mock_http_json"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(
                    name=mock_name,
                    annotation="dict[str, list[int]]",
                    has_default=False,
                ),
            )
            return cst.Name(mock_name)

        # Pattern 2: open(...).read() / Path(...).read_text(...)
        if re.match(r"^(open\(.*\)\.read\(\s*\)|.*\.read_text\(.*\))$", code_txt):
            mock_name = "_mock_file_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(
                    name=mock_name,
                    annotation="str",
                    has_default=False,
                ),
            )
            return cst.Name(mock_name)

        return updated_node

    def leave_Attribute(
        self, original_node: cst.Attribute, updated_node: cst.Attribute
    ) -> cst.BaseExpression:
        if not (self._inside_target and self._nested_depth == 0 and self.enable_io_mock):
            return updated_node

        code_txt = cst.Module([]).code_for_node(updated_node).strip()
        # Pattern 3: requests.get(...).text / httpx.get(...).text
        if re.match(r"^(requests|httpx)\.(get|post|put|delete|request)\(.*\)\.text$", code_txt):
            mock_name = "_mock_http_text"
            self.injected_mocks.setdefault(
                mock_name,
                ParameterInfo(
                    name=mock_name,
                    annotation="str",
                    has_default=False,
                ),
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

        # 1. Unwrap `async def` -> `def` if enabled
        asynchronous = updated_node.asynchronous
        if asynchronous is not None and self.unwrap_async:
            asynchronous = None
            self.was_async_unwrapped = True

        # 2. Ensure all existing parameters have PEP 484 type annotations (needed for CrossHair)
        #    and append any newly created symbolic I/O mock parameters!
        new_params_without_default: list[cst.Param] = []
        new_params_with_default: list[cst.Param] = []

        for p in updated_node.params.params:
            p_name = p.name.value
            ann = p.annotation
            if ann is None and p_name not in {"self", "cls"}:
                inferred_type = _infer_type_from_param_name_or_default(
                    p_name, p.default, fallback=self.default_untyped_annotation
                )
                ann = cst.Annotation(annotation=cst.parse_expression(inferred_type))
            rebuilt_p = p.with_changes(annotation=ann)
            if rebuilt_p.default is None:
                new_params_without_default.append(rebuilt_p)
            else:
                new_params_with_default.append(rebuilt_p)

        # Inject symbolic mock parameters right before parameters that carry defaults
        # so Python's "non-default argument follows default argument" SyntaxError never occurs!
        for mock_info in self.injected_mocks.values():
            mock_param = cst.Param(
                name=cst.Name(mock_info.name),
                annotation=cst.Annotation(
                    annotation=cst.parse_expression(mock_info.annotation)
                ),
            )
            new_params_without_default.append(mock_param)

        merged_params_list = new_params_without_default + new_params_with_default
        self.final_param_names = [
            p.name.value for p in merged_params_list if p.name.value not in {"self", "cls"}
        ]
        updated_params = updated_node.params.with_changes(params=merged_params_list)

        # 3. Strip external framework decorators (@mcp.tool(), etc.) if requested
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

        # 4. Validate, deduplicate, and weave `@icontract` decorators!
        seen_keys: set[tuple[str, str]] = set()
        contract_decorators: list[cst.Decorator] = []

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
    """Heuristic PEP 484 type inference when an open-source parameter lacks annotations."""
    if default_expr is not None:
        raw = cst.Module([]).code_for_node(default_expr).strip()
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
    if any(k in low for k in ("count", "limit", "idx", "index", "num", "size", "len", "max_", "min_", "top_k")):
        return "int"
    if any(k in low for k in ("ratio", "rate", "score", "weight", "price")):
        return "float"
    if low.startswith(("is_", "has_", "enable_", "allow_")):
        return "bool"
    if any(k in low for k in ("items", "nums", "scores", "values", "rows")):
        return "list[int]"
    return fallback


def _ensure_icontract_import(module: cst.Module) -> cst.Module:
    """Insert `import icontract` cleanly after any module docstring / `__future__` imports."""
    for stmt in module.body:
        if isinstance(stmt, cst.SimpleStatementLine):
            for small in stmt.body:
                if isinstance(small, cst.Import):
                    for alias in small.names:
                        if cst.Module([]).code_for_node(alias.name).strip() == "icontract":
                            return module

    import_stmt = cst.parse_statement("import icontract\n")
    insert_pos = 0

    for idx, stmt in enumerate(module.body):
        # Skip module docstring
        if idx == 0 and isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1:
            if isinstance(stmt.body[0], cst.Expr) and isinstance(
                stmt.body[0].value, (cst.SimpleString, cst.ConcatenatedString)
            ):
                insert_pos = 1
                continue
        # Skip `from __future__ import ...`
        if isinstance(stmt, cst.SimpleStatementLine):
            code = cst.Module([]).code_for_node(stmt).strip()
            if code.startswith("from __future__ import"):
                insert_pos = idx + 1
                continue
        break

    new_body = [*module.body[:insert_pos], import_stmt, *module.body[insert_pos:]]
    return module.with_changes(body=new_body)


def _is_module_available(top_level_pkg: str) -> bool:
    """Return True if a Python top-level module/package can be resolved in current env."""
    if not top_level_pkg:
        return False
    if top_level_pkg in sys.builtin_module_names or top_level_pkg in sys.modules:
        return True
    try:
        return importlib.util.find_spec(top_level_pkg) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


class _MissingImportStubber(cst.CSTTransformer):
    """
    Rewrites unresolvable `import ...` and `from ... import ...` statements in partial
    or unfinished engineering `.py` files into lightweight `_VeriPyAutoStub` placeholders
    so the file can be loaded and formally verified without `ModuleNotFoundError`.
    """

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
                            f"{bname} = _VeriPyAutoStub({bname!r})  # Auto-stubbed missing import\n"
                        )
                    )
            return cst.FlattenSentinel(replacements)

        if isinstance(stmt, cst.ImportFrom):
            # Relative imports (`from .foo import bar`) or missing external packages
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
                            f"{bind_name} = _VeriPyAutoStub({bind_name!r})  # Auto-stubbed from {label}\n"
                        )
                    )
            return cst.FlattenSentinel(replacements) if replacements else cst.parse_statement("pass\n")

        return updated_node


_AUTO_STUB_CLASS_DEF = (
    "class _VeriPyAutoStub:\n"
    '    """Placeholder for unresolvable imports in partial/unfinished Python files."""\n'
    "    def __init__(self, name='stub'): self._name = name\n"
    "    def __getattr__(self, item): return _VeriPyAutoStub(f'{self._name}.{item}')\n"
    "    def __call__(self, *args, **kwargs): return _VeriPyAutoStub(f'{self._name}()')\n"
)


def _inject_auto_stub_class(module: cst.Module) -> cst.Module:
    """Insert `_VeriPyAutoStub` helper class right after docstring and `__future__` imports."""
    if "_VeriPyAutoStub" in module.code and "class _VeriPyAutoStub" in module.code:
        return module
    stub_stmt = cst.parse_statement(_AUTO_STUB_CLASS_DEF)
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
    return module.with_changes(body=[*module.body[:insert_pos], stub_stmt, *module.body[insert_pos:]])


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
    End-to-end LibCST surgery pipeline:
      1. Inspects target function via `ast`.
      2. Merges PEP/security baseline contracts + LLM/custom `extra_contracts`.
      3. Optionally stubs unresolvable imports in partial/unfinished `.py` files.
      4. Runs `_SymbolicIOAndContractTransformer` to isolate external I/O, unwrap async,
         strip unresolvable framework decorators, and weave validated `@icontract` predicates.
      5. Injects `import icontract` losslessly.
    """
    inspection = inspect_function_signature(source_code, target_fn_name=target_fn_name)
    candidates: list[ContractSpec] = []
    if include_baseline_contracts:
        candidates.extend(inspection.baseline_contracts)
    if extra_contracts:
        candidates.extend(extra_contracts)

    cst_mod = cst.parse_module(source_code)
    stubbed_imports: list[str] = []

    if auto_stub_missing_imports:
        stubber = _MissingImportStubber()
        cst_mod = cst_mod.visit(stubber)
        stubbed_imports = stubber.stubbed_modules
        if stubbed_imports:
            cst_mod = _inject_auto_stub_class(cst_mod)

    transformer = _SymbolicIOAndContractTransformer(
        target_fn_name=inspection.name,
        enable_io_mock=enable_io_mock,
        unwrap_async=unwrap_async,
        strip_framework_decorators=strip_framework_decorators,
    )
    transformer.pending_contracts = candidates

    modified_mod = cst_mod.visit(transformer)
    if transformer.applied_contracts:
        modified_mod = _ensure_icontract_import(modified_mod)

    return TransformationResult(
        target_function=inspection.name,
        original_code=source_code,
        transformed_code=modified_mod.code,
        injected_mock_params=list(transformer.injected_mocks.values()),
        applied_contracts=transformer.applied_contracts,
        rejected_contracts=transformer.rejected_contracts,
        was_async_unwrapped=transformer.was_async_unwrapped,
        stripped_decorators=transformer.stripped_decorators,
        stubbed_imports=stubbed_imports,
    )


def build_differential_harness(
    old_source: str,
    new_source: str,
    target_fn_name: str | None = None,
) -> str:
    """
    Synthesize a self-contained Python module with an `@icontract.ensure` differential
    equivalence harness comparing `_veripy_old_<fn>` vs `_veripy_new_<fn>` across all
    symbolic inputs (for auditing refactoring / AI-optimized code!).
    """
    old_info = inspect_function_signature(old_source, target_fn_name=target_fn_name)
    new_info = inspect_function_signature(new_source, target_fn_name=target_fn_name)

    def _rename_fn(src: str, orig_name: str, new_name: str) -> str:
        class _Renamer(cst.CSTTransformer):
            def leave_FunctionDef(
                self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
            ) -> cst.FunctionDef:
                if original_node.name.value == orig_name:
                    kept_decs = []
                    for dec in updated_node.decorators:
                        d_txt = cst.Module([]).code_for_node(dec.decorator).strip()
                        if "tool" not in d_txt:
                            kept_decs.append(dec)
                    return updated_node.with_changes(
                        name=cst.Name(new_name),
                        asynchronous=None,
                        decorators=kept_decs,
                    )
                return updated_node

        return cst.parse_module(src).visit(_Renamer()).code

    old_alias = f"_veripy_old_{old_info.name}"
    new_alias = f"_veripy_new_{new_info.name}"

    renamed_old = _rename_fn(old_source, old_info.name, old_alias)
    renamed_new = _rename_fn(new_source, new_info.name, new_alias)

    sig_parts: list[str] = []
    call_args: list[str] = []
    for p in new_info.parameters:
        ann = p.annotation if p.annotation else _infer_type_from_param_name_or_default(p.name, None)
        sig_parts.append(f"{p.name}: {ann}")
        call_args.append(p.name)

    sig_str = ", ".join(sig_parts)
    call_str = ", ".join(call_args)

    harness = (
        "import icontract\n\n"
        f"{renamed_old}\n\n"
        f"{renamed_new}\n\n"
        '@icontract.ensure(lambda result: result is True, "Refactored function must remain semantically equivalent to original")\n'
        f"def verify_equivalence_{new_info.name}({sig_str}) -> bool:\n"
        "    try:\n"
        f"        old_res = {old_alias}({call_str})\n"
        "        old_exc = None\n"
        "    except Exception as exc:\n"
        "        old_res = None\n"
        "        old_exc = type(exc)\n"
        "    try:\n"
        f"        new_res = {new_alias}({call_str})\n"
        "        new_exc = None\n"
        "    except Exception as exc:\n"
        "        new_res = None\n"
        "        new_exc = type(exc)\n"
        "    if old_exc is not None or new_exc is not None:\n"
        "        return old_exc is new_exc\n"
        "    return old_res == new_res\n"
    )
    return harness


def write_and_load_module(source_code: str, file_path: str | Path, module_name: str = "_veripy_mod") -> ModuleType:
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

