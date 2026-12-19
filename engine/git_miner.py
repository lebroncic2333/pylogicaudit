"""
Module 1B: Checkout-Free Git Plumbing Object Inspector & Bug-Hotspot Miner
===========================================================================
Directly utilizes `subprocess.run(..., capture_output=True, text=True, encoding="utf-8")`
with Git plumbing & log commands taught in class:
  - `git log --all --oneline --no-abbrev-commit`
  - `git cat-file -t <40-char-sha1>`
  - `git cat-file -p <40-char-sha1>`

By walking Git's internal DAG (Commit -> Tree -> Blob) purely in memory without
running `git checkout`, this module rapidly analyzes open-source repository evolution
and ranks high-risk Python / AI-tool hotspot functions for symbolic bug hunting.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import hashlib
from pathlib import Path
import re
import subprocess
from typing import Any

from engine.sandbox import build_sanitized_subprocess_env, validate_repo_target_security

BUGFIX_KEYWORDS_RE = re.compile(
    r"\b(fix|fixed|fixes|bug|crash|error|exception|edge|overflow|cve|security|vuln|issue)\b",
    re.IGNORECASE,
)
REFACTOR_KEYWORDS_RE = re.compile(
    r"\b(refactor|perf|optimize|simplify|clean|cleanup|rewrite)\b",
    re.IGNORECASE,
)

IO_CALL_NAMES = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.AsyncClient",
    "urllib.request.urlopen",
    "open",
    "Path.read_text",
    "Path.write_text",
    "subprocess.run",
    "subprocess.Popen",
    "os.system",
}

AI_TOOL_DECORATORS = {
    "tool",
    "mcp.tool",
    "server.tool",
    "agent.tool",
    "function_tool",
}


@dataclass
class GitCommitObject:
    """Parsed internal Git Commit object returned by `git cat-file -p <commit_sha>`."""

    sha: str
    tree_sha: str
    parents: list[str]
    author_name: str
    author_email: str
    timestamp: int
    message: str
    is_bugfix: bool
    is_refactor: bool


@dataclass
class GitTreeEntry:
    """Single row inside a Git Tree object (`<mode> <type> <sha>\t<name>`)."""

    mode: str
    obj_type: str  # "blob" or "tree"
    sha: str
    path: str


@dataclass
class FunctionProfile:
    """Static AST risk profile + historical Git evolution metrics for one Python function."""

    qualname: str
    file_path: str
    lineno: int
    end_lineno: int
    arg_names: list[str]
    has_type_hints: bool
    has_docstring: bool
    is_async: bool
    is_ai_tool: bool
    cyclomatic_complexity: int
    risky_ops_count: int  # division, modulo, indexing/slicing, subprocess
    io_calls: list[str]
    ast_hash: str
    source_code: str
    # Historical Git evolution metrics populated across commits
    commit_touches: int = 0
    bugfix_touches: int = 0
    refactor_touches: int = 0
    hotspot_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HistoricalFunctionPair:
    """Before/after pair of a function modified in a historical refactor or bug-fix commit."""

    commit_sha: str
    commit_message: str
    is_bugfix: bool
    is_refactor: bool
    file_path: str
    qualname: str
    old_source: str
    new_source: str


@dataclass
class RepoEvolutionReport:
    """Complete repository mining summary for dashboard visualization and Word report."""

    repo_path: str
    total_commits_scanned: int
    bugfix_commits_count: int
    refactor_commits_count: int
    python_files_count: int
    total_functions_analyzed: int
    top_hotspots: list[FunctionProfile] = field(default_factory=list)
    author_commit_counts: dict[str, int] = field(default_factory=dict)
    dag_edges: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["top_hotspots"] = [h.to_dict() for h in self.top_hotspots]
        return data


def resolve_repo_target(
    repo_path_or_url: str,
    cache_root: str | Path = ".pylogicaudit_cache/repos",
    clone_depth: int = 100,
) -> tuple[Path, str]:
    """
    Accept either a local Git repository path OR a remote GitHub/Git URL
    (e.g. `https://github.com/parrt/lolviz`).
    If a URL is provided, shallow-clones (or reuses cached clone) into `cache_root`.
    Returns `(local_repo_path, source_label)`.
    """
    raw = repo_path_or_url.strip()
    validate_repo_target_security(raw)
    if re.match(r"^(https?://|git@)", raw, re.IGNORECASE):
        clean_url = raw.rstrip("/")
        if clean_url.endswith(".git"):
            clean_url_no_git = clean_url[:-4]
        else:
            clean_url_no_git = clean_url
            clean_url = f"{clean_url}.git"

        parts = [p for p in re.split(r"[:/]", clean_url_no_git) if p]
        slug = "__".join(parts[-2:]) if len(parts) >= 2 else parts[-1]
        slug = re.sub(r"[^a-zA-Z0-9._-]", "_", slug)

        dest = Path(cache_root).resolve() / slug
        dest.parent.mkdir(parents=True, exist_ok=True)

        if not (dest / ".git").exists():
            proc = subprocess.run(
                ["git", "clone", "--depth", str(clone_depth), clean_url, str(dest)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
                env=build_sanitized_subprocess_env({"GIT_TERMINAL_PROMPT": "0"}),
            )
            if proc.returncode != 0 or not (dest / ".git").exists():
                raise RuntimeError(
                    f"Failed to clone remote repository '{raw}': {proc.stderr.strip()}"
                )
        return dest, f"github:{slug}"

    local_p = Path(raw).resolve()
    if not (local_p / ".git").exists():
        raise ValueError(f"Not a valid Git repository (missing .git): {local_p}")
    return local_p, f"local:{local_p.name}"


class GitPlumbingMiner:
    """
    Checkout-free Git repository miner built directly on `subprocess.run`
    and Git plumbing commands (`git log --no-abbrev-commit` & `git cat-file -p`).
    """

    def __init__(self, repo_path: str | Path) -> None:
        self.repo_path = Path(repo_path).resolve()
        if not (self.repo_path / ".git").exists():
            raise ValueError(f"Not a valid Git repository (missing .git): {self.repo_path}")

    def _run_git(self, args: list[str]) -> str:
        """Execute a Git command via subprocess.run and return UTF-8 stdout."""
        retval = subprocess.run(
            ["git", "-C", str(self.repo_path), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if retval.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {retval.stderr.strip()}")
        return retval.stdout

    def list_commit_hashes(self, max_commits: int = 200, all_branches: bool = True) -> list[tuple[str, str]]:
        """
        Run `git log [--all] --oneline --no-abbrev-commit -n <max_commits>`
        to obtain full 40-character SHA-1 hashes and one-line summaries.
        """
        cmd = ["log"]
        if all_branches:
            cmd.append("--all")
        cmd.extend(["--oneline", "--no-abbrev-commit", f"-n{max_commits}"])
        output = self._run_git(cmd)

        commits: list[tuple[str, str]] = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(" ", 1)
            sha = parts[0]
            summary = parts[1] if len(parts) > 1 else ""
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                commits.append((sha, summary))
        return commits

    def get_object_type(self, obj_sha: str) -> str:
        """Return 'commit', 'tree', 'blob', or 'tag' via `git cat-file -t`."""
        return self._run_git(["cat-file", "-t", obj_sha]).strip()

    def cat_file_pretty(self, obj_sha: str) -> str:
        """Read raw pretty-printed content of any Git object via `git cat-file -p`."""
        return self._run_git(["cat-file", "-p", obj_sha])

    def parse_commit_object(self, commit_sha: str) -> GitCommitObject:
        """
        Dissect a raw Git Commit object obtained via `git cat-file -p <commit_sha>`.
        Format of a Git commit object:
            tree <40-char-sha>
            parent <40-char-sha>   (0 or more lines)
            author Name <email> <unix_ts> <tz>
            committer Name <email> <unix_ts> <tz>
            <blank line>
            <full commit message>
        """
        raw = self.cat_file_pretty(commit_sha)
        header_part, _, message_part = raw.partition("\n\n")

        tree_sha = ""
        parents: list[str] = []
        author_name = "Unknown"
        author_email = ""
        timestamp = 0

        author_re = re.compile(r"^author\s+(.+?)\s+<([^>]*)>\s+(\d+)")

        for line in header_part.splitlines():
            if line.startswith("tree "):
                tree_sha = line.split()[1].strip()
            elif line.startswith("parent "):
                parents.append(line.split()[1].strip())
            elif line.startswith("author "):
                m = author_re.match(line)
                if m:
                    author_name = m.group(1).strip()
                    author_email = m.group(2).strip()
                    timestamp = int(m.group(3))

        msg = message_part.strip()
        return GitCommitObject(
            sha=commit_sha,
            tree_sha=tree_sha,
            parents=parents,
            author_name=author_name,
            author_email=author_email,
            timestamp=timestamp,
            message=msg,
            is_bugfix=bool(BUGFIX_KEYWORDS_RE.search(msg)),
            is_refactor=bool(REFACTOR_KEYWORDS_RE.search(msg)),
        )

    def parse_tree_object(self, tree_sha: str, prefix: str = "") -> list[GitTreeEntry]:
        """
        Recursively walk a Git Tree object via `git cat-file -p <tree_sha>`
        to list all file blobs without checking out the branch.
        """
        raw = self.cat_file_pretty(tree_sha)
        entries: list[GitTreeEntry] = []

        for line in raw.splitlines():
            if "\t" not in line:
                continue
            meta, name = line.split("\t", 1)
            meta_parts = meta.split()
            if len(meta_parts) != 3:
                continue
            mode, obj_type, sha = meta_parts
            rel_path = f"{prefix}/{name}" if prefix else name

            if obj_type == "tree":
                # Skip virtualenvs, hidden dirs, and vendored caches
                if name in {".git", "pyenv", "venv", ".venv", "node_modules", "__pycache__"}:
                    continue
                entries.extend(self.parse_tree_object(sha, prefix=rel_path))
            elif obj_type == "blob":
                entries.append(GitTreeEntry(mode=mode, obj_type=obj_type, sha=sha, path=rel_path))

        return entries

    def read_python_blobs_at_commit(
        self, commit_sha: str, include_tests: bool = False
    ) -> dict[str, tuple[str, str]]:
        """
        Return `{file_path: (blob_sha, python_source)}` for all `.py` files
        in a given commit purely in memory via `git cat-file -p`.
        """
        commit_obj = self.parse_commit_object(commit_sha)
        tree_entries = self.parse_tree_object(commit_obj.tree_sha)
        py_blobs: dict[str, tuple[str, str]] = {}

        for entry in tree_entries:
            if not entry.path.endswith(".py"):
                continue
            filename = Path(entry.path).name
            if not include_tests and (
                filename.startswith("test_")
                or filename.endswith("_test.py")
                or "/tests/" in f"/{entry.path}"
            ):
                continue
            source = self.cat_file_pretty(entry.sha)
            py_blobs[entry.path] = (entry.sha, source)

        return py_blobs

    def sample_git_object_dag(self, commit_sha: str, max_files: int = 6) -> list[dict[str, str]]:
        """
        Extract explicit Commit -> Tree -> Blob edges for Graphviz DAG visualization
        (demonstrating Git's content-addressable internal object graph).
        """
        edges: list[dict[str, str]] = []
        commit_obj = self.parse_commit_object(commit_sha)
        c_label = f"commit:{commit_sha[:8]}"
        t_label = f"tree:{commit_obj.tree_sha[:8]}"
        edges.append({"src": c_label, "dst": t_label, "relation": "root_tree"})

        for parent_sha in commit_obj.parents:
            edges.append({"src": c_label, "dst": f"commit:{parent_sha[:8]}", "relation": "parent"})

        raw_tree = self.cat_file_pretty(commit_obj.tree_sha)
        for line in raw_tree.splitlines()[:max_files]:
            if "\t" not in line:
                continue
            meta, name = line.split("\t", 1)
            _, obj_type, sha = meta.split()
            edges.append(
                {
                    "src": t_label,
                    "dst": f"{obj_type}:{sha[:8]} ({name})",
                    "relation": obj_type,
                }
            )
        return edges

    def analyze_repository_hotspots(
        self, max_commits: int = 120, top_k: int = 15
    ) -> RepoEvolutionReport:
        """
        Mine up to `max_commits` of repository history without checkout, tracking
        how often each function in the latest `HEAD` was modified and bug-fixed,
        combined with static AST complexity & risk indicators.
        """
        commit_list = self.list_commit_hashes(max_commits=max_commits, all_branches=False)
        if not commit_list:
            raise ValueError(f"Repository has no commits: {self.repo_path}")

        head_sha = commit_list[0][0]
        head_py_blobs = self.read_python_blobs_at_commit(head_sha, include_tests=False)

        # Parse all functions present at HEAD
        current_functions: dict[str, FunctionProfile] = {}
        for file_path, (_, source) in head_py_blobs.items():
            for prof in extract_functions_from_source(source, file_path=file_path):
                key = f"{file_path}::{prof.qualname}"
                current_functions[key] = prof

        # Cache blob_sha -> {qualname: ast_hash} so identical blobs across commits are parsed only ONCE!
        blob_func_hash_cache: dict[str, dict[str, str]] = {}

        def get_blob_func_hashes(blob_sha: str, file_path: str) -> dict[str, str]:
            if blob_sha not in blob_func_hash_cache:
                src = self.cat_file_pretty(blob_sha)
                funcs = extract_functions_from_source(src, file_path=file_path)
                blob_func_hash_cache[blob_sha] = {f.qualname: f.ast_hash for f in funcs}
            return blob_func_hash_cache[blob_sha]

        bugfix_commits = 0
        refactor_commits = 0
        author_counts: dict[str, int] = {}

        # Pre-index tree file->blob_sha per commit for fast parent comparison
        commit_objects: dict[str, GitCommitObject] = {}
        commit_py_blob_shas: dict[str, dict[str, str]] = {}

        for sha, _ in commit_list:
            c_obj = self.parse_commit_object(sha)
            commit_objects[sha] = c_obj
            if c_obj.is_bugfix:
                bugfix_commits += 1
            if c_obj.is_refactor:
                refactor_commits += 1
            author_counts[c_obj.author_name] = author_counts.get(c_obj.author_name, 0) + 1

            entries = self.parse_tree_object(c_obj.tree_sha)
            commit_py_blob_shas[sha] = {
                e.path: e.sha for e in entries if e.path.endswith(".py")
            }

        # Attribute historical modifications & bug-fixes at FUNCTION granularity
        for sha, _ in commit_list:
            c_obj = commit_objects[sha]
            curr_files = commit_py_blob_shas[sha]
            parent_sha = c_obj.parents[0] if c_obj.parents else None

            if parent_sha and parent_sha not in commit_py_blob_shas:
                try:
                    p_obj = self.parse_commit_object(parent_sha)
                    p_entries = self.parse_tree_object(p_obj.tree_sha)
                    commit_py_blob_shas[parent_sha] = {
                        e.path: e.sha for e in p_entries if e.path.endswith(".py")
                    }
                except RuntimeError:
                    commit_py_blob_shas[parent_sha] = {}

            parent_files = commit_py_blob_shas.get(parent_sha, {}) if parent_sha else {}

            for file_path, blob_sha in curr_files.items():
                old_blob_sha = parent_files.get(file_path)
                if old_blob_sha == blob_sha:
                    continue  # File unchanged in this commit -> O(1) skip!

                curr_func_hashes = get_blob_func_hashes(blob_sha, file_path)
                old_func_hashes = (
                    get_blob_func_hashes(old_blob_sha, file_path) if old_blob_sha else {}
                )

                for qualname, new_ast_h in curr_func_hashes.items():
                    old_ast_h = old_func_hashes.get(qualname)
                    if old_ast_h != new_ast_h:
                        key = f"{file_path}::{qualname}"
                        if key in current_functions:
                            prof = current_functions[key]
                            prof.commit_touches += 1
                            if c_obj.is_bugfix:
                                prof.bugfix_touches += 1
                            if c_obj.is_refactor:
                                prof.refactor_touches += 1

        # Compute composite Hotspot Risk Score for each function
        for prof in current_functions.values():
            score = (
                prof.bugfix_touches * 4.0
                + prof.commit_touches * 1.5
                + prof.cyclomatic_complexity * 1.2
                + prof.risky_ops_count * 1.5
                + (3.0 if prof.is_ai_tool else 0.0)
                + (1.5 if prof.has_type_hints else 0.0)
            )
            prof.hotspot_score = round(score, 2)

        ranked = sorted(
            current_functions.values(),
            key=lambda p: (p.hotspot_score, p.bugfix_touches, p.cyclomatic_complexity),
            reverse=True,
        )

        return RepoEvolutionReport(
            repo_path=str(self.repo_path),
            total_commits_scanned=len(commit_list),
            bugfix_commits_count=bugfix_commits,
            refactor_commits_count=refactor_commits,
            python_files_count=len(head_py_blobs),
            total_functions_analyzed=len(current_functions),
            top_hotspots=ranked[:top_k],
            author_commit_counts=author_counts,
            dag_edges=self.sample_git_object_dag(head_sha),
        )

    def extract_historical_function_pairs(
        self, max_commits: int = 50, limit_pairs: int = 20
    ) -> list[HistoricalFunctionPair]:
        """
        Extract `(old_source, new_source)` pairs of single functions modified in
        historical `refactor` or `fix` commits for Symbolic Differential Verification.
        """
        commit_list = self.list_commit_hashes(max_commits=max_commits, all_branches=False)
        pairs: list[HistoricalFunctionPair] = []

        for sha, _ in commit_list:
            c_obj = self.parse_commit_object(sha)
            if not c_obj.parents or not (c_obj.is_refactor or c_obj.is_bugfix):
                continue

            parent_sha = c_obj.parents[0]
            curr_entries = {
                e.path: e.sha
                for e in self.parse_tree_object(c_obj.tree_sha)
                if e.path.endswith(".py")
            }
            parent_obj = self.parse_commit_object(parent_sha)
            parent_entries = {
                e.path: e.sha
                for e in self.parse_tree_object(parent_obj.tree_sha)
                if e.path.endswith(".py")
            }

            for file_path, new_b_sha in curr_entries.items():
                old_b_sha = parent_entries.get(file_path)
                if not old_b_sha or old_b_sha == new_b_sha:
                    continue

                new_blob_src = self.cat_file_pretty(new_b_sha)
                old_blob_src = self.cat_file_pretty(old_b_sha)
                new_imports = "\n".join(
                    ln
                    for ln in new_blob_src.splitlines()
                    if ln.startswith(("import ", "from ")) and "__future__" not in ln
                )
                old_imports = "\n".join(
                    ln
                    for ln in old_blob_src.splitlines()
                    if ln.startswith(("import ", "from ")) and "__future__" not in ln
                )
                new_funcs = {
                    f.qualname: f
                    for f in extract_functions_from_source(
                        new_blob_src, file_path=file_path
                    )
                }
                old_funcs = {
                    f.qualname: f
                    for f in extract_functions_from_source(
                        old_blob_src, file_path=file_path
                    )
                }

                for qualname, new_f in new_funcs.items():
                    old_f = old_funcs.get(qualname)
                    if old_f and old_f.ast_hash != new_f.ast_hash:
                        if "." in qualname:
                            old_pair_src = old_blob_src
                            new_pair_src = new_blob_src
                        else:
                            old_pair_src = (
                                f"{old_imports}\n\n{old_f.source_code}"
                                if old_imports
                                else old_f.source_code
                            )
                            new_pair_src = (
                                f"{new_imports}\n\n{new_f.source_code}"
                                if new_imports
                                else new_f.source_code
                            )
                        pairs.append(
                            HistoricalFunctionPair(
                                commit_sha=sha,
                                commit_message=c_obj.message.splitlines()[0],
                                is_bugfix=c_obj.is_bugfix,
                                is_refactor=c_obj.is_refactor,
                                file_path=file_path,
                                qualname=qualname,
                                old_source=old_pair_src,
                                new_source=new_pair_src,
                            )
                        )
                        if len(pairs) >= limit_pairs:
                            return pairs
        return pairs


def _dotted_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def extract_functions_from_source(source: str, file_path: str = "<memory>") -> list[FunctionProfile]:
    """
    Parse Python source text with `ast` to extract function/method profiles,
    cyclomatic complexity, risky boundary operations (division/indexing),
    external I/O calls, and AI-tool decorators.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    lines = source.splitlines()
    profiles: list[FunctionProfile] = []

    def visit_scope(body: list[ast.stmt], class_prefix: str = "") -> None:
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                next_prefix = f"{class_prefix}.{stmt.name}" if class_prefix else stmt.name
                visit_scope(stmt.body, class_prefix=next_prefix)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name.startswith("__") and stmt.name.endswith("__") and stmt.name != "__call__":
                    continue
                qualname = f"{class_prefix}.{stmt.name}" if class_prefix else stmt.name
                profiles.append(_build_function_profile(stmt, qualname, file_path, lines))

    visit_scope(tree.body)
    return profiles


def _build_function_profile(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    qualname: str,
    file_path: str,
    source_lines: list[str],
) -> FunctionProfile:
    arg_names = [a.arg for a in fn_node.args.args if a.arg not in {"self", "cls"}]
    has_type_hints = bool(fn_node.returns) or any(
        a.annotation is not None for a in fn_node.args.args if a.arg not in {"self", "cls"}
    )
    has_docstring = ast.get_docstring(fn_node) is not None

    decorator_names = set()
    for dec in fn_node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        d_name = _dotted_call_name(target)
        if d_name:
            decorator_names.add(d_name)
    is_ai_tool = any(
        d in AI_TOOL_DECORATORS or d.endswith(".tool") for d in decorator_names
    )

    complexity = 1
    risky_ops = 0
    io_calls: set[str] = set()

    for sub in ast.walk(fn_node):
        if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(sub, ast.BoolOp):
            complexity += max(1, len(sub.values) - 1)
        elif isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            risky_ops += 1
        elif isinstance(sub, ast.Subscript):
            risky_ops += 1
        elif isinstance(sub, ast.Call):
            cname = _dotted_call_name(sub.func)
            if cname in IO_CALL_NAMES or cname.endswith((".read_text", ".write_text")):
                io_calls.add(cname)
            if cname.startswith("subprocess.") or cname == "os.system":
                risky_ops += 2

    lineno = getattr(fn_node, "lineno", 1)
    end_lineno = getattr(fn_node, "end_lineno", lineno)
    fn_source = "\n".join(source_lines[lineno - 1 : end_lineno])
    normalized_ast = ast.dump(fn_node, include_attributes=False)
    ast_hash = hashlib.sha256(normalized_ast.encode("utf-8")).hexdigest()[:16]

    return FunctionProfile(
        qualname=qualname,
        file_path=file_path,
        lineno=lineno,
        end_lineno=end_lineno,
        arg_names=arg_names,
        has_type_hints=has_type_hints,
        has_docstring=has_docstring,
        is_async=isinstance(fn_node, ast.AsyncFunctionDef),
        is_ai_tool=is_ai_tool,
        cyclomatic_complexity=complexity,
        risky_ops_count=risky_ops,
        io_calls=sorted(io_calls),
        ast_hash=ast_hash,
        source_code=fn_source,
    )
