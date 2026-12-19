"""
Module 1A: PEP Specification Crawler & Typing Contract Knowledge Base
=====================================================================
Uses `urllib.robotparser`, `requests`, `BeautifulSoup4` (`bs4`), and `sqlite3`
to scrape https://peps.python.org/numerical/ and build a structured database
of Python Enhancement Proposals (especially Typing & Contract PEPs that govern
modern Python APIs and AI Agent Tool Schemas).
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
import re
import sqlite3
from typing import Iterable
import urllib.robotparser

import bs4
import requests

PEP_NUMERICAL_URL = "https://peps.python.org/numerical/"
PEP_ROBOTS_URL = "https://peps.python.org/robots.txt"
DEFAULT_USER_AGENT = "PyLogicAudit-Academic-Crawler/1.0 (+https://github.com/lebroncic2333/pylogicaudit)"

# Core PEPs linking Python Typing / Contracts to automated icontract synthesis
TYPING_AND_CONTRACT_PEP_RULES: dict[int, dict[str, str]] = {
    316: {
        "category": "contract",
        "feature": "Programming by Contract for Python (pre/post conditions in docstrings)",
        "contract_rule": "Extract @icontract.require / @icontract.ensure from docstring pre/post clauses",
    },
    484: {
        "category": "typing",
        "feature": "Type Hints (List, Dict, Optional, Union, Callable)",
        "contract_rule": "Generate isinstance() preconditions and return-type postconditions",
    },
    526: {
        "category": "typing",
        "feature": "Syntax for Variable Annotations",
        "contract_rule": "Enforce class/dataclass field invariants across mutations",
    },
    544: {
        "category": "typing",
        "feature": "Protocols: Structural subtyping (duck typing)",
        "contract_rule": "Generate hasattr() structural capability preconditions",
    },
    585: {
        "category": "typing",
        "feature": "Type Hinting Generics In Standard Collections (list[int], dict[str, int])",
        "contract_rule": "Generate element-wise container invariants via all(...)",
    },
    586: {
        "category": "typing",
        "feature": "Literal Types (Literal['read', 'write'])",
        "contract_rule": "Compile Literal[...] directly into @icontract.require(lambda x: x in (...))",
    },
    589: {
        "category": "typing",
        "feature": "TypedDict: Type Hints for Dictionaries with a Fixed Set of Keys",
        "contract_rule": "Generate required dictionary key & value-type preconditions",
    },
    593: {
        "category": "ai_schema",
        "feature": "Flexible function and variable annotations (Annotated[T, metadata])",
        "contract_rule": "Bridge Pydantic/MCP Field(gt=, max_length=, pattern=) into Z3-checkable contracts",
    },
    604: {
        "category": "typing",
        "feature": "Allow writing union types as X | Y",
        "contract_rule": "Synthesize disjunctive preconditions (A or B) and explicit None-safety checks",
    },
    695: {
        "category": "typing",
        "feature": "Type Parameter Syntax (def func[T](x: T) -> T)",
        "contract_rule": "Enforce parametric type preservation between input and return value",
    },
    727: {
        "category": "ai_schema",
        "feature": "Documentation Metadata in Typing (Annotated[..., Doc(...)])",
        "contract_rule": "Feed inline Doc() natural-language semantics into LLM contract synthesizer",
    },
}


@dataclass
class PepRecord:
    """Structured representation of a single Python Enhancement Proposal."""

    number: int
    title: str
    authors: str
    status_code: str
    url: str
    is_typing_or_contract: bool = False
    category: str = "general"
    contract_rule: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def check_robots_permission(
    target_url: str = PEP_NUMERICAL_URL,
    robots_url: str = PEP_ROBOTS_URL,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 5.0,
) -> bool:
    """Respect robots.txt before scraping (as taught in Lecture 6)."""
    rp = urllib.robotparser.RobotFileParser()
    try:
        resp = requests.get(robots_url, headers={"User-Agent": user_agent}, timeout=timeout)
        if resp.status_code == 200:
            rp.parse(resp.text.splitlines())
            return rp.can_fetch(user_agent, target_url)
    except requests.RequestException:
        # If robots.txt is unreachable, default to cautious true for public PEP index
        return True
    return True


def parse_pep_numerical_html(html_text: str, base_url: str = "https://peps.python.org/") -> list[PepRecord]:
    """
    Parse the HTML of https://peps.python.org/numerical/ using BeautifulSoup4.
    Extracts every PEP row from the numerical index table and enriches typing/contract PEPs.
    """
    soup = bs4.BeautifulSoup(html_text, "html.parser")
    records_by_num: dict[int, PepRecord] = {}

    for table in soup.find_all("table"):
        tbody = table.find("tbody") or table
        for row in tbody.find_all("tr"):
            cells = row.find_all(["td", "th"])
            if len(cells) < 3:
                continue

            # Numerical index typically has: [Type/Status abbr, PEP Number link, Title, Authors]
            num_cell_idx = -1
            pep_num = None
            pep_href = ""

            for idx, cell in enumerate(cells[:3]):
                text = cell.get_text(strip=True)
                if re.fullmatch(r"\d{1,4}", text):
                    pep_num = int(text)
                    num_cell_idx = idx
                    link_tag = cell.find("a")
                    if link_tag and link_tag.get("href"):
                        href = str(link_tag["href"]).lstrip("./")
                        pep_href = href if href.startswith("http") else f"{base_url.rstrip('/')}/{href.lstrip('/')}"
                    break

            if pep_num is None:
                continue

            status_code = cells[0].get_text(strip=True) if num_cell_idx > 0 else ""
            title_idx = num_cell_idx + 1
            if title_idx >= len(cells):
                continue

            title = cells[title_idx].get_text(" ", strip=True)
            if not pep_href:
                link_tag = cells[title_idx].find("a")
                if link_tag and link_tag.get("href"):
                    href = str(link_tag["href"]).lstrip("./")
                    pep_href = href if href.startswith("http") else f"{base_url.rstrip('/')}/{href.lstrip('/')}"
                else:
                    pep_href = f"https://peps.python.org/pep-{pep_num:04d}/"

            authors = cells[title_idx + 1].get_text(" ", strip=True) if (title_idx + 1) < len(cells) else ""

            rule_meta = TYPING_AND_CONTRACT_PEP_RULES.get(pep_num)
            keyword_hit = bool(
                re.search(r"\b(type|typing|annotation|annotated|literal|protocol|contract|generic)\b", title, re.I)
            )
            is_relevant = (rule_meta is not None) or keyword_hit
            category = rule_meta["category"] if rule_meta else ("typing" if keyword_hit else "general")
            contract_rule = (
                rule_meta["contract_rule"]
                if rule_meta
                else ("Infer static type constraints from function signature" if keyword_hit else "")
            )

            records_by_num[pep_num] = PepRecord(
                number=pep_num,
                title=title,
                authors=authors,
                status_code=status_code,
                url=pep_href,
                is_typing_or_contract=is_relevant,
                category=category,
                contract_rule=contract_rule,
            )

    return [records_by_num[k] for k in sorted(records_by_num)]


def get_builtin_seed_peps() -> list[PepRecord]:
    """Offline fallback seed knowledge base so PyLogicAudit works even without internet."""
    seeds: list[PepRecord] = []
    for num, meta in sorted(TYPING_AND_CONTRACT_PEP_RULES.items()):
        seeds.append(
            PepRecord(
                number=num,
                title=meta["feature"],
                authors="Python Core Typing & Community",
                status_code="SF" if num != 316 else "SD",
                url=f"https://peps.python.org/pep-{num:04d}/",
                is_typing_or_contract=True,
                category=meta["category"],
                contract_rule=meta["contract_rule"],
            )
        )
    return seeds


class PepKnowledgeBase:
    """SQLite-backed storage and query layer for scraped PEP specifications."""

    def __init__(self, db_path: str | Path = ".pylogicaudit_cache/pylogicaudit.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pep_specs (
                    number INTEGER PRIMARY KEY,
                    title TEXT NOT NULL,
                    authors TEXT,
                    status_code TEXT,
                    url TEXT,
                    is_typing_or_contract INTEGER NOT NULL DEFAULT 0,
                    category TEXT,
                    contract_rule TEXT
                )
                """
            )
            conn.commit()

    def save_records(self, records: Iterable[PepRecord]) -> int:
        rows = [
            (
                r.number,
                r.title,
                r.authors,
                r.status_code,
                r.url,
                1 if r.is_typing_or_contract else 0,
                r.category,
                r.contract_rule,
            )
            for r in records
        ]
        if not rows:
            return 0
        with closing(self._connect()) as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO pep_specs
                (number, title, authors, status_code, url, is_typing_or_contract, category, contract_rule)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            conn.commit()
        return len(rows)

    def sync_from_web(self, timeout: float = 10.0) -> tuple[int, str]:
        """
        Scrape live https://peps.python.org/numerical/ into SQLite.
        Falls back cleanly to builtin seed PEPs if network is unavailable.
        Returns (saved_count, source_label).
        """
        if check_robots_permission(timeout=min(timeout, 4.0)):
            try:
                resp = requests.get(
                    PEP_NUMERICAL_URL,
                    headers={"User-Agent": DEFAULT_USER_AGENT},
                    timeout=timeout,
                )
                resp.raise_for_status()
                records = parse_pep_numerical_html(resp.text)
                if records:
                    count = self.save_records(records)
                    return count, "live:peps.python.org"
            except requests.RequestException:
                pass

        seeds = get_builtin_seed_peps()
        count = self.save_records(seeds)
        return count, "offline:builtin_seed"

    def get_typing_contract_peps(self) -> list[PepRecord]:
        """Return all PEPs relevant to Typing, Contracts, and AI Tool Schemas."""
        with closing(self._connect()) as conn:
            cur = conn.execute(
                """
                SELECT number, title, authors, status_code, url,
                       is_typing_or_contract, category, contract_rule
                FROM pep_specs
                WHERE is_typing_or_contract = 1
                ORDER BY number ASC
                """
            )
            return [
                PepRecord(
                    number=row["number"],
                    title=row["title"],
                    authors=row["authors"],
                    status_code=row["status_code"],
                    url=row["url"],
                    is_typing_or_contract=bool(row["is_typing_or_contract"]),
                    category=row["category"],
                    contract_rule=row["contract_rule"],
                )
                for row in cur.fetchall()
            ]

    def summary_stats(self) -> dict[str, int]:
        with closing(self._connect()) as conn:
            total = conn.execute("SELECT COUNT(*) FROM pep_specs").fetchone()[0]
            relevant = conn.execute(
                "SELECT COUNT(*) FROM pep_specs WHERE is_typing_or_contract = 1"
            ).fetchone()[0]
            ai_schema = conn.execute(
                "SELECT COUNT(*) FROM pep_specs WHERE category = 'ai_schema'"
            ).fetchone()[0]
        return {
            "total_peps": int(total),
            "typing_and_contract_peps": int(relevant),
            "ai_schema_peps": int(ai_schema),
        }
