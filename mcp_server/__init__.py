"""
PyLogicAudit Standard Local MCP Server Package (`pylogicaudit_mcp`).
====================================================================
Exposes LibCST + icontract + CrossHair (Z3) formal symbolic verification,
AI-refactor differential equivalence checking, whole-file health auditing,
checkout-free Git hotspot mining, and PEP specification lookup over MCP (`stdio`).
"""

from __future__ import annotations

from engine import __version__
from mcp_server.server import main, mcp

__all__ = ["__version__", "main", "mcp"]
