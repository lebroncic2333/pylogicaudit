"""Allow running the local MCP server via `python -m mcp_server`."""

from __future__ import annotations

import sys

from mcp_server.server import main

if __name__ == "__main__":
    sys.exit(main())
