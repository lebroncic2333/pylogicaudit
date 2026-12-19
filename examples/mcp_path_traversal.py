"""Example 3: AI Agent file path builder vulnerable to `../` path traversal."""

from typing import Annotated


@mcp.tool()
def resolve_agent_artifact_path(
    workspace_id: Annotated[str, "min_length=1, max_length=32"],
    rel_filepath: str,
) -> str:
    """Build sandboxed file path inside workspace directory."""
    clean_ws = workspace_id.strip("/")
    return f"/var/agent_sandbox/{clean_ws}/{rel_filepath.lstrip('/')}"
