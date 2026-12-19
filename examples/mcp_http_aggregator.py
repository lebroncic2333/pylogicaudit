"""Example 1: Async AI/MCP HTTP tool with hidden empty-list ZeroDivisionError."""

import requests


@mcp.tool()
async def fetch_mean_score(api_url: str, top_k: int = 5) -> float:
    """Fetch remote scores from API and return average of first top_k items.
    Requires top_k > 0.
    """
    payload = await requests.get(api_url).json()
    scores = payload["scores"][:top_k]
    return sum(scores) / len(scores)
