"""Example 7 (AI-Refactored): drops lo > hi guard, causing silent semantic drift."""


def safe_clamp(x: int, lo: int, hi: int) -> int:
    """AI-simplified one-liner clamp."""
    return min(hi, max(lo, x))
