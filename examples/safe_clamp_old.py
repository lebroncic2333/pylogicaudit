"""Example 7 (Original): safe_clamp swaps bounds when lo > hi."""


def safe_clamp(x: int, lo: int, hi: int) -> int:
    """Clamp integer x into [min(lo, hi), max(lo, hi)]."""
    if lo > hi:
        lo, hi = hi, lo
    return max(lo, min(hi, x))
