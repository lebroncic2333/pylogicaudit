"""Example 5: Multi-line requests response flow with hidden KeyError."""

import requests


def fetch_user_age(url: str) -> int:
    """Fetch user profile JSON and compute age in 2026."""
    resp = requests.get(url, timeout=5)
    if resp.status_code != 200:
        return -1
    data = resp.json()
    return 2026 - data["birth_year"]
