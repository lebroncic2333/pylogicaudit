"""Example 2: URL slugifier violating its trailing-hyphen postcondition on truncation."""


def slugify_url(text: str, max_length: int = 0) -> str:
    """Convert string into clean URL slug.
    Output never starts or ends with '-' and respects max_length.
    """
    cleaned = text.strip("-")
    if max_length > 0:
        cleaned = cleaned[:max_length]
    return cleaned
