"""Making text from people and models safe to show."""

import unicodedata


def clean(text: str, limit: int = 500) -> str:
    """Drop control, bidi and other invisible characters, then truncate."""
    kept = (c for c in str(text) if c == " " or unicodedata.category(c)[0] not in "CZ")
    return "".join(kept)[:limit]
