"""Making text from people and models safe to show."""

import re
import unicodedata


def clean(text: str, limit: int = 500) -> str:
    """Drop control, bidi and other invisible characters, then truncate."""
    spaced = (" " if unicodedata.category(c) == "Zs" else c for c in str(text))
    kept = (c for c in spaced if c == " " or unicodedata.category(c)[0] not in "CZ")
    return "".join(kept)[:limit]


def asks_about(reply: str, access: str) -> bool:
    """Is there a question whether this access is right? Its name can be one sentence earlier."""
    plain = reply.replace("\u2011", "-")  # this model writes hyphens that do not break
    reader, table = access.split("/")
    said = re.split(r"(?<=[.?!])\s+|\n+", plain)
    doubt = (
        r"\b(fine|ok|okay|intended|expected|keep|remove|normal|legit\w*|confirm|should be|right)\b"
    )
    question = r"\?|\b(let me know|tell me|please)\b"
    pairs = zip(["", *said], said, strict=False)
    # "Is the plan right?" asks about something else, whatever the sentence before it was about.
    near = [(s, s if re.search(r"\bplan\b", s, re.I) else f"{before} {s}") for before, s in pairs]
    return any(
        re.search(question, s, re.I) and re.search(doubt, s, re.I)
        and reader in around and table in around
        for s, around in near
    )  # fmt: skip
