"""
Asset versioning.

Everything under /static/ is cached for a year as immutable, so every link has
to change when the file changes. Links are written plainly in the HTML and CSS
("/static/app.js") and get a content hash added when they are served
("/static/app.js?v=3f2a91c04b"). HTML files can also include a shared part, such as
the header.
"""

import hashlib
import re
from functools import lru_cache
from pathlib import Path

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

# A /static/ link to a file, not already carrying a query string
_ASSET_LINK = re.compile(r"/static/((?:[\w-]+/)*[\w.-]+\.[a-z0-9]+)(?![\w?./-])")


def _asset_version(path: str) -> str:
    """Return a short content hash for a file under api/static, or "" if it is missing."""
    file = STATIC_DIR / path
    if not file.is_file():
        return ""
    return _hash_file(path, file.stat().st_mtime_ns)


@lru_cache(maxsize=256)
def _hash_file(path: str, _mtime: int) -> str:
    content = (STATIC_DIR / path).read_bytes()
    if path.endswith(".css"):
        # The served CSS contains versioned links itself, so its hash must cover them
        content = add_versions(content.decode("utf-8")).encode("utf-8")
    return hashlib.sha256(content).hexdigest()[:10]


# <!-- include partials/header.html -->
_INCLUDE = re.compile(r"<!-- include ([\w/.-]+) -->")


def add_versions(text: str) -> str:
    """Add ?v=<hash> to every /static/ link in a block of HTML or CSS."""

    def replace(match: re.Match[str]) -> str:
        version = _asset_version(match.group(1))
        return f"{match.group(0)}?v={version}" if version else match.group(0)

    return _ASSET_LINK.sub(replace, text)


def render(path: str) -> str:
    """Read a text file from api/static, fill in its includes and version its links."""
    text = (STATIC_DIR / path).read_text(encoding="utf-8")
    text = _INCLUDE.sub(lambda match: (STATIC_DIR / match.group(1)).read_text(encoding="utf-8").rstrip(), text)
    return add_versions(text)
