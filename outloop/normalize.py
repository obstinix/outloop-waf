"""Undo the encodings attackers use to hide a payload, before any rule looks at it."""

import base64
import binascii
import html
from urllib.parse import unquote_to_bytes

import re2

_UNICODE_ESCAPE = re2.compile(r"(?i)\\u\{?([0-9a-f]{2,6})\}?|\\x([0-9a-f]{2})|%u([0-9a-f]{4})")
_NESTED_LOOKUP = re2.compile(r"(?i)\$\{(?:lower|upper):([^${}]{1,20})\}|\$\{[^${}]{0,30}:-([^${}]{0,20})\}")
_BASE64 = re2.compile(r"^[A-Za-z0-9+/_-]{12,}={0,2}$")
_LOOKALIKE = {c: c - 0xFEE0 for c in range(0xFF01, 0xFF5F)} | {0x0B: " ", 0x0C: " ", 0xA0: " ", 0x131: "i", 0x17F: "s", 0x2039: "<", 0x203A: ">"}


def _bytes_to_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Overlong forms, such as C0 AE or E0 80 AE for ".", mean ASCII to careless decoders.
    out = bytearray()
    i = 0
    while i < len(raw):
        lead = raw[i]
        size = 2 if lead in (0xC0, 0xC1) else 3 if lead == 0xE0 else 4 if lead == 0xF0 else 5 if lead == 0xF8 else 6 if lead == 0xFC else 0
        tail = raw[i + 1 : i + size]
        if size and len(tail) == size - 1:
            code = lead & (0x1F if size == 2 else 0)
            for byte in tail:
                code = (code << 6) | (byte & 0x3F)
            if code < 0x80:
                out.append(code)
                i += size
                continue
        out.append(lead)
        i += 1
    return out.decode("utf-8", "replace")


def percent_decode(text: str, plus: bool = False) -> str:
    if plus:
        text = text.replace("+", " ")
    if "%" not in text:
        return text
    return _bytes_to_text(unquote_to_bytes(text.encode("utf-8", "replace")))


def _unescape(match) -> str:
    code = int(next(g for g in match.groups() if g), 16)
    return chr(code) if code < 0xD800 or 0xDFFF < code < 0x110000 else "\ufffd"


def decode(text: str, rounds: int = 4) -> str:
    """Percent, HTML, JavaScript and Unicode escapes, repeated until nothing changes."""
    for _ in range(rounds):
        new = percent_decode(text)
        if "&" in new:
            new = html.unescape(new)
        if "\\" in new or "%u" in new:
            new = _UNICODE_ESCAPE.sub(_unescape, new)
        if "${" in new:
            new = _NESTED_LOOKUP.sub(lambda m: m.group(1) or m.group(2) or "", new)
        new = new.translate(_LOOKALIKE)
        if new == text:
            break
        text = new
    return text


_SLASH = re2.compile(
    r"(?i)0x(?:2f|5c)|%(?:c0%af|c1%9c|25)?(?:2f|5c)|\x{fffd}*%[0-9a-z]{2}|\x{fffd}+|[\x{e000}-\x{f8ff}\x{2215}\x{2216}\x{2044}\x{29f8}\x{ff0f}\x{ff3c}\\\\]"
)
_DOT = re2.compile(r"(?i)0x2e|%2e|[\x{2024}\x{ff0e}]")
_CONTROL = re2.compile(r"[\x00-\x08\x0e-\x1f\x7f]")


def as_path(text: str) -> str:
    """Every spelling of slash and dot becomes the plain one, and control characters disappear."""
    text = _DOT.sub(".", _SLASH.sub("/", _CONTROL.sub("", text)))
    return text.replace("/./", "/") if "/./" in text else text


_UNSET = re2.compile(r"\$[A-Za-z]\w*")
_GLOB = re2.compile(r"\[([\w?*])/*\]")


def as_shell(text: str) -> str:
    """What a shell sees after it drops quotes, escapes and tricks such as c""at, c\\at or cat${IFS}file."""
    text = text.replace("${IFS}", " ").replace("$IFS$9", " ").replace("$IFS", " ").replace("$@", "").replace("$*", "")
    if "[" in text:
        text = _GLOB.sub(r"\1", text)
    if "$" in text:
        text = _UNSET.sub("", text)
    for junk in ("''", '""', "\\", "^"):
        text = text.replace(junk, "")
    return text.replace("'", "").replace('"', "")


def from_base64(text: str) -> str | None:
    """The text inside a base64 value, when there is readable text inside."""
    if not _BASE64.match(text):
        return None
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True)
        plain = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    printable = sum(c.isprintable() or c in "\r\n\t" for c in plain)
    return plain if len(plain) > 5 and printable == len(plain) else None
