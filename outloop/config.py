"""Reads outloop.toml. Every mistake is reported before the proxy starts."""

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .engine import Exclusion

SAMPLE = """# Outloop configuration. Only "upstream" is required.
upstream = "http://127.0.0.1:3000"   # the application to protect
listen = "127.0.0.1:8080"            # where visitors connect

mode = "block"        # "block" refuses attacks. "monitor" lets everything through and logs what it would have refused.
threshold = 5         # refuse a request when its rule scores reach this sum
level = 1             # 2 adds stricter rules that need more exclusions

on_error = "block"    # what to do when inspection fails or takes too long: "block" or "allow"
on_oversized = "block" # what to do with a body over the limit: "block" or "allow" (passes uninspected, and is logged)

deny = []             # addresses or networks that are always refused
trusted_proxies = []  # proxies in front of Outloop whose X-Forwarded-For can be believed

[limits]
body_bytes = 1048576
inspect_seconds = 3.0
upstream_seconds = 30.0

[rate]                # per client address. Set per_second to 0 to switch it off.
per_second = 50
burst = 200

[log]
file = "outloop.log"  # one JSON object per line. "" switches it off.

[console]             # only ever listens on this computer. port 0 switches it off.
port = 9000

# Switch a rule off where it gets in the way. "path" is a prefix. "path" and "field" are optional.
# [[exclude]]
# rule = "xss-element"
# path = "/admin/pages"
# field = "content"
"""


class ConfigError(ValueError):
    """The configuration cannot be used."""


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass
class Config:
    upstream: str
    host: str = "127.0.0.1"
    port: int = 8080
    mode: str = "block"
    threshold: int = 5
    level: int = 1
    on_error: str = "block"
    on_oversized: str = "block"
    deny: list[Network] = field(default_factory=list)
    trusted_proxies: list[Network] = field(default_factory=list)
    body_bytes: int = 1 << 20
    inspect_seconds: float = 3.0
    upstream_seconds: float = 30.0
    per_second: float = 50
    burst: int = 200
    log_file: str = "outloop.log"
    console_port: int = 9000
    rules_file: str = ""
    exclusions: list[Exclusion] = field(default_factory=list)


def _networks(value, name: str) -> list[Network]:
    try:
        return [ipaddress.ip_network(v, strict=False) for v in value]
    except (TypeError, ValueError) as error:
        raise ConfigError(f"{name}: {error}") from error


def _take(table: dict, name: str, default, kinds, low: float | None = None):
    value = table.pop(name, default)
    if isinstance(value, bool) or not isinstance(value, kinds):
        raise ConfigError(f"{name} has the wrong type")
    if low is not None and value < low:
        raise ConfigError(f"{name} must be at least {low}")
    return value


def _choice(table: dict, name: str, default: str, choices: tuple[str, ...]) -> str:
    value = table.pop(name, default)
    if value not in choices:
        raise ConfigError(f'{name} must be "{choices[0]}" or "{choices[1]}"')
    return value


def parse(text: str) -> Config:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(str(error)) from error
    upstream = _take(data, "upstream", "", str)
    parts = urlsplit(upstream)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path.strip("/") or parts.query:
        raise ConfigError('upstream must look like "http://127.0.0.1:3000", without a path')
    host, _, port = _take(data, "listen", "127.0.0.1:8080", str).rpartition(":")
    if not host or not port.isdigit() or int(port) > 65535:
        raise ConfigError('listen must look like "127.0.0.1:8080"')
    limits, rate, log, console = (_take(data, name, {}, dict) for name in ("limits", "rate", "log", "console"))
    exclusions = []
    for entry in _take(data, "exclude", [], list):
        if "rule" not in entry or set(entry) - {"rule", "path", "field"}:
            raise ConfigError('an exclude needs a "rule", and may have a "path" and a "field"')
        exclusions.append(Exclusion(**entry))
    config = Config(
        upstream=upstream.rstrip("/"),
        host=host.strip("[]"),
        port=int(port),
        mode=_choice(data, "mode", "block", ("block", "monitor")),
        threshold=_take(data, "threshold", 5, int, 1),
        level=_take(data, "level", 1, int, 1),
        on_error=_choice(data, "on_error", "block", ("block", "allow")),
        on_oversized=_choice(data, "on_oversized", "block", ("block", "allow")),
        deny=_networks(data.pop("deny", []), "deny"),
        trusted_proxies=_networks(data.pop("trusted_proxies", []), "trusted_proxies"),
        rules_file=_take(data, "rules", "", str),
        body_bytes=_take(limits, "body_bytes", 1 << 20, int, 1),
        inspect_seconds=_take(limits, "inspect_seconds", 3.0, (int, float), 0.01),
        upstream_seconds=_take(limits, "upstream_seconds", 30.0, (int, float), 0.01),
        per_second=_take(rate, "per_second", 50, (int, float), 0),
        burst=_take(rate, "burst", 200, int, 1),
        log_file=_take(log, "file", "outloop.log", str),
        console_port=_take(console, "port", 9000, int, 0),
        exclusions=exclusions,
    )
    unknown = [*data, *limits, *rate, *log, *console]
    if unknown:
        raise ConfigError(f"unknown setting: {', '.join(unknown)}")
    return config


def load(path: Path) -> Config:
    try:
        return parse(path.read_text("utf-8"))
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror}") from error
