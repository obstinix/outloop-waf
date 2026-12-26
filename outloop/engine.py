"""Scores a request against the rules and says what to do with it."""

import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

import re2

from . import normalize, sql
from .request import MAX_FIELDS, Field, Request, fields

VALUES = {"path", "query", "body", "cookie", "header", "filename"}
PLACES = VALUES | {"name"}
VIEWS = {"text", "path", "shell"}
BUILT_IN = Path(__file__).with_name("rules.toml")
SECRET = re2.compile(r"(?i)pass|secret|token|api.?key|authorization|session|credit|card|cvv|ssn|otp")

# Checks that are code instead of a pattern. They are listed with the rules and can be excluded like them.
CODED: list[dict] = [
    {"id": "sql-structure", "group": "sql", "score": 5, "in": sorted(VALUES), "about": "Reads as SQL that leaves its place in a query. Score 3 to 10."},
    {"id": "body-malformed", "group": "protocol", "score": 3, "in": ["body"], "about": "The body does not match its content type"},
    {"id": "charset", "group": "protocol", "score": 5, "in": ["header"], "about": "Declares a character set that can hide a payload, such as UTF-7"},
    {"id": "too-many-fields", "group": "protocol", "score": 5, "in": ["query", "body"], "about": f"Sends more than {MAX_FIELDS} fields"},
    {"id": "bad-escape", "group": "protocol", "score": 2, "in": ["path"], "about": "The path contains an invalid percent escape"},
    {"id": "no-user-agent", "group": "protocol", "score": 2, "in": ["header"], "about": "Has no User-Agent"},
]
_PLAIN = re2.compile(r"^[\w-]*$")
_QUOTED = re2.compile(r"['\"\s(]")
_BINARY = re2.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\x{fffd}]+")
_BAD_ESCAPE = re2.compile(r"%(?:[^0-9a-fA-F]|[0-9a-fA-F][^0-9a-fA-F]|.?$)")
_HIDING = re2.compile(r"(?i)utf-?(?:7|16|32)|ucs|ibm|cp0?(?:037|500|875|1026|1140)|ebcdic|hz-|iso-2022")
_CHARSET = re2.compile(r"(?i)charset\s*=\s*[\"']?([\w.:-]+)")
_SQL_HINT = re2.compile(
    r"(?i)['\"`;#]|--|/\*|\|\||&&|\b(?:select|union|x?or|and|having|sleep|benchmark|waitfor|exec|drop|insert|delete|declare|information_schema|pg_\w+|sys\w+|sqlite_\w+|all_tables|user_tables|msys\w+|\w+\s*\()"
)


OPTIONS = re2.Options()
OPTIONS.max_mem = 64 << 20
OPTIONS.log_errors = False


class RuleError(ValueError):
    """A rule file cannot be used."""


@dataclass(frozen=True)
class Rule:
    id: str
    group: str
    score: int
    places: frozenset[str]
    pattern: str
    about: str
    view: str = "text"
    level: int = 1
    only: str = ""
    plain: bool = False


@dataclass(frozen=True)
class Hit:
    rule: str
    group: str
    score: int
    place: str
    name: str
    match: str
    about: str


@dataclass
class Verdict:
    score: int = 0
    hits: list[Hit] = field(default_factory=list)


@dataclass(frozen=True)
class Exclusion:
    """Switches a rule off, for one path or one field when those are given."""

    rule: str
    path: str = ""
    field: str = ""

    def covers(self, rule: str, path: str, name: str) -> bool:
        return self.rule in (rule, "*") and path.startswith(self.path) and self.field in ("", name)


def load_rules(path: Path = BUILT_IN) -> list[Rule]:
    try:
        entries = tomllib.loads(path.read_text("utf-8")).get("rule", [])
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise RuleError(f"{path}: {error}") from error
    rules = []
    for entry in entries:
        name = entry.get("id", "a rule without an id")
        try:
            places = frozenset().union(*(VALUES if p == "values" else {p} for p in entry["in"]))
            rule = Rule(
                entry["id"],
                entry["group"],
                int(entry["score"]),
                places,
                entry["pattern"],
                entry["about"],
                entry.get("view", "text"),
                int(entry.get("level", 1)),
                entry.get("only", ""),
                bool(entry.get("plain")),
            )
            re2.compile(rule.pattern.encode(), OPTIONS)
        except KeyError as error:
            raise RuleError(f"{path}: {name} has no {error}") from error
        except re2.error as error:
            raise RuleError(f"{path}: {name}: {error}") from error
        if not places <= PLACES or rule.view not in VIEWS or not 1 <= rule.score <= 10:
            raise RuleError(f"{path}: {name} has an unknown place or view, or a score outside 1 to 10")
        rules.append(rule)
    if len({r.id for r in rules}) != len(rules):
        raise RuleError(f"{path}: two rules share an id")
    return rules


class Engine:
    def __init__(self, rules: list[Rule] | None = None, level: int = 1, exclusions: Iterable[Exclusion] = ()):
        self.all_rules = load_rules() if rules is None else rules
        self.level = level
        self.exclusions = list(exclusions)
        known = {r.id for r in self.all_rules} | {c["id"] for c in CODED} | {"*"}
        for exclusion in self.exclusions:
            if exclusion.rule not in known:
                raise RuleError(f"an exclusion names the rule {exclusion.rule}, which does not exist")
        self._rules = [(r, re2.compile(r.pattern.encode(), OPTIONS)) for r in self.all_rules if r.level <= level]

    def inspect(self, request: Request) -> Verdict:
        found: dict[str, Hit] = {}

        def add(rule: str, group: str, score: int, item: Field, match: str, about: str) -> None:
            if any(e.covers(rule, request.path, item.name) for e in self.exclusions):
                return
            if rule not in found or found[rule].score < score:
                shown = "(hidden)" if SECRET.search(item.name) else match[:160]
                found[rule] = Hit(rule, group, score, item.place, item.name[:80], shown, about)

        coded = {c["id"]: c for c in CODED}

        def protocol(rule: str, match: str) -> None:
            c = coded[rule]
            add(rule, c["group"], c["score"], Field(c["in"][0], "", match), match, c["about"])

        if not request.header("user-agent"):
            protocol("no-user-agent", "")
        if _BAD_ESCAPE.search(request.path):
            protocol("bad-escape", request.path)
        charset = _CHARSET.search(request.header("content-type"))
        if charset and _HIDING.match(charset.group(1)):
            protocol("charset", charset.group(1))

        items = list(islice(fields(request), MAX_FIELDS * 2 + 1))
        if len(items) > MAX_FIELDS * 2:
            protocol("too-many-fields", "")
        for problem in request.problems:
            protocol("body-malformed", problem)

        seen = set()
        for item in items:
            key = (item.place, item.name if item.place == "header" else "", item.value)
            if not item.value or key in seen:
                continue
            seen.add(key)
            text = normalize.decode(item.value)
            readings = [text]
            if item.place in ("query", "body", "cookie", "header"):
                hidden = normalize.from_base64(item.value.strip().replace(" ", "+"))
                if hidden:
                    readings.append(normalize.decode(hidden))
            elif item.place == "path" and len(item.value) > 12:
                hidden_parts = (normalize.from_base64(part) for part in item.value.split("/") if len(part) > 15)
                readings.extend(normalize.decode(part) for part in hidden_parts if part)
            for reading in readings:
                self._match(item, reading, add)
        hits = sorted(found.values(), key=lambda h: -h.score)
        return Verdict(sum(h.score for h in hits), hits)

    def _match(self, item: Field, text: str, add) -> None:
        plain = _PLAIN.match(text) is not None
        views = {"text": text.encode("utf-8", "replace")}
        for rule, pattern in self._rules:
            if item.place not in rule.places or (rule.only and rule.only != item.name) or (plain and not rule.plain):
                continue
            if rule.view not in views:
                view = normalize.as_path(text) if rule.view == "path" else normalize.as_shell(text)
                views[rule.view] = view.encode("utf-8", "replace")
            m = pattern.search(views[rule.view])
            if m:
                add(rule.id, rule.group, rule.score, item, m.group()[:640].decode("utf-8", "replace"), rule.about)
        if (plain and not sql.names_catalogue(text)) or (item.place == "name" and not _QUOTED.search(text)):
            return
        # Binary data is split where it is not text, so noise cannot pass for syntax and a payload stays whole.
        for part in _BINARY.split(text) if _BINARY.search(text) else [text]:
            for start in range(0, len(part), 3000):
                window = part[start : start + 4000]
                if len(window) > 3 and _SQL_HINT.search(window):
                    finding = sql.inspect(window)
                    if finding:
                        add("sql-structure", "sql", finding.score, item, window.strip(), "SQL: " + finding.why)
