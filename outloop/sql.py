"""
Finds SQL injection by structure, not by words.

The value is split into SQL tokens three times: as it stands, and as if it had been pasted inside '...' or "...".
In the last two readings only the part after the first closing quote counts, because that is where it leaves the string.
The idea comes from libinjection (Nick Galbreath). The code and the scoring here are original.
"""

import re
from dataclasses import dataclass

# Possessive quantifiers (*+) never give back what they matched, so this cannot backtrack.
_TOKEN = re.compile(
    r"(?is)(?P<space>\s++)|(?P<version>/\*!\d*+|\*/)|(?P<block>/\*(?:[^*]|\*(?!/))*+(?:\*/)?)|(?P<line>--[\s\-+]?[^\n]*+|#[^\n]*+)"
    r"|(?P<string>'(?:[^'\\]|\\.|'')*+'?|\"(?:[^\"\\]|\\.|\"\")*+\"?|`[^`]*+`?)"
    r"|(?P<number>0x[0-9a-f]++\b|\d++(?:\.\d++)?(?:e[+-]?\d++)?\b)|(?P<variable>@@?[\w.$]*+)|(?P<word>[a-z_\x80-\U0010ffff][\w$\x80-\U0010ffff]*+|\d++\w++)"
    r"|(?P<logic>\|\||&&)|(?P<compare><=>|<>|!=|>=|<=|=|<|>)|(?P<operator>[-+*/%|&^~!])|(?P<mark>[(),;.:\[\]{}])|(?P<other>.)"
)

LOGIC = {"or", "and", "xor", "div", "having"}
COMPARE = {"like", "rlike", "regexp", "between", "in", "is", "sounds"}
STATEMENTS = {
    "select",
    "insert",
    "update",
    "delete",
    "drop",
    "create",
    "alter",
    "truncate",
    "exec",
    "execute",
    "declare",
    "waitfor",
    "shutdown",
    "grant",
    "merge",
    "call",
    "copy",
    "load",
    "set",
    "begin",
    "if",
}
FOLLOWS = {
    "drop": {"table", "database", "user", "index", "view", "column", "schema"},
    "insert": {"into"},
    "delete": {"from"},
    "create": {"table", "user", "function", "database", "or", "procedure", "extension"},
    "alter": {"table", "user", "database", "login"},
    "waitfor": {"delay", "time"},
    "truncate": {"table"},
    "load": {"data", "extension"},
    "begin": {"transaction", "declare", "dbms_lock"},
}
AFTER_STRING = {
    "union",
    "order",
    "group",
    "limit",
    "as",
    "from",
    "where",
    "into",
    "collate",
    "then",
    "else",
    "end",
    "when",
    "procedure",
    "null",
    "except",
    "intersect",
    "escape",
}
TIMING = {
    "sleep",
    "benchmark",
    "pg_sleep",
    "dbms_pipe",
    "dbms_lock",
    "xp_cmdshell",
    "xp_dirtree",
    "sp_executesql",
    "sp_oacreate",
    "load_file",
    "extractvalue",
    "updatexml",
    "utl_http",
    "utl_inaddr",
    "randomblob",
    "load_extension",
    "json_extract",
    "json_depth",
    "make_set",
    "elt",
    "exp",
    "gtid_subset",
    "geometrycollection",
    "polygon",
    "pg_read_file",
    "lo_import",
    "ctxsys",
    "xmltype",
    "generate_series",
}
FUNCTIONS = {
    "version",
    "database",
    "user",
    "current_user",
    "system_user",
    "session_user",
    "concat",
    "concat_ws",
    "group_concat",
    "char",
    "chr",
    "ascii",
    "ord",
    "substr",
    "substring",
    "mid",
    "hex",
    "unhex",
    "cast",
    "convert",
    "count",
    "if",
    "ifnull",
    "nullif",
    "coalesce",
    "length",
    "len",
    "left",
    "right",
    "lpad",
    "rpad",
    "lower",
    "upper",
    "trim",
    "md5",
    "sha1",
    "row_count",
    "found_rows",
    "schema",
    "to_char",
    "rtrim",
    "string_agg",
    "floor",
    "rand",
}
CATALOGUE = {
    "information_schema",
    "sysobjects",
    "syscolumns",
    "sysusers",
    "pg_catalog",
    "pg_shadow",
    "pg_user",
    "sqlite_master",
    "all_tables",
    "user_tables",
    "msysaccessobjects",
    "sysdatabases",
}


@dataclass(frozen=True)
class Finding:
    score: int
    why: str


def tokens(text: str) -> list[tuple[str, str]]:
    out = []
    for m in _TOKEN.finditer(text[:4000]):
        kind = m.lastgroup or ""
        value = m.group().lower()
        if kind in ("space", "version", "block"):
            continue
        if kind == "word":
            kind = "logic" if value in LOGIC else "compare" if value in COMPARE else kind
        out.append((kind, value))
        if kind == "line":
            break
    return out


def _value(t: tuple[str, str]) -> bool:
    return t[0] in ("number", "string", "variable") or t[1] in ("null", "true", "false")


def _judge(t: list[tuple[str, str]], broken: bool, commented: bool) -> list[Finding]:
    """`broken` means the value first closed a quote, so what follows can only be code."""
    found = []
    words = [v if k in ("word", "logic", "compare") else "" for k, v in t]
    n = len(t)
    for i, (kind, value) in enumerate(t):
        after = t[i + 1] if i + 1 < n else ("", "")
        if value == "union":
            j = i + 1
            while j < n and (words[j] in ("all", "distinct", "distinctrow") or t[j][1] == "("):
                j += 1
            if j < n and words[j] in ("select", "values"):
                found.append(Finding(5, "UNION joins a second query"))
        if value == "select" and kind == "word":
            opened = i > 0 and t[i - 1][1] == "("
            shape = (
                _value(after)
                or after[1] in ("*", "(", "@@")
                or after[0] == "operator"
                or (after[1] in FUNCTIONS | TIMING and i + 2 < n and t[i + 2][1] == "(")
                or (i + 2 < n and t[i + 2][1] == "," and "from" in words[i:])
            )
            if "from" in words[i:] and (shape or opened):
                found.append(Finding(5, "SELECT reads from a table"))
            elif opened and (shape or broken):
                found.append(Finding(5, "a query in brackets"))
            elif broken and i < 3 and (shape or "from" in words[i:]):
                found.append(Finding(4, "a query after the closing quote"))
        if kind in ("word", "logic") and after[1] == "(" and value in TIMING:
            found.append(Finding(5, f"calls {value}()"))
        elif kind == "word" and after[1] == "(" and value in FUNCTIONS and (broken or commented):
            found.append(Finding(3, f"calls {value}() after leaving a string"))
        elif value.split(".")[0] in CATALOGUE:
            found.append(Finding(5, "names the database catalogue"))
        if value == ";" and after[1] in STATEMENTS:
            nxt = t[i + 2][1] if i + 2 < n else ""
            if (
                after[1] not in FOLLOWS
                and (broken or nxt in ("*", "(", "@") or (i + 2 < n and _value(t[i + 2])) or "from" in words[i:] or "set" in words[i + 2 :])
            ) or nxt in FOLLOWS.get(after[1], ()):
                found.append(Finding(5, "starts a second statement"))
        if i == 0 and value in FOLLOWS and after[1] in FOLLOWS[value] and n > 2:
            finished = t[-1][1] == ";" or t[-1][0] == "line"  # "drop table lamps" is also something people search for.
            found.append(Finding(5 if finished else 3, "is a whole statement"))
        if value == "into" and after[1] in ("outfile", "dumpfile"):
            found.append(Finding(5, "writes a file"))
        if value == "delay" and i and t[i - 1][1] == "waitfor":
            found.append(Finding(5, "waits on purpose"))
        if kind == "logic" and value != "div" and i + 1 < n:
            rest = t[i + 1 : i + 20]
            while rest and rest[0][1] in ("not", "(", "!", "-", "+", "~"):
                rest = rest[1:]
            if not rest:
                continue
            compares = [j for j, r in enumerate(rest) if r[0] == "compare"]
            left = (
                _value(rest[0]) or (rest[0][1] in FUNCTIONS | TIMING | {"exists", "select"} and len(rest) > 1 and rest[1][1] == "(") or rest[0][1] == "select"
            )
            before = i == 0 or _value(t[i - 1]) or t[i - 1][1] in (")", "null") or t[i - 1][0] == "word"
            if compares and (compares[0] <= 5 or rest[0][1] in FUNCTIONS | TIMING) and before and (left or broken):
                right = rest[compares[0] + 1] if compares[0] + 1 < len(rest) else ("", "")
                if broken or _value(right) or right[1] in ("(", "") or right[1] in FUNCTIONS:
                    found.append(Finding(5, "adds a condition that is always known"))
            elif (
                i
                and _value(t[i - 1])
                and (
                    [r[1] for r in rest[1:4]] == ["is", "not", "null"]
                    or [r[1] for r in rest[1:3]] == ["is", "null"]
                    or (value == "||" and rest[0][1] in FUNCTIONS and len(rest) > 1 and rest[1][1] == "(")
                )
            ):
                found.append(Finding(5, "adds a condition that is always known"))
            elif broken and rest[0][0] == "word" and len(rest) > 1 and rest[1][1] == "(" and rest[-1][0] == "line":
                found.append(Finding(5, "adds a condition and comments out the rest"))
            elif broken and _value(rest[0]) and (len(rest) == 1 or rest[1][0] in ("line", "logic") or rest[1][1] in (")", ";")):
                found.append(Finding(5, "adds a condition after the closing quote"))
            elif rest[0][1] == "exists" and len(rest) > 1 and rest[1][1] == "(":
                found.append(Finding(5, "tests whether data exists"))
        if broken and value in ("order", "group") and after[1] == "by":
            found.append(Finding(4, "sorts or groups after the closing quote"))
    return found


def names_catalogue(text: str) -> bool:
    return text.strip().lower().split(".")[0] in CATALOGUE


def inspect(text: str) -> Finding | None:
    if len(text) < 3:
        return None
    best: list[Finding] = []
    if names_catalogue(text):
        best = [Finding(5, "names the database catalogue")]
    readings = [(text, False)]
    if "+" in text and " " not in text:
        readings.append((text.replace("+", " "), False))
    for quote in "'\"`":
        cut = text.find(quote)
        if cut >= 0:
            readings.append((text[cut + 1 :], True))
    for part, broken in readings:
        t = tokens(part)
        comment = bool(t) and t[-1][0] == "line"
        if broken and t and t[0][0] == "word" and t[0][1] not in STATEMENTS | AFTER_STRING:
            broken = False  # A name cannot follow a string in SQL, but it does in "it's fine".
        found = _judge(t, broken, comment or "/*" in part)
        # admin'-- and x') # end the query early. "it's -- well" has words in between.
        lead = [v for _, v in t[:-1]]
        if broken and comment and all(v in (")", ";", "") for v in lead) and len(lead) < 4 and t[-1][1][:1] in "-#":
            tail = t[-1][1].lstrip("-# +")
            if len(tail.split()) < 3 and not (t[-1][1][0] == "#" and tail) and "\n" not in part[:3]:
                found.append(Finding(5, "closes the quote and comments out the rest"))
        total = {f.why: f for f in found}
        best = max(best, list(total.values()), key=lambda fs: sum(f.score for f in fs))
    if not best:
        return None
    return Finding(min(10, sum(f.score for f in best)), "; ".join(f.why for f in best[:3]))
