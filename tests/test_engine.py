import random
import string
import time

import pytest

from outloop import normalize, sql
from outloop.engine import Engine, Exclusion, RuleError, load_rules
from outloop.request import Request, fields

ENGINE = Engine()


def request(target="/", body=b"", kind="", **headers):
    base = {"User-Agent": "test", **{k.replace("_", "-"): v for k, v in headers.items()}}
    if kind:
        base["Content-Type"] = kind
    return Request("POST" if body else "GET", target, list(base.items()), body)


def rules(r, engine=ENGINE):
    return {h.rule for h in engine.inspect(r).hits}


@pytest.mark.parametrize(
    "value",
    [
        "1' OR '1'='1",
        "1 or 1=1",
        "admin'--",
        "admin' #",
        "x') or ('a'='a",
        "1 UNION SELECT null,null",
        "1/**/union/**/select/**/1",
        "1 /*!50000union*/ select 1",
        "1; drop table users",
        "1' and sleep(5)#",
        "1 and (select count(*) from users)>0",
        "' || (select password from users limit 1) || '",
        "1' order by 5--",
        "1 AND ascii(substr(database(),1,1))>64",
        "'; waitfor delay '0:0:5'--",
        '" or ""="',
    ],
)
def test_sql_injection_is_found(value):
    assert sql.inspect(value), value


@pytest.mark.parametrize(
    "value",
    [
        "O'Brien",
        "it's a select from our union collection",
        "rock 'n' roll or jazz",
        "fish and chips = tasty",
        "Select your size, or order by phone",
        "1 or 2 people",
        "where is my order?",
        "drop table lamps",
        "I'd like to update my address; insert card later",
        "C# or F#",
        "5 - 3 = 2",
        "don't -- really",
        "black and white, 20 in stock",
        "the union of students (and staff)",
        "size in (S, M, L)",
        "either 'yes' or 'no'",
        "a = b and c = d",
        "50% off; call us",
        "if x is not y",
        "group by the lake",
    ],
)
def test_ordinary_writing_is_not_sql(value):
    finding = sql.inspect(value)
    assert finding is None or finding.score < 5, value


@pytest.mark.parametrize(
    ("hidden", "plain"),
    [
        ("%253Cscript%253E", "<script>"),
        ("&#x3c;script&gt;", "<script>"),
        (r"\u003cscript\x3e", "<script>"),
        ("%u003cscript%u003e", "<script>"),
        ("\uff1cscript\uff1e", "<script>"),
        ("${lower:j}ndi", "jndi"),
        ("${::-j}ndi", "jndi"),
    ],
)
def test_encodings_are_undone(hidden, plain):
    assert normalize.decode(hidden) == plain


@pytest.mark.parametrize("raw", ["%2e%2e%2fetc", "%c0%ae%c0%ae%c0%afetc", "%e0%80%ae%e0%80%ae%e0%80%afetc", r"..\etc", "..%5cetc", "..%255cetc"])
def test_every_spelling_of_dot_dot_slash(raw):
    assert normalize.as_path(normalize.decode(normalize.percent_decode(raw))) == "../etc"


@pytest.mark.parametrize(
    "command", ["; c''at /etc/passwd", ";c\\at${IFS}/etc/passwd", "| /bin/c?t /etc/hosts", "$(whoami)", "`id`", "& ping -c 1 example.test"]
)
def test_shell_tricks(command):
    from urllib.parse import quote

    assert ENGINE.inspect(request("/?q=" + quote(command))).score >= 5


ATTACK = "<script>alert(1)</script>"


@pytest.mark.parametrize(
    "r",
    [
        request("/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
        request("/%3Cscript%3Ealert(1)"),
        request("/?%3Cscript%3E=1"),
        request("/", b"q=%3Cscript%3Ealert(1)", "application/x-www-form-urlencoded"),
        request("/", b'{"a":{"b":["ok","<script>alert(1)"]}}', "application/json"),
        request("/", b'{"a":"\\u003cscript\\u003ealert(1)"}', "application/json"),
        request("/", b'{"a":"<script>alert(1)","a":"fine"}', "application/json"),
        request("/", b'--b\r\nContent-Disposition: form-data; name="x"\r\n\r\n<script>alert(1)\r\n--b--\r\n', "multipart/form-data; boundary=b"),
        request("/", ATTACK.encode(), "text/plain"),
        request("/", ATTACK.encode()),
        request("/", Cookie="a=<script>alert(1)"),
        request("/", Referer="http://x/<script>alert(1)"),
        request("/", b'{"a": "<script>alert(1)" oops', "application/json"),
        request("/?q=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="),
        request("/", b"\xff\xfe" + ATTACK.encode(), "application/octet-stream"),
    ],
)
def test_every_part_of_the_request_is_read(r):
    assert "xss-script" in rules(r)


@pytest.mark.parametrize(
    ("r", "rule"),
    [
        (
            request("/", b'--b\r\nContent-Disposition: form-data; name="f"; filename="a.php"\r\n\r\nx\r\n--b--\r\n', "multipart/form-data; boundary=b"),
            "upload-script",
        ),
        (request("/", b"no boundary here", "multipart/form-data; boundary=b"), "body-malformed"),
        (request("/", b"{", "application/json"), "body-malformed"),
        (request("/", b"[" * 5000, "application/json"), "body-malformed"),
        (request("/", b"+ADw-script+AD4-", "text/html; charset=utf-7"), "charset"),
        (request("/?" + "a=1&" * 25000), "too-many-fields"),
        (request("/%zz"), "bad-escape"),
        (Request("GET", "/", []), "no-user-agent"),
        (request("/.env"), "path-secret"),
        (request("/?u=http://169.254.169.254/latest/meta-data"), "url-internal"),
        (request("/?a[$ne]=1"), "nosql-operator"),
        (request("/?q=${jndi:ldap://x/a}"), "java-lookup"),
        (request("/", User_Agent="sqlmap/1.8"), "scanner"),
        (request("/?q=a%0d%0aSet-Cookie:%20a=b"), "header-split"),
        (request("/?q={{7*7}}"), "tpl-math"),
        (request("/", b'<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]>', "text/xml"), "xml-entity"),
    ],
)
def test_other_rules(r, rule):
    assert rule in rules(r)


def test_ordinary_requests_score_nothing():
    for r in [
        request("/"),
        request("/products?category=mugs&sort=price&page=2"),
        request("/search?q=it%27s+a+gift+for+my+mum+%26+dad"),
        request("/.well-known/security.txt"),
        request("/", b'{"text":"Great mug! 5/5 <3, I\'d buy it again; my wife\'s too.","price":12.5,"tags":["a","b"]}', "application/json"),
        request("/", b"email=a%40b.test&note=Ring+the+bell+%28twice%29+or+call%21", "application/x-www-form-urlencoded"),
        request("/a/../b".replace("/../", "/")),
        request("/", b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 20, "image/png"),
    ]:
        assert ENGINE.inspect(r).hits == [], r.target


def test_secrets_never_reach_the_log():
    hits = ENGINE.inspect(request("/?password=%3Cscript%3Ehunter2")).hits
    assert hits and all("hunter2" not in h.match for h in hits)


def test_exclusion_is_as_narrow_as_written():
    engine = Engine(exclusions=[Exclusion("xss-script", "/pages", "html")])
    assert "xss-script" not in rules(request("/pages?html=<script>"), engine)
    assert "xss-script" in rules(request("/pages?other=<script>"), engine)
    assert "xss-script" in rules(request("/search?html=<script>"), engine)
    with pytest.raises(RuleError):
        Engine(exclusions=[Exclusion("no-such-rule")])


def test_level_two_is_stricter():
    r = request("/?q=<b>bold</b>")
    assert not rules(r) and "xss-any-tag" in rules(r, Engine(level=2))


@pytest.mark.parametrize(
    "text",
    [
        "[[rule]]\nid='a'",
        "[[rule]]\nid='a'\ngroup='g'\nscore=5\nin=['query']\npattern='('\nabout='x'",
        "[[rule]]\nid='a'\ngroup='g'\nscore=5\nin=['moon']\npattern='a'\nabout='x'",
        "not toml",
    ],
)
def test_bad_rule_files_are_refused(tmp_path, text):
    file = tmp_path / "rules.toml"
    file.write_text(text)
    with pytest.raises(RuleError):
        load_rules(file)


def test_the_shortcut_for_plain_values_changes_nothing():
    """Values made of letters and digits skip most rules. Any rule that could still match must say so."""
    import re2

    names = {r.id: re2.compile(r.pattern) for r in load_rules() if not r.plain and not r.only}
    for word in (
        "ProcessBuilder",
        "javascript",
        "script",
        "phpinfo",
        "union",
        "passwd",
        "etc",
        "constructor",
        "prototype",
        "xp_cmdshell",
        "whoami",
        "INFORMATION_SCHEMA",
        "invoke-expression",
        "jndi",
        "eval",
    ):
        assert [n for n, p in names.items() if p.search(word)] in ([], ["cmd-any"], ["cmd-powershell"]), word


def test_noise_never_crashes_and_fields_survive():
    rng = random.Random(7)
    alphabet = string.printable + "%&=\\\"'<>{}[]$\x00\ud800\u0131\uff1c"
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(80)))
        raw = text.encode("utf-8", "replace")
        for kind in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=" + text[:3], "text/xml", ""):
            r = Request("POST", "/?" + text, [("Cookie", text), ("Content-Type", kind)], raw)
            ENGINE.inspect(r)
            for f in fields(r):
                f.value.encode()


@pytest.mark.parametrize("piece", ["'", "a or ", "/*", "<a ", "%25", "[", "../", "${", "\\u0041", "((", "' or '", "&#", "QUFB"])
def test_no_input_makes_inspection_hang(piece):
    body = (piece * (300_000 // len(piece))).encode()
    start = time.perf_counter()
    for kind in ("text/plain", "application/json", "application/x-www-form-urlencoded"):
        ENGINE.inspect(request("/", body, kind))
    assert time.perf_counter() - start < 6
