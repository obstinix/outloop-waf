"""
The browser terminals, driven by the keyboard like a visitor would.
"""
import re

import pytest

from tests.e2e.conftest import ADMIN_KEY, wait_until


class Term:
    """A terminal on the page. `run` types a command and returns what it printed."""

    def __init__(self, page, name="hero"):
        self.page = page
        self.name = name
        self.root = page.locator(f"#{name}-terminal")
        self.input = self.root.locator("textarea.term-input")
        self.prompt = self.root.locator(".term-line .term-prompt")
        self.output = self.root.locator(".term-output")

    def ready(self, prompt="$"):
        wait_until(self.page, "([id, text]) => document.querySelector(`#${id} .term-line .term-prompt`).textContent.includes(text)",
                   [f"{self.name}-terminal", prompt])
        return self

    def run(self, command, prompt="$"):
        self.input.focus()
        self.page.keyboard.type(command)
        before = self.output.locator(".term-block").count()
        self.page.keyboard.press("Enter")
        self.ready(prompt)
        blocks = self.output.locator(".term-block").all_inner_texts()
        return "\n".join(blocks[before + 1:]).strip()

    @property
    def text(self):
        return self.output.inner_text()

    @property
    def value(self):
        return self.input.input_value()


@pytest.fixture
def term(open_page):
    page = open_page()
    term = Term(page).ready()
    wait_until(page, "document.querySelector('#hero-terminal .term-output').innerText.includes('Threat stream')")
    return term.ready()


def test_hero_starts_with_live_status(term):
    assert "waf status --live" in term.text
    assert re.search(r"Rules\s+57\n", term.text)
    assert re.search(r"Threat stream\s+connected", term.text)
    assert term.prompt.inner_text() == "root@outloop-waf:~$ "


def test_files_and_navigation(term):
    listing = term.run("ls")
    assert {"payloads", "scripts", "README.md"} <= set(listing.split())
    assert term.run("cd payloads") == ""
    assert term.prompt.inner_text() == "root@outloop-waf:~/payloads$ "
    assert "xss.txt" in term.run("dir")
    assert "<script>fetch(" in term.run("cat xss.txt")
    assert term.run("cd -") == "/root"
    assert term.run("cd .. && pwd") == "/"


def test_errors_match_bash(term):
    assert term.run("cat x") == "cat: x: No such file or directory"
    assert term.run("cd x") == "bash: cd: x: No such file or directory"
    assert term.run("cat payloads") == "cat: payloads: Is a directory"
    assert term.run("nope") == "bash: nope: command not found"
    assert term.run("rm payloads") == "rm: cannot remove 'payloads': Is a directory"
    assert term.run("mkdir payloads") == "mkdir: cannot create directory ‘payloads’: File exists"
    assert term.run("ls x; echo $?") == "ls: cannot access 'x': No such file or directory\n2"
    assert term.run("ls |") == "bash: syntax error near unexpected token `newline'"


def test_shell_features(term):
    assert term.run("cat payloads/*.txt | wc -l") == "8"
    assert term.run("echo one > a.txt && echo two >> a.txt; cat a.txt") == "one\ntwo"
    assert term.run("export NAME='big world'; echo \"hello $NAME\" $HOME") == "hello big world /root"
    assert term.run("false && echo no; true && echo yes") == "yes"
    assert term.run("echo '$HOME' \\* \"*.md\" *.md") == "$HOME * *.md README.md"
    assert term.run("grep -c waf README.md | head -1").isdigit()
    assert term.run("find . -name 'x*.txt'") == "./payloads/xss.txt"
    assert term.run("mkdir -p d/e; touch d/e/f; cp -r d g; mv g/e/f h; rm -r d g; ls h") == "h"
    assert term.run("tree payloads | tail -1") == "0 directories, 8 files"
    assert term.run("echo '$(whoami)' $(whoami)") == "$(whoami) $(whoami)"


def test_nano_edits_a_file(term):
    page = term.page
    term.input.focus()
    page.keyboard.type("nano note.txt")
    page.keyboard.press("Enter")
    editor = term.root.locator(".term-editor-text")
    editor.wait_for()
    page.keyboard.type("first line\nsecond line")
    page.keyboard.press("Control+o")
    assert "Wrote 2 lines" in term.root.locator(".term-editor-status").inner_text()
    page.keyboard.type("!")
    page.keyboard.press("Control+x")
    assert "Save modified buffer" in term.root.locator(".term-editor-status").inner_text()
    page.keyboard.press("y")
    editor.wait_for(state="detached")
    term.ready()
    assert term.run("cat note.txt") == "first line\nsecond line!"


def test_changes_survive_a_reload_until_reset(term):
    term.run("echo kept > kept.txt; rm README.md; rm -r payloads")
    term.page.reload()
    wait_until(term.page, "document.querySelector('#hero-terminal .term-output').innerText.includes('Threat stream')")
    term.ready()
    assert term.run("cat kept.txt") == "kept"
    assert set(term.run("ls").split()) == {"kept.txt", "scripts"}
    term.run("reset")
    assert set(term.run("ls").split()) == {"README.md", "payloads", "scripts"}


def test_history_and_line_editing(term):
    page = term.page
    term.run("echo first")
    term.run("echo second")
    page.keyboard.type("unsent")
    page.keyboard.press("ArrowUp")
    assert term.value == "echo second"
    page.keyboard.press("ArrowUp")
    assert term.value == "echo first"
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")
    assert term.value == "unsent"
    page.keyboard.press("Control+a")
    page.keyboard.type("not ")
    page.keyboard.press("Control+e")
    page.keyboard.type("!")
    assert term.value == "not unsent!"
    page.keyboard.press("Control+u")
    assert term.value == ""
    page.keyboard.type("echo ac")
    page.keyboard.press("ArrowLeft")
    page.keyboard.type("b")
    assert term.value == "echo abc"
    page.keyboard.press("Control+c")
    assert term.value == ""
    assert "echo abc^C" in term.text
    page.keyboard.press("Control+l")
    assert term.text.strip() == ""


def test_tab_completion(term):
    page = term.page
    term.input.focus()
    page.keyboard.type("cat REA")
    page.keyboard.press("Tab")
    assert term.value == "cat README.md "
    page.keyboard.press("Control+u")
    page.keyboard.type("cat payloads/x")
    page.keyboard.press("Tab")
    assert term.value == "cat payloads/xss.txt "
    page.keyboard.press("Control+u")
    page.keyboard.type("who")
    page.keyboard.press("Tab")
    assert term.value == "whoami "
    page.keyboard.press("Control+u")
    page.keyboard.type("waf block")
    page.keyboard.press("Tab")
    assert "blocklist" in term.text
    assert term.value == "waf block"


def test_keyboard_users_can_leave(term):
    page = term.page
    term.input.focus()
    focused = "document.activeElement.closest('#hero-terminal') !== null"
    page.keyboard.type("ls")
    page.keyboard.press("Tab")
    assert page.evaluate(focused)
    page.keyboard.press("Escape")
    page.keyboard.press("Tab")
    assert not page.evaluate(focused)


def test_live_refresh_keeps_the_typed_line_and_scrollback(term):
    page = term.page
    term.run("echo marker")
    page.keyboard.type("half a comm")
    count = "document.querySelector('#hero-terminal').innerText.match(/Requests inspected\\s+([\\d,]+)/)[1]"
    before = page.evaluate(count)
    page.evaluate("Outloop.live.refresh().then(() => Outloop.live.refresh())")
    assert page.evaluate(count) != before
    assert term.value == "half a comm"
    assert "marker" in term.text


def test_waf_inspect_uses_the_real_api(term):
    with term.page.expect_response(re.compile("/api/secure/test")) as response:
        output = term.run('waf inspect "<iframe src=x>"')
    body = response.value.json()
    assert "BLOCKED (403)" in output
    assert body["request_id"] in output
    assert "XSS-004" in output
    assert "ALLOWED (200)" in term.run('waf inspect "hello there"')
    assert "BLOCKED (403)" in term.run("cat payloads/sqli.txt | waf inspect")


def test_ordinary_commands_never_reach_the_server(term):
    page = term.page
    sent = []
    page.on("request", lambda request: sent.append(request.url))
    term.run("ls -la; cat /etc/hostname; echo 'cat /etc/passwd' > x; bash x")
    assert [url for url in sent if "health/detailed" not in url] == []


def test_output_is_text_not_markup(term):
    term.run("echo '<img src=x onerror=window.hacked=1>' > '<b>x.txt'; cat *x.txt; ls")
    term.run("waf inspect '<img src=x onerror=window.hacked=1>'")
    assert term.page.evaluate("window.hacked === undefined")
    assert term.root.locator(".term-output img, .term-output b").count() == 0


def test_curl_is_limited_to_this_api(term):
    assert '"status":"healthy"' in term.run("curl /api/health")
    assert "HTTP 403" in term.run("curl -i '/api/secure/info?x=<iframe>'")
    for target in ("https://example.com/api/x", "//example.com/api/", "/", "/api/../static/app.js"):
        assert "only this site's own /api/ paths" in term.run(f"curl {target}")


def test_admin_login_is_masked_and_not_in_history(term):
    page = term.page
    assert "waf login" in term.run("waf rules")
    assert "waf login" in term.run("waf block 203.0.113.9")

    term.run("waf login", prompt="Admin key:")
    secret = term.root.locator("input[type=password]")
    assert secret.is_visible()
    page.keyboard.type("wrong-key")
    assert "wrong-key" not in term.root.inner_text()
    page.keyboard.press("Enter")
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('rejected this key')")
    term.ready()

    term.run("waf login", prompt="Admin key:")
    page.keyboard.type(ADMIN_KEY)
    page.keyboard.press("Enter")
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logged in')")
    term.ready()
    assert "30 rules at level high" in term.run("waf rules --level high")
    assert term.run("waf block 203.0.113.9") == "Blocked 203.0.113.9"
    assert term.run("waf blocklist") == "203.0.113.9"
    assert term.run("waf unblock 203.0.113.9") == "Unblocked 203.0.113.9"
    assert "Logged out" in term.run("waf logout")

    term.run(f"waf login {ADMIN_KEY}")
    history = term.run("history")
    assert "waf login" in history
    assert ADMIN_KEY not in history
    assert ADMIN_KEY not in page.evaluate("JSON.stringify(localStorage)")


def test_threat_terminal_follows_the_live_stream(open_page):
    page = open_page()
    hero = Term(page).ready()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    hero.ready()
    threats = Term(page, "threat")
    wait_until(page, "document.querySelector('#threat-terminal').innerText.includes('tail -f')")
    hero.run("waf inspect '<iframe>'")
    wait_until(page, "document.querySelector('#threat-terminal').innerText.includes('XSS-004')")
    row = page.locator("#threat-rows tr", has_text="XSS-004")
    assert "127.0.0.1" in row.inner_text()
    assert "Iframe injection" in row.inner_text()
    threats.input.focus()
    page.keyboard.press("Control+c")
    threats.ready()
    assert "XSS-004" in threats.run("grep XSS /var/log/waf/threats.log")


def test_sandbox_presets_type_into_the_terminal(open_page):
    page = open_page()
    sandbox = Term(page, "sandbox").ready("inspect>")
    page.locator("[data-preset=xss]").click()
    verdict = page.locator("#verdict-pane")
    wait_until(page, "document.querySelector('#verdict-pane').innerText.includes('Blocked (403)')")
    assert "XSS-001" in verdict.inner_text()
    assert "<script>fetch(" in sandbox.text
    assert page.locator("#step-verdict").get_attribute("data-state") == "blocked"
    page.locator("[data-preset=clean]").click()
    wait_until(page, "document.querySelector('#verdict-pane').innerText.includes('Allowed (200)')")


def test_phone_keyboard_keys(open_page):
    page = open_page(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
    term = Term(page).ready()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    term.ready()
    term.output.tap()
    page.keyboard.type("cat REA")
    term.root.get_by_role("button", name="Complete").tap()
    assert term.value == "cat README.md "
    term.root.get_by_role("button", name="Stop").tap()
    assert term.value == ""
