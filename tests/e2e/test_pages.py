"""
Every page under the production Content-Security-Policy.
"""
import re

import pytest

from tests.e2e.conftest import ADMIN_KEY, wait_until

WIDTHS = [360, 390, 768, 1024, 1280, 1920]


def test_production_headers_are_applied(open_page):
    page = open_page("/api/live")
    headers = page.request.get("/api/docs").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert "worker-src 'self' blob:" in headers["content-security-policy"]
    assert "http" not in headers["content-security-policy"].split("connect-src")[0]


def test_home_page_has_no_errors(open_page):
    page = open_page()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    page.wait_for_timeout(300)
    assert page.problems == []


def test_home_page_works_without_animation_files(open_page):
    page = open_page(block="**/vendor/gsap/**")
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    page.locator("[data-preset=sqli]").click()
    wait_until(page, "document.querySelector('#verdict-pane').innerText.includes('SQLI-')")
    assert page.locator("#stat-rules-val").inner_text() == "57"
    assert page.locator("#rules").evaluate("el => getComputedStyle(el).opacity") == "1"
    assert [p for p in page.problems if "ERR_FAILED" not in p and "403" not in p] == []


@pytest.mark.parametrize("width", WIDTHS)
def test_no_horizontal_scrolling(open_page, width):
    page = open_page(viewport={"width": width, "height": 800})
    page.locator("#admin-toggle").click()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    assert page.evaluate("document.documentElement.scrollWidth") == width
    # body hides overflow, so also check that no section is cut off
    wide = page.evaluate("""() => [...document.querySelectorAll('section, .panel, .term, .table-scroll, .code-block, footer, .attack, h1, h2, h3, p')]
        .filter((el) => !el.parentElement.closest('.table-scroll')).filter((el) => el.getBoundingClientRect().right > document.documentElement.clientWidth + 1).map((el) => el.id || el.className)""")
    assert wide == []


def test_boot_screen_is_short_and_plays_once(open_page):
    page = open_page(booted=False)
    length = page.evaluate("""() => Math.max(...document.getAnimations()
        .filter((a) => a.effect.target.closest('.boot-loader') && a.effect.getTiming().iterations === 1)
        .map((a) => a.effect.getComputedTiming().endTime))""")
    assert 0 < length < 1500
    page.keyboard.press("x")
    assert page.locator("#boot-loader").is_hidden()
    page.reload()
    assert page.locator("#boot-loader").is_hidden()


def test_reduced_motion(open_page):
    page = open_page(booted=False, reduced_motion="reduce")
    assert page.locator("#boot-loader").is_hidden()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    page.locator("[data-preset=xss]").click()
    wait_until(page, "document.querySelector('#verdict-pane').innerText.includes('XSS-001')")
    assert page.evaluate("document.getAnimations().length") == 0


def test_keyboard_only_use(open_page):
    """Reach every main control with Tab alone and open the workspace without a mouse."""
    page = open_page()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    seen = set()
    for _ in range(120):
        page.keyboard.press("Tab")
        current = page.evaluate("""() => {
            const el = document.activeElement;
            const term = el.closest('.term');
            return (term && term.id) || el.id || el.dataset.preset || el.textContent.trim();
        }""")
        seen.add(current)
        if current == "admin-toggle" and page.locator("#admin-body").is_hidden():
            page.keyboard.press("Enter")
    expected = {
        "Skip to content", "hero-terminal", "sandbox-terminal", "threat-terminal", "admin-terminal", "xss", "btn-inspect",
        "tab-overview", "tab-windows", "admin-toggle", "admin-key-field", "Swagger UI", "gravity-button",
    }
    assert expected <= seen, expected - seen


def test_mobile_menu(open_page):
    page = open_page(viewport={"width": 390, "height": 844})
    menu = page.locator("#menu-button")
    menu.click()
    page.locator("#site-nav a", has_text="Detection").click()
    assert menu.get_attribute("aria-expanded") == "false"
    assert page.url.endswith("#detection")
    menu.click()
    page.keyboard.press("Escape")
    page.locator("#site-nav").wait_for(state="hidden")


def test_admin_workspace_unlocks_and_blocks(open_page):
    page = open_page()
    page.get_by_role("button", name="Enter the key").click()
    page.locator("#admin-key-field").fill("wrong")
    page.get_by_role("button", name="Save key").click()
    page.get_by_text("Invalid admin key").wait_for()
    page.locator("#admin-key-field").fill(ADMIN_KEY)
    page.get_by_role("button", name="Save key").click()
    page.locator("#rules-rows tr", has_text="SQLI-001").wait_for()
    page.locator("#rules-search-field").fill("nothing like this")
    page.get_by_text("No rule matches this search.").wait_for()
    page.locator("#block-ip").fill("203.0.113.50")
    page.locator("#block-reason").fill("it's a \"test\"")
    page.get_by_role("button", name="Block address").click()
    page.get_by_role("button", name="Unblock 203.0.113.50").click()
    wait_until(page, "document.querySelector('#admin-terminal').innerText.includes('Unblocked 203.0.113.50')")
    page.get_by_role("button", name="Remove key").click()
    page.get_by_text("Save the admin key to see the list.").wait_for()


def test_error_states_when_the_api_is_down(open_page):
    page = open_page(block="**/api/**")
    page.get_by_text("API not reachable").wait_for()
    page.get_by_text("Version not available").wait_for()
    page.get_by_text("Disconnected, trying again").wait_for()
    assert page.locator("#metrics").inner_text().count("Not available, trying again") == 4
    assert "Loading" not in page.locator("main").inner_text()


def test_empty_states(open_page):
    page = open_page()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    text = page.locator("main").inner_text()
    for message in ("No request yet.", "Nothing blocked since you opened this page", "The patterns need the admin key"):
        assert message in text
    assert not re.search("Loading|Waiting|Connecting", text)


def test_try_it_loads_the_sandbox(open_page):
    page = open_page()
    rows = page.locator(".attack")
    assert rows.count() == 7
    for index in (0, 5):
        row = rows.nth(index)
        row.locator("[data-try]").click()
        for rule in row.get_attribute("data-matches").split():
            wait_until(page, "(id) => document.querySelector('#verdict-pane').innerText.includes(id)", rule)


def test_copy_button(browser, server):
    context = browser.new_context(base_url=server, permissions=["clipboard-read", "clipboard-write"])
    page = context.new_page()
    page.goto("/")
    page.locator("#panel-windows .copy-button").click()
    page.locator("#panel-windows .copy-button", has_text="Copied").wait_for()
    assert page.evaluate("navigator.clipboard.readText()").startswith("git clone https://github.com/obstinix/outloop-waf.git")
    context.close()


@pytest.mark.parametrize("path", ["/", "/api/docs"])
def test_pointer_effects_follow_the_mouse(open_page, path):
    page = open_page(path)
    panel = page.locator(".panel, .opblock").first
    panel.wait_for()
    box = panel.bounding_box()
    page.mouse.move(box["x"] + 30, box["y"] + 12)
    page.mouse.move(box["x"] + 60, box["y"] + 14)
    page.locator(".cursor-ring.on").wait_for(state="attached")
    assert panel.locator("> .spotlight").count() == 1
    assert page.evaluate("getComputedStyle(document.body).cursor") != "none"


def test_ring_hides_over_text_fields_and_grows_over_links(open_page):
    page = open_page()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Threat stream')")
    page.locator(".btn-primary").first.hover()
    page.locator(".cursor-ring.on.over").wait_for(state="attached")
    page.locator("#hero-terminal .term-output").hover()
    assert page.locator(".cursor-ring.on").count() == 0


@pytest.mark.parametrize("options", [{"reduced_motion": "reduce"}, {"has_touch": True, "is_mobile": True}])
def test_no_pointer_effects_for_touch_or_reduced_motion(open_page, options):
    page = open_page(**options)
    page.mouse.move(200, 200)
    page.mouse.move(220, 220)
    assert page.locator(".cursor-ring, .spotlight").count() == 0


def test_gravity_easter_egg(open_page):
    page = open_page()
    page.locator("#gravity-button").click()
    wait_until(page, "document.body.classList.contains('zero-gravity')")
    page.locator("#gravity-button").click()
    wait_until(page, "!document.body.classList.contains('zero-gravity')")


def test_swagger_ui_renders_and_authorizes(open_page):
    page = open_page("/api/docs")
    stats = page.locator("#operations-Admin-get_stats")
    stats.wait_for()
    assert page.locator(".opblock").count() == 17
    page.locator(".btn.authorize").click()
    page.locator(".auth-container input").fill(ADMIN_KEY)
    page.locator(".auth-btn-wrapper .btn.authorize").click()
    page.locator(".btn-done").click()
    stats.locator(".opblock-summary-control").click()
    stats.locator(".execute").wait_for()
    page.wait_for_timeout(400)  # Swagger UI resolves the operation after it opens
    with page.expect_response("**/api/admin/stats") as response:
        stats.locator(".execute").click()
    assert response.value.status == 200
    assert page.problems == []


def test_redoc_renders_and_searches(open_page):
    page = open_page("/api/redoc")
    assert page.locator(".site-footer").is_visible()
    page.get_by_role("heading", name="Test a payload").wait_for()
    page.locator("[role=search] input").fill("blocklist")
    page.locator("[role=search] [role=menuitem]").first.wait_for()
    assert page.problems == []


@pytest.mark.parametrize("path", ["/api/docs", "/api/redoc"])
def test_docs_do_not_scroll_sideways_on_a_phone(open_page, path):
    page = open_page(path, viewport={"width": 390, "height": 844})
    if path == "/api/docs":
        page.locator("#operations-Sandbox-test_waf_protection .opblock-summary-control").click()
        page.locator(".opblock-body").wait_for()
    else:
        page.get_by_role("heading", name="Test a payload").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth") == 390


@pytest.mark.parametrize("path", ["/", "/api/docs", "/api/redoc"])
def test_every_page_has_the_same_header_and_footer(open_page, path):
    page = open_page(path)
    assert page.locator(".site-nav a").count() == 7
    assert page.locator(".footer-column").count() == 3
    page.get_by_text("Version 1.0.0").wait_for()
    assert page.locator("#status-bar").count() == 0
