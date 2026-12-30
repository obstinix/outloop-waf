"""
Every page under the production Content-Security-Policy.
"""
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
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logs stream')")
    page.wait_for_timeout(300)
    assert page.problems == []


def test_home_page_works_without_animation_files(open_page):
    page = open_page(block="**/vendor/gsap/**")
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logs stream')")
    page.locator("[data-preset=sqli]").click()
    wait_until(page, "document.querySelector('#inspector-verdict-pane').innerText.includes('SQLI-')")
    assert page.locator("#stat-rules-val").inner_text() == "57"
    assert page.locator("#rules").evaluate("el => getComputedStyle(el).opacity") == "1"
    assert [p for p in page.problems if "ERR_FAILED" not in p and "403" not in p] == []


@pytest.mark.parametrize("width", WIDTHS)
def test_no_horizontal_scrolling(open_page, width):
    page = open_page(viewport={"width": width, "height": 800})
    page.locator("#admin-workspace-trigger").click()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logs stream')")
    assert page.evaluate("document.documentElement.scrollWidth") == width
    # body hides overflow, so also check that no section is cut off
    wide = page.evaluate("""() => [...document.querySelectorAll('section, .panel, .term, .playground-content > *, footer')]
        .filter((el) => el.getBoundingClientRect().right > document.documentElement.clientWidth + 1).map((el) => el.id || el.className)""")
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
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logs stream')")
    page.locator("[data-preset=xss]").click()
    wait_until(page, "document.querySelector('#inspector-verdict-pane').innerText.includes('XSS-001')")
    assert page.evaluate("document.getAnimations().length") == 0


def test_keyboard_only_use(open_page):
    """Reach every main control with Tab alone and use the workspace without a mouse."""
    page = open_page()
    wait_until(page, "document.querySelector('#hero-terminal').innerText.includes('Logs stream')")
    seen = set()
    for _ in range(70):
        page.keyboard.press("Tab")
        current = page.evaluate("""() => {
            const el = document.activeElement;
            const term = el.closest('.term');
            return (term && term.id) || el.id || el.dataset.preset || el.textContent.trim();
        }""")
        seen.add(current)
        if current == "admin-workspace-trigger":
            page.keyboard.press("Enter")
    expected = {
        "hero-terminal", "sandbox-terminal", "threat-terminal", "admin-terminal", "xss", "btn-analyze-sandbox",
        "rules-search-field", "admin-workspace-trigger", "admin-key-field", "Swagger OpenAPI",
    }
    assert expected <= seen, expected - seen


def test_mobile_menu(open_page):
    page = open_page(viewport={"width": 390, "height": 844})
    menu = page.locator("#menu-toggle-btn")
    menu.click()
    page.locator("#mobile-nav-overlay a", has_text="Workspace").click()
    assert menu.get_attribute("aria-expanded") == "false"
    assert page.url.endswith("#admin")


def test_admin_workspace_unlocks_and_blocks(open_page):
    page = open_page()
    page.locator("#admin-workspace-trigger").click()
    page.locator("#admin-key-field").fill("wrong")
    page.get_by_role("button", name="Sync key").click()
    page.get_by_text("Invalid admin key").wait_for()
    page.locator("#admin-key-field").fill(ADMIN_KEY)
    page.get_by_role("button", name="Sync key").click()
    page.locator("#rules-explorer-tbody tr", has_text="SQLI-001").wait_for()
    page.locator("#admin-block-ip-addr").fill("203.0.113.50")
    page.locator("#admin-block-ip-reason").fill("it's a \"test\"")
    page.get_by_role("button", name="Enforce Ban").click()
    page.get_by_role("button", name="Unblock 203.0.113.50").click()
    wait_until(page, "document.querySelector('#admin-terminal').innerText.includes('Unblocked 203.0.113.50')")


def test_gravity_easter_egg(open_page):
    page = open_page()
    page.locator(".sb-gravity-toggle").click()
    wait_until(page, "document.body.classList.contains('zero-gravity')")
    page.locator(".sb-gravity-toggle").click()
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
    page.get_by_role("heading", name="Test a payload").wait_for()
    page.locator("[role=search] input").fill("blocklist")
    page.locator("[role=search] [role=menuitem]").first.wait_for()
    assert page.problems == []
