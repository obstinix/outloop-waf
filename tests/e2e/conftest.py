"""
Browser test fixtures.

Runs the app with the production headers from vercel.json in a background
thread. The tests are skipped when Playwright or a browser is not installed:

    pip install -r requirements-dev.txt
    playwright install chromium      (not needed if Google Chrome is installed)
"""
import socket
import threading
import time

import pytest
import uvicorn

ADMIN_KEY = "browser-test-admin-key"


def wait_until(page, expression, arg=None, timeout=8):
    """Wait for a JavaScript expression. Playwright's own wait_for_function needs eval, which the CSP blocks."""
    end = time.monotonic() + timeout
    while not page.evaluate(expression, arg):
        assert time.monotonic() < end, f"Timed out waiting for: {expression}"
        page.wait_for_timeout(25)


@pytest.fixture(scope="package")
def server():
    """The base URL of a running copy of the app."""
    patch = pytest.MonkeyPatch()
    patch.setenv("WAF_ADMIN_KEY", ADMIN_KEY)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = uvicorn.Config(
        "tests.e2e.prod_app:app", port=port, log_level="error", timeout_graceful_shutdown=1
    )
    instance = uvicorn.Server(config)
    thread = threading.Thread(target=instance.run, daemon=True)
    thread.start()
    while not instance.started:
        assert thread.is_alive(), "The test server did not start"
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    instance.should_exit = True
    thread.join(timeout=5)
    patch.undo()


@pytest.fixture(scope="package")
def browser():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as playwright:
        for options in ({}, {"channel": "chrome"}):
            try:
                instance = playwright.chromium.launch(**options)
                break
            except api.Error:
                continue
        else:
            pytest.skip("No browser: run `playwright install chromium`")
        yield instance
        instance.close()


@pytest.fixture
def open_page(browser, server):
    """Open a path in a clean browser context. The page records its errors in `page.problems`."""
    contexts = []

    def open_(path="/", block=None, booted=True, **options):
        context = browser.new_context(base_url=server, **options)
        contexts.append(context)
        if booted:
            context.add_init_script("sessionStorage.setItem('outloop_booted', '1')")
        page = context.new_page()
        page.set_default_timeout(8000)
        page.problems = []
        page.on("pageerror", lambda error: page.problems.append(str(error)))
        page.on("console", lambda message: page.problems.append(message.text) if message.type == "error" else None)
        if block:
            page.route(block, lambda route: route.abort())
        page.goto(path)
        return page

    yield open_
    for context in contexts:
        context.close()
