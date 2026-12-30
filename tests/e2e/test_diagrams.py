"""
The architecture diagrams on the page, and their Mermaid copies.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
NAMES = ["overview", "lifecycle", "feed", "deployment"]


@pytest.fixture
def page(open_page):
    return open_page("/")


def test_tabs_work_with_the_keyboard(page):
    page.locator("#tab-overview").focus()
    for name in NAMES[1:]:
        page.keyboard.press("ArrowRight")
        assert page.locator(f"#panel-{name}").is_visible()
        assert page.locator("#architecture-diagrams [role=tabpanel]:visible").count() == 1


@pytest.mark.parametrize("name", NAMES)
def test_labels_fit_their_boxes(page, name):
    page.locator(f"#tab-{name}").click()
    page.evaluate("document.fonts.ready")
    spilling = page.evaluate("""(id) => [...document.querySelectorAll(`#${id} .diagram-node`)].flatMap((node) => {
        const box = node.querySelector('rect').getBBox();
        return [...node.querySelectorAll('text')].filter((text) => {
            const area = text.getBBox();
            return area.x + area.width > box.x + box.width - 5 || area.y + area.height > box.y + box.height;
        }).map((text) => text.textContent);
    })""", f"panel-{name}")
    assert spilling == []


def test_every_node_explains_itself_on_focus(page):
    for name in NAMES:
        page.locator(f"#tab-{name}").click()
        for node in page.locator(f"#panel-{name} .diagram-node").all():
            node.focus()
            title = page.locator(".diagram-info-title").inner_text()
            assert title and node.get_attribute("aria-label").startswith(title)
            source = page.locator(".diagram-info-source").inner_text()
            assert not source or (ROOT / source).exists(), source


def test_hovering_explains_a_node(page):
    page.locator("#panel-overview [data-node=engine]").hover()
    assert page.locator(".diagram-info-title").inner_text() == "WAF engine"
    assert page.locator(".diagram-info-source").inner_text() == "api/waf/engine.py"


def test_scrolling_under_a_resting_mouse_keeps_the_explanation(page):
    page.locator("#panel-overview [data-node=engine]").hover()
    page.locator("#panel-overview [data-node=redis]").focus()
    page.evaluate("scrollBy(0, 60)")
    page.wait_for_timeout(300)
    assert page.locator(".diagram-info-title").inner_text() == "Upstash Redis"


@pytest.mark.parametrize("kind,end", [("clean", "allowed"), ("attack", "event")])
def test_a_request_travels_to_its_outcome(open_page, kind, end):
    page = open_page("/", reduced_motion="reduce")
    page.locator("#tab-lifecycle").click()
    page.locator(f"[data-send={kind}]").click()
    page.locator(f"#panel-lifecycle [data-node={end}].visited").wait_for(state="attached")
    other = {"allowed": "event", "event": "allowed"}[end]
    assert page.locator(f"#panel-lifecycle [data-node={other}].visited").count() == 0


def test_the_animation_finishes(page):
    page.locator("#tab-lifecycle").click()
    page.locator("[data-send=attack]").click()
    page.locator("#panel-lifecycle .diagram-dot.moving").wait_for(state="attached")
    page.locator("#panel-lifecycle [data-node=event].visited").wait_for(state="attached", timeout=15000)


def test_mermaid_copy_has_the_same_boxes(page):
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    for name, block in zip(NAMES, re.findall(r"```mermaid\n(.*?)```", text, re.S)):
        ids = page.locator(f"#panel-{name} .diagram-node").evaluate_all("(nodes) => nodes.map((n) => n.dataset.node)")
        missing = [node for node in ids if not re.search(rf"\b{node}[\[{{]", block)]
        assert missing == [], name
