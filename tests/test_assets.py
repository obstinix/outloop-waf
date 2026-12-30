"""
Asset versioning, self-hosting and static route tests.
"""
import re

from fastapi.testclient import TestClient

from api.core import assets


def test_every_page_asset_link_is_versioned(client: TestClient):
    html = client.get("/").text
    links = re.findall(r"/static/[^\"')\s]+", html)
    assert links
    assert [link for link in links if not re.search(r"\?v=[0-9a-f]{10}$", link)] == []


def test_every_linked_asset_loads(client: TestClient):
    pages = client.get("/").text + client.get("/static/style.css").text
    for link in set(re.findall(r"/static/[^\"')\s]+", pages)):
        assert client.get(link).status_code == 200, link


def test_css_font_links_are_versioned(client: TestClient):
    css = client.get("/static/style.css")
    assert css.headers["content-type"].startswith("text/css")
    fonts = re.findall(r"url\('([^']+)'\)", css.text)
    assert fonts and all("?v=" in font for font in fonts)


def test_version_changes_with_content(tmp_path, monkeypatch):
    monkeypatch.setattr(assets, "STATIC_DIR", tmp_path)
    file = tmp_path / "changing.js"
    file.write_text("one")
    first = assets.add_versions('src="/static/changing.js"')
    file.write_text("two, and longer")
    assets._hash_file.cache_clear()
    assert assets.add_versions('src="/static/changing.js"') != first


def test_page_uses_no_third_party_files(client: TestClient):
    html = client.get("/").text
    assert re.findall(r'<(?:script|link)[^>]+(?:src|href)="https?://', html) == []


def test_assets_do_not_use_up_the_rate_limit(client: TestClient):
    """One page load fetches more files than the 20 requests a second allowed per IP."""
    for _ in range(30):
        assert client.get("/static/app.js").status_code == 200
    assert client.get("/api/secure/test").status_code == 200


def test_odd_static_paths_are_still_inspected(client: TestClient):
    response = client.get("/static/%2e%2e/%2e%2e/etc/passwd")
    assert response.status_code == 403
