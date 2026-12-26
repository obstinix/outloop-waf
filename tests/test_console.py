import json

import pytest
from aiohttp import web
from conftest import outloop, running

from outloop import __main__, config
from outloop.console import Console, parse_http


@pytest.fixture
async def panel(shop):
    async with outloop(shop) as waf:
        console = Console(waf)
        async with running(console.app()) as url:
            console.url = url
            console.auth = {"Authorization": f"Bearer {console.token}"}
            yield console


@pytest.mark.parametrize("path", ["/api/state", "/api/requests", "/api/live", "/api/rules", "/metrics"])
async def test_everything_needs_the_token(panel, http, path):
    for headers in ({}, {"Authorization": "Bearer wrong"}):
        async with http.get(panel.url + path, headers=headers) as r:
            assert r.status == 401


async def test_other_hosts_are_refused(panel, http):
    async with http.get(panel.url + "/api/state", headers={**panel.auth, "Host": "evil.test:9000"}) as r:
        assert r.status == 403


async def test_state_shows_real_traffic(panel, http):
    async with http.get(panel.proxy.url + "/search?q=<script>"):
        pass
    async with http.get(panel.url + "/api/state", headers=panel.auth) as r:
        state = await r.json()
    assert (
        state["outcomes"]["blocked"] == 1
        and state["rules"][0][0] == "xss-script"
        and state["minutes"][-1]["blocked"] + state["minutes"][-2].get("blocked", 0) == 1
    )
    async with http.get(panel.url + "/metrics", headers=panel.auth) as r:
        assert 'outloop_requests_total{outcome="blocked"} 1' in await r.text()


async def test_live_feed(panel, http):
    async with http.get(panel.url + "/api/live", headers=panel.auth) as feed:
        async with http.get(panel.proxy.url + "/search?q=mug"):
            pass
        assert json.loads(await feed.content.readline())["target"] == "/search?q=mug"


async def test_mode_and_bans(panel, http):
    async def call(method, path, data=None):
        async with http.request(method, panel.url + path, headers=panel.auth, json=data) as r:
            return r.status

    assert await call("POST", "/api/mode", {"mode": "monitor"}) == 200 and panel.proxy.mode == "monitor"
    assert await call("POST", "/api/mode", {"mode": "off"}) == 400
    assert await call("POST", "/api/bans", {"ip": "127.0.0.1", "minutes": 5}) == 200
    async with http.get(panel.proxy.url + "/") as r:
        assert r.status == 403
    assert await call("DELETE", "/api/bans/127.0.0.1") == 200 and await call("DELETE", "/api/bans/127.0.0.1") == 404
    assert await call("POST", "/api/bans", {"ip": "house", "minutes": 5}) == 400


async def test_try_a_request(panel, http):
    async with http.post(panel.url + "/api/try", headers=panel.auth, json={"request": "GET /search?q=1' or 1=1-- HTTP/1.1\nHost: a"}) as r:
        result = await r.json()
    assert result["blocked"] and result["hits"][0]["rule"] == "sql-structure"
    async with http.post(panel.url + "/api/try", headers=panel.auth, json={"request": "hello"}) as r:
        assert r.status == 400


async def test_files_outside_the_interface_are_not_served(panel, http):
    for path in ("/%2e%2e/console.py", "/..%5cconsole.py", "/rules.toml"):
        async with http.get(web.URL(panel.url + path, encoded=True) if hasattr(web, "URL") else panel.url + path) as r:
            assert r.status == 404


def test_typed_requests():
    r = parse_http("POST /a b?c=d HTTP/1.1\r\nX: y\r\n\r\nbody")
    assert (r.method, r.target, r.header("x"), r.body) == ("POST", "/a%20b?c=d", "y", b"body")


def test_the_sample_configuration_is_valid():
    assert config.parse(config.SAMPLE) == config.Config("http://127.0.0.1:3000")


@pytest.mark.parametrize(
    "text",
    [
        "",
        'upstream = "ftp://x"',
        'upstream = "http://x/path"',
        'upstream = "http://x"\nmode = "off"',
        'upstream = "http://x"\nthreshold = 0',
        'upstream = "http://x"\ntypo = 1',
        'upstream = "http://x"\ndeny = ["house"]',
        'upstream = "http://x"\nlisten = "8080"',
        'upstream = "http://x"\nthreshold = true',
        "[[[",
    ],
)
def test_mistakes_are_reported(text):
    with pytest.raises(config.ConfigError):
        config.parse(text)


def test_command_line(tmp_path, capsys):
    file = str(tmp_path / "o.toml")
    assert __main__.main(["init", "-c", file]) == 0 and __main__.main(["init", "-c", file]) == 1
    assert __main__.main(["check", "-c", file]) == 0
    assert __main__.main(["check", "-c", file + "x"]) == 2 and "cannot read" in capsys.readouterr().err
