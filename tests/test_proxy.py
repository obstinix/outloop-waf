import asyncio
import json
import time

import aiohttp
import pytest
from aiohttp import web
from conftest import free_port, outloop, running

ATTACKS = {
    "sql": ("/search?q=%27%20union%20select%20email,password%20from%20users--", "made-up-password"),
    "script": ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "<script>alert(1)</script>"),
    "path": ("/help?page=../secret.txt", "made-up-secret"),
}


@pytest.mark.parametrize("name", ATTACKS)
async def test_the_attack_works_without_outloop_and_fails_behind_it(shop, waf, http, name):
    target, loot = ATTACKS[name]
    async with http.get(aiohttp.client.URL(shop + target, encoded=True)) as direct:
        assert loot in await direct.text()
    async with http.get(aiohttp.client.URL(waf.url + target, encoded=True)) as guarded:
        page = await guarded.text()
        assert guarded.status == 403 and loot not in page
        assert guarded.headers["X-Request-Id"] in page
        assert not any(h["rule"] in page for h in waf.journal.recent[-1]["hits"])


async def test_ordinary_use_is_untouched(waf, http):
    async with http.get(waf.url + "/search?q=mug") as r:
        assert r.status == 200 and "Enamel mug" in await r.text()
    async with http.get(waf.url + "/help?page=returns.txt") as r:
        assert "30 days" in await r.text()
    async with http.post(waf.url + "/review", json={"text": "It's lovely; I'd buy it again!"}) as r:
        assert (await r.json())["saved"]
    assert waf.journal.outcomes == {"passed": 3}


async def test_the_application_sees_the_request_as_sent(waf, http):
    target = "/echo/a%2Fb/%E2%9C%93?x=1%2B1&y=a%20b&&z"
    async with http.put(
        aiohttp.client.URL(waf.url + target, encoded=True),
        data=b"x" * 200_000,
        headers={"X-Forwarded-For": "6.6.6.6", "X-Custom": "yes", "Connection": "X-Private", "X-Private": "1"},
    ) as r:
        seen = await r.json()
        assert r.headers.getall("Set-Cookie") == ["a=1", "b=2"]
    headers = {k.lower(): v for k, v in seen["headers"]}
    assert (seen["method"], seen["target"], seen["length"]) == ("PUT", target, 200_000)
    assert headers["x-forwarded-for"] == "127.0.0.1" and headers["x-custom"] == "yes" and "x-private" not in headers
    assert headers["host"] == waf.url.removeprefix("http://")


async def test_monitor_mode_lets_it_through_and_says_so(shop, http):
    async with outloop(shop, 'mode = "monitor"') as waf, http.get(waf.url + "/search?q=<script>") as r:
        assert r.status == 200
        assert waf.journal.recent[-1]["outcome"] == "flagged" and waf.journal.recent[-1]["score"] >= 5


class Broken:
    def inspect(self, _):
        raise RuntimeError("bug")


class Slow:
    def inspect(self, _):
        time.sleep(0.6)


@pytest.mark.parametrize("engine", [Broken(), Slow()])
@pytest.mark.parametrize(("choice", "status"), [("block", 503), ("allow", 200)])
async def test_when_inspection_fails(shop, http, engine, choice, status):
    async with outloop(shop, f'on_error = "{choice}"\n[limits]\ninspect_seconds = 0.2', engine) as waf:
        async with http.post(waf.url + "/echo", data=b"a" * 40_000) as r:
            assert r.status == status
        assert "inspection" in waf.journal.recent[-1]["reason"]


@pytest.mark.parametrize(("choice", "status"), [("block", 413), ("allow", 200)])
@pytest.mark.parametrize("chunked", [True, False])
async def test_oversized_bodies(shop, http, choice, status, chunked):
    async def pieces():
        for _ in range(30):
            yield b"a" * 10_000

    async with outloop(shop, f'on_oversized = "{choice}"\n[limits]\nbody_bytes = 50000') as waf:
        async with http.post(waf.url + "/echo", data=pieces() if chunked else b"a" * 300_000) as r:
            assert r.status == status
            if status == 200:
                assert (await r.json())["length"] == 300_000
                assert waf.journal.recent[-1]["outcome"] == "flagged"


async def test_application_down_slow_or_cut_off(http):
    async def slow(_):
        await asyncio.sleep(1)

    async def cut(request):
        r = web.StreamResponse(headers={"Content-Length": "100"})
        await r.prepare(request)
        await r.write(b"half")
        request.transport.close()
        return r

    async with outloop(f"http://127.0.0.1:{free_port()}") as waf, http.get(waf.url + "/") as r:
        assert r.status == 502
    app = web.Application()
    app.add_routes([web.get("/slow", slow), web.get("/cut", cut)])
    async with running(app) as url, outloop(url, "[limits]\nupstream_seconds = 0.3") as waf:
        async with http.get(waf.url + "/slow") as r:
            assert r.status == 504
        with pytest.raises(aiohttp.ClientPayloadError):
            async with http.get(waf.url + "/cut") as r:
                await r.read()
        assert waf.journal.outcomes["failed"] == 2


async def raw(waf, data: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", waf.config.port)
    writer.write(data)
    answer = await asyncio.wait_for(reader.readline(), 5)
    writer.close()
    return answer


@pytest.mark.parametrize(
    ("data", "status"),
    [
        (b"GET / HTTP/1.1\r\n\r\n", b"400"),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", b"400"),
        (b"GET http://evil.test/ HTTP/1.1\r\nHost: a\r\n\r\n", b"400"),
        (b"GET /a#b HTTP/1.1\r\nHost: a\r\n\r\n", b"400"),
        (b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /x HTTP/1.1\r\n\r\n", b"400"),
        (b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", b"400"),
        (b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", b"400"),
        (b"GET / HTTP/1.1\r\nHost: a\r\nBad Header: x\r\n\r\n", b"400"),
        (b"nonsense\r\n\r\n", b"400"),
        (b"GET /" + b"a" * 20000 + b" HTTP/1.1\r\nHost: a\r\n\r\n", b"400"),
        (b"TRACE / HTTP/1.1\r\nHost: a\r\n\r\n", b"405"),
        (b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", b"501"),
        (b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc", b"415"),
    ],
)
async def test_malformed_requests_never_reach_the_application(waf, data, status):
    answer = await raw(waf, data)
    assert answer.split(b" ")[1] == status
    assert waf.journal.outcomes["passed"] == 0


async def test_raw_bytes_in_the_target_are_refused(waf):
    assert b" 400 " in await raw(waf, b"GET /echo?q=\xff HTTP/1.1\r\nHost: a\r\n\r\n")


async def test_expect_continue_is_answered(waf):
    reader, writer = await asyncio.open_connection("127.0.0.1", waf.config.port)
    writer.write(b"POST /echo HTTP/1.1\r\nHost: a\r\nUser-Agent: t\r\nContent-Length: 3\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
    assert b"100 Continue" in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
    writer.write(b"abc")
    assert b"200 OK" in await asyncio.wait_for(reader.read(), 3)
    writer.close()


async def test_head_and_empty_answers(shop, http):
    async with outloop(shop) as waf, http.head(waf.url + "/echo") as r:
        assert r.status == 200 and await r.read() == b""


async def test_rate_limit_and_deny_list(shop, http):
    async with outloop(shop, "[rate]\nper_second = 0.5\nburst = 3") as waf:
        seen = []
        for _ in range(5):
            async with http.get(waf.url + "/") as r:
                seen.append(r.status)
        assert seen == [200, 200, 200, 429, 429] and r.headers["Retry-After"] == "2"
    async with outloop(shop, 'deny = ["127.0.0.0/8"]') as waf, http.get(waf.url + "/") as r:
        assert r.status == 403


@pytest.mark.parametrize(
    ("trusted", "sent", "expected"),
    [
        ("", "9.9.9.9", "127.0.0.1"),
        ('"127.0.0.1"', "9.9.9.9", "9.9.9.9"),
        ('"127.0.0.1"', "1.1.1.1, 9.9.9.9", "9.9.9.9"),
        ('"127.0.0.1", "10.0.0.0/8"', "1.1.1.1, 10.0.0.2", "1.1.1.1"),
        ('"127.0.0.1"', "junk", "127.0.0.1"),
    ],
)
async def test_the_client_address_cannot_be_forged(shop, http, trusted, sent, expected):
    async with outloop(shop, f"trusted_proxies = [{trusted}]") as waf, http.get(waf.url + "/", headers={"X-Forwarded-For": sent}):
        pass
    assert waf.journal.recent[-1]["client"] == expected


async def test_the_log_is_one_json_object_per_line_without_secrets(shop, http, tmp_path):
    file = (tmp_path / "waf.log").as_posix()
    async with outloop(shop, f'[log]\nfile = "{file}"') as waf:
        async with http.get(aiohttp.client.URL(waf.url + "/search?q=a%0ab&token=hunter2", encoded=True)):
            pass
        async with http.get(waf.url + "/search?q=<script>"):
            pass
    text = (tmp_path / "waf.log").read_text("utf-8")
    lines = [json.loads(line) for line in text.splitlines()]
    assert [e["outcome"] for e in lines] == ["passed", "blocked"] and "hunter2" not in text
    assert lines[1]["hits"][0]["rule"] == "xss-script"
