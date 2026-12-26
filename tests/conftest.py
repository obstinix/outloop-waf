import contextlib
import socket

import aiohttp
import pytest
from aiohttp import web

from bench import target
from outloop import config, proxy


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.asynccontextmanager
async def running(app: web.Application):
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=0.1)
    await runner.setup()
    port = free_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        await runner.cleanup()


@contextlib.asynccontextmanager
async def outloop(upstream: str, settings: str = "", engine=None):
    text = f'upstream = "{upstream}"\nlisten = "127.0.0.1:{free_port()}"\n{settings}\n'
    if "[log]" not in settings:
        text += '[log]\nfile = ""\n'
    waf = proxy.Proxy(config.parse(text), engine=engine)
    runner = await proxy.serve(waf)
    waf.url = f"http://127.0.0.1:{waf.config.port}"
    try:
        yield waf
    finally:
        await runner.cleanup()
        await waf.close()


@pytest.fixture
async def shop():
    async with running(target.app()) as url:
        yield url


@pytest.fixture
async def waf(shop):
    async with outloop(shop) as proxy_:
        yield proxy_


@pytest.fixture
async def http():
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        yield session
