"""A small shop with real holes, to prove that attacks work without Outloop and fail behind it.

It only listens on 127.0.0.1, keeps its database in memory and reads files from its own temporary folder.
Never put it anywhere else.
"""

import argparse
import sqlite3
import tempfile
from pathlib import Path

from aiohttp import web

PRODUCTS = [("Canvas tote", 24), ("Enamel mug", 14), ("Wool socks", 12), ("Field notebook", 9), ("Oak coaster", 7), ("Linen apron", 38)]
STYLE = "body{font:16px/1.5 system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem}li{margin:.3rem 0}"


def page(title: str, body: str) -> web.Response:
    return web.Response(
        text=f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{title}</title><style>{STYLE}</style><h1>{title}</h1>{body}</html>',
        content_type="text/html",
    )


def app() -> web.Application:
    db = sqlite3.connect(":memory:")
    db.execute("create table products (name text, price int)")
    db.execute("create table users (email text, password text)")
    db.executemany("insert into products values (?, ?)", PRODUCTS)
    db.execute("insert into users values ('owner@shop.test', 'made-up-password')")
    folder = Path(tempfile.mkdtemp(prefix="outloop-target-"))
    (folder / "public").mkdir()
    (folder / "public" / "returns.txt").write_text("Send it back within 30 days.")
    (folder / "secret.txt").write_text("made-up-secret")

    async def home(_: web.Request) -> web.Response:
        return page(
            "Paper & Oak",
            '<form action="/search"><label>Search <input name="q"></label> <button>Go</button></form><p><a href="/help?page=returns.txt">Returns</a></p>',
        )

    async def search(request: web.Request) -> web.Response:
        q = request.query.get("q", "")
        try:
            rows = db.execute(f"select name, price from products where name like '%{q}%'").fetchall()  # Hole: SQL injection.
        except sqlite3.Error as error:
            return web.Response(text=f"database error: {error}", status=500)
        return page(f"Results for {q}", "<ul>" + "".join(f"<li>{n}, {p}</li>" for n, p in rows) + "</ul>")  # Hole: reflected script.

    async def help_page(request: web.Request) -> web.Response:
        file = (folder / "public" / request.query.get("page", "returns.txt")).resolve()  # Hole: path traversal, held inside the folder.
        if folder.resolve() not in file.parents or not file.is_file():
            raise web.HTTPNotFound
        return page("Help", f"<p>{file.read_text()}</p>")

    async def review(request: web.Request) -> web.Response:
        data = await request.json() if request.content_type == "application/json" else dict(await request.post())
        return web.json_response({"saved": True, "review": str(data.get("text", ""))[:2000]})

    async def echo(request: web.Request) -> web.Response:
        body = await request.read()
        return web.json_response(
            {"method": request.method, "target": request.raw_path, "headers": [[k, v] for k, v in request.headers.items()], "length": len(body)},
            headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
        )

    application = web.Application(client_max_size=64 << 20)
    application.add_routes(
        [web.get("/", home), web.get("/search", search), web.get("/help", help_page), web.post("/review", review), web.route("*", "/echo{rest:.*}", echo)]
    )
    return application


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3000)
    web.run_app(app(), host="127.0.0.1", port=parser.parse_args().port)
