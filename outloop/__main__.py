"""Command line: outloop init, outloop check, outloop run."""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from aiohttp.web import BaseRunner

from . import __version__, console
from . import proxy as proxy_module
from .config import SAMPLE, Config, ConfigError, load
from .engine import RuleError


async def run(config: Config) -> None:
    proxy = proxy_module.Proxy(config)
    runners: list[BaseRunner] = [await proxy_module.serve(proxy)]
    print(f"Outloop {__version__} protects {config.upstream}")
    print(f"Visitors connect to http://{config.host}:{config.port} ({config.mode} mode)")
    if config.console_port:
        panel = console.Console(proxy)
        runners.append(await console.serve(panel, config.console_port))
        print(f"Console: http://127.0.0.1:{config.console_port}/#{panel.token}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        for runner in runners:
            await runner.cleanup()
        await proxy.close()


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="outloop", description="A web application firewall that runs in front of one web application.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("init", "write a commented configuration file"),
        ("check", "check the configuration and the rules"),
        ("run", "start the proxy and the console"),
    ):
        commands.add_parser(name, help=text).add_argument("-c", "--config", type=Path, default=Path("outloop.toml"))
    options = parser.parse_args(arguments)
    if options.command == "init":
        if options.config.exists():
            print(f"{options.config} already exists", file=sys.stderr)
            return 1
        options.config.write_text(SAMPLE, "utf-8")
        print(f"Wrote {options.config}. Set upstream, then start with: outloop run")
        return 0
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    try:
        config = load(options.config)
        if options.command == "check":
            engine = proxy_module.Proxy(config).engine
            print(f"{options.config} is fine. {sum(r.level <= engine.level for r in engine.all_rules)} pattern rules are active.")
            return 0
        asyncio.run(run(config))
    except (ConfigError, RuleError) as error:
        print(f"outloop: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"outloop: cannot listen: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
