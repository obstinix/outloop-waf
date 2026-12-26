<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/outloop-dark.svg">
    <img src="assets/logo/outloop-light.svg" alt="" width="96">
  </picture>
</p>

# Outloop

A small web application firewall that runs in front of one web application. It reads every request, undoes the tricks that hide an attack, and refuses what scores too high.

[Documentation and results](https://obstinix.github.io/outloop-waf/) | [40-second demo](https://github.com/obstinix/outloop-waf/releases/download/v2.0.0/outloop-demo.mp4)

![The console's live log. Requests that pass continue across a vertical line to the application's answer. Attacks stop at the line.](assets/screenshots/traffic.png)

## Features

- Reverse proxy with block and monitor modes, configurable rules, scores and exclusions
- Reads path, query, cookies, headers, forms, JSON, multipart fields, file names and base64
- Covers SQL and NoSQL injection, cross-site scripting, path traversal, command and template injection, SSRF, XXE, Log4Shell, scanners and malformed HTTP
- Rate limit per address, deny lists, trusted proxies
- One JSON log line per request, with secrets removed, and Prometheus metrics
- A console on 127.0.0.1 with the live log, rules, real counts and a place to try a request

## Results

Share of requests stopped, on the half of each public collection that was not used for tuning:

<!-- results -->
| Test | Requests | Level 1 | Level 2 |
|---|---|---:|---:|
| Attacks stopped | openappsec payloads, 36,638 requests | 94.3% | 94.7% |
| Attacks stopped | GoTestWAF, 384 requests | 83.1% | 83.9% |
| Attacks stopped | OWASP CRS regression tests, 1,035 requests | 48.1% | 53.0% |
| Harmless requests wrongly stopped | 343 recordings of real browsing, 527,062 requests | 0.45% | 1.43% |
<!-- /results -->

Most of the CRS tests are fragments that check one CRS rule, not working attacks. [bench/README.md](bench/README.md) explains the method and how to repeat it.

## Use

Needs Python 3.11 or newer.

```
pip install .
outloop init     # writes outloop.toml, where you set upstream
outloop run      # prints the console link
```

Start with `mode = "monitor"`, look at what is flagged, and use "Copy an exclusion for this" in the console for harmless requests. Then switch to `"block"`.

To see it at work without an application of your own:

```
python -m bench.demo
```

## Limits

- Some attacks get through and some harmless requests are stopped. It does not replace fixing the application.
- It does not read responses, support WebSocket or HTTP/2, or end TLS.
- Counts, temporary blocks and rate limits live in the memory of one process.
- Never put the console or the test shop on a public address. Both listen on 127.0.0.1 only.

## Development

```
pip install -e ".[dev]"
pytest
ruff check . && mypy
```

| Folder | Contents |
|---|---|
| `outloop/` | Engine, proxy, console and `rules.toml` |
| `bench/` | Test shop, public collections, measurement and report |
| `docs/` | The site, written by `python -m bench.report` |

The fonts are [Commit Mono](https://commitmono.com) and [Atkinson Hyperlegible](https://www.brailleinstitute.org/freefont/), both under the SIL Open Font License. The way SQL is recognised was inspired by [libinjection](https://github.com/libinjection/libinjection).

[MIT](LICENSE)
