# Third-party files

Served from this site so that pages work without a CDN and the
Content-Security-Policy can stay at `script-src 'self'`.

| Folder | Package | Version | License |
|---|---|---|---|
| `gsap/` | gsap (core, ScrollTrigger) | 3.12.5 | GSAP standard license, https://gsap.com/standard-license |
| `swagger-ui/` | swagger-ui-dist | 5.36.0 | Apache-2.0 |
| `redoc/` | redoc | 2.5.4 | MIT |
| `fonts/` | @fontsource-variable/space-grotesk, @fontsource-variable/jetbrains-mono | 6.0.1 | OFL-1.1 |

Changes from the published files:

- Source map comments are removed, because the maps are not included.
- `redoc.standalone.js` no longer loads the Redocly logo image from
  `cdn.redoc.ly`. The policy blocks it. The "API docs by Redocly" link stays.
