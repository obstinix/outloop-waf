# Test bench

`python -m bench.demo` starts a shop with real holes, Outloop in front of it, the console, and scripted visitors. Everything listens on 127.0.0.1 only.

## Repeating the measurement

Put three public collections in one folder. Together they take about 1.3 GB.

| Folder | Source | Version used |
|---|---|---|
| `gotestwaf/` | [wallarm/gotestwaf](https://github.com/wallarm/gotestwaf), MIT | `5daeba0` |
| `crs/` | [coreruleset/coreruleset](https://github.com/coreruleset/coreruleset), Apache-2.0 | `f6d2825` |
| `openappsec/` | [malicious.zip](https://downloads.openappsec.io/waf-comparison-project/malicious.zip) and [legitimate.zip](https://downloads.openappsec.io/waf-comparison-project/legitimate.zip) from the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project), Apache-2.0 | files of 2023-07-17 and 2024-12-01 |

```
pip install -e ".[dev]"
python -m bench.measure FOLDER
python -m bench.report
```

`measure` writes `results.json`. `report` turns it into the site and the table in the main README.

- A hash of the payload, or of the recording's name for browsing, decides which half a request belongs to. Rules may only be tuned on the half called `tune`.
- The requests go straight to the inspection engine. The proxy around it has its own tests.
- CRS tests above its default paranoia level are left out. So is `933111.yaml` on a computer whose antivirus software blocks it, as it did for the published run.
- GoTestWAF cases for gRPC and GraphQL, and its raw requests, are left out, because Outloop does not parse those formats.
