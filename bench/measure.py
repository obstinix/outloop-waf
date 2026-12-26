"""Measures detection and false alarms on public collections, and writes bench/results.json.

    python -m bench.measure DATA

DATA holds three things (see bench/README.md): gotestwaf/, crs/, and openappsec/ with its two zip files.
"""

import argparse
import json
import platform
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime
from multiprocessing import Pool
from pathlib import Path

from bench import corpora
from outloop import __version__
from outloop.engine import Engine

THRESHOLD = 5
_engines: list[Engine] = []


def judge(sample: corpora.Sample) -> tuple:
    if not _engines:
        _engines.extend((Engine(level=1), Engine(level=2)))
    start = time.perf_counter()
    verdict = _engines[0].inspect(sample.request)
    elapsed = time.perf_counter() - start
    strict = _engines[1].inspect(sample.request)
    rules = [h.rule for h in verdict.hits] if verdict.score >= THRESHOLD else []
    return sample.source, sample.group, sample.attack, sample.split, verdict.score >= THRESHOLD, strict.score >= THRESHOLD, elapsed, rules


def samples(data: Path, every: int) -> Iterator[corpora.Sample]:
    yield from corpora.gotestwaf(data / "gotestwaf")
    yield from corpora.crs(data / "crs")
    yield from corpora.openappsec(data / "openappsec", every)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("--every", type=int, default=1, help="use every nth legitimate request")
    parser.add_argument("--processes", type=int, default=8)
    options = parser.parse_args()

    total: Counter = Counter()
    blocked: Counter = Counter()
    strict: Counter = Counter()
    alarms: dict[str, Counter] = {"tune": Counter(), "held-out": Counter()}
    noisy: dict[str, Counter] = {"tune": Counter(), "held-out": Counter()}
    sites: dict[str, set] = defaultdict(set)
    times: list[float] = []
    with Pool(options.processes) as pool:
        for source, group, attack, split, hit, hit2, elapsed, rules in pool.imap_unordered(judge, samples(options.data, options.every), chunksize=64):
            key = (source, group if attack else "browsing", attack, split)
            total[key] += 1
            blocked[key] += hit
            strict[key] += hit2
            if not attack:
                times.append(elapsed * 1000)
                sites[split].add(group)
                if hit:
                    alarms[split].update(set(rules))
                    noisy[split][group] += 1
            if sum(total.values()) % 50_000 == 0:
                print(sum(total.values()), file=sys.stderr, flush=True)
    times.sort()
    rows = [
        {"source": s, "group": g, "attack": a, "split": p, "requests": total[s, g, a, p], "blocked": blocked[s, g, a, p], "blocked_level_2": strict[s, g, a, p]}
        for s, g, a, p in sorted(total)
    ]
    result = {
        "version": __version__,
        "date": datetime.now(UTC).date().isoformat(),
        "machine": f"{platform.system()}, Python {platform.python_version()}, {options.processes} processes",
        "every": options.every,
        "rows": rows,
        "sites": {
            split: {"visited": len(sites[split]), "with_false_alarms": len(noisy[split]), "worst": noisy[split].most_common(3)}
            for split in ("tune", "held-out")
        },
        "false_alarm_rules": {split: counter.most_common() for split, counter in alarms.items()},
        "inspect_ms": {f"p{q}": round(times[min(len(times) - 1, int(len(times) * q / 100))], 2) for q in (50, 95, 99)} | {"max": round(times[-1], 1)},
    }
    Path(__file__).with_name("results.json").write_text(json.dumps(result, indent=1) + "\n", "utf-8")
    for row in rows:
        print(
            f"{row['source']:11} {row['group'][:34]:34} {'attack' if row['attack'] else 'legitimate':10} {row['split']:9} {row['blocked']:6} of {row['requests']:7} blocked"
        )


if __name__ == "__main__":
    main()
