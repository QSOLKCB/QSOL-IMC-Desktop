"""Replay the fixed Quiet Observer workload. Only synthetic data enters this lab."""

import argparse
import hashlib
import json
import platform
import resource
import statistics
import sys
import time
from dataclasses import astuple
from pathlib import Path

from observer import Observation, Observer, Preview


def workload():
    for i in range(1_000):
        yield Observation(
            session=1 + i // 100,
            source=("Terminal A", "Terminal B")[(i // 75) % 2],
            step=i // 20,
            hidden=bool((i // 32) % 2),
            allowed=i % 100 < 95,
            scratch=f"discard-{i}",
        )


def reference(event):
    """Direct specification, deliberately independent of Observer and its stage table."""
    if event.allowed is not True:
        return None
    return Preview(
        event.source,
        event.project if event.hidden is False else "[hidden]",
        ("Compile", "Test", "Package", "Verify")[event.step % 4],
        1 + event.step // 4,
        "Verified" if event.step % 4 == 3 else "Running",
    )


def qualify(events):
    candidate = Observer()
    counts = dict(built=0, reused=0, blocked=0, stale_control=0)
    trace = hashlib.sha256()
    control_key = control = None
    for i, event in enumerate(events):
        expected = reference(event)
        state, actual = candidate.observe(event)
        if actual != expected or (state == "blocked") != (expected is None):
            raise ValueError(f"Reference mismatch at observation {i}")
        counts[state] += 1
        # Deliberately incomplete comparison for this synthetic negative control.
        if expected is None:
            control_key = control = None
        elif control_key != (event.project, event.step):
            control_key, control = (event.project, event.step), expected
        counts["stale_control"] += control != expected
        row = [i, state, astuple(actual) if actual else None]
        trace.update((json.dumps(row, separators=(",", ":")) + "\n").encode("ascii"))
    return {"schema": "qid-000/replay/1", "observations": len(events),
            **counts, "trace_sha256": trace.hexdigest()}


def run_pass(events, cached):
    if cached:
        observer = Observer()
        return [observer.observe(e)[1] for e in events]
    return [reference(e) for e in events]


def benchmark(events, pairs):
    """Compare whole passes, including fresh cache construction and output collection."""
    expected = run_pass(events, False)
    samples = {"fresh": [], "cached": []}
    for i in range(pairs + 1):
        for cached in (bool(i % 2), not bool(i % 2)):
            start = time.perf_counter_ns()
            rows = run_pass(events, cached)
            elapsed = time.perf_counter_ns() - start
            if rows != expected:
                raise ValueError("Benchmark output differs from reference")
            del rows
            if i:
                samples["cached" if cached else "fresh"].append(elapsed)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return {
        "schema": "qid-000/benchmark/1", "pairs": pairs,
        "python": platform.python_version(), "machine": platform.machine(),
        "kernel": platform.release(), "system": platform.system(),
        "peak_process_rss_kib": usage.ru_maxrss if sys.platform == "linux" else None,
        "pass_ns": samples,
        "median_pass_ns": {k: statistics.median(v) for k, v in samples.items()},
    }


def verified_replay(events):
    result = qualify(events)
    golden = json.loads(Path(__file__).with_name("expected.json").read_text(encoding="utf-8"))
    if result != golden:
        raise ValueError("Replay differs from expected.json")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", action="store_true", help="add 11 timed pairs")
    args = parser.parse_args()
    events = tuple(workload())
    result = verified_replay(events)
    if args.benchmark:
        result = {"replay": result, "benchmark": benchmark(events, 11)}
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
