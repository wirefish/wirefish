"""One isolated Python measurement for scripts/benchmark.py."""
import gc
import os
import resource
import struct
import sys
from pathlib import Path
from time import perf_counter_ns, process_time_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from parse import parse

CLOCK_SAMPLES = 100_000


def _percentile(sorted_vals, pct):
    n = len(sorted_vals)
    pos = (n - 1) * pct
    lo, rem = divmod(pos, 100)
    if rem == 0 or lo + 1 >= n:
        return sorted_vals[lo]
    return round(sorted_vals[lo] + (sorted_vals[lo + 1] - sorted_vals[lo]) * rem / 100)


def _run_parse(raws, rounds):
    _parse = parse
    for _ in range(rounds):
        for raw in raws:
            _parse(raw)


def _run_summary(samples, rounds):
    _parse = parse
    for _ in range(rounds):
        for ts, raw in samples:
            _parse(raw).summary(ts)


def _run_verbose(raws, rounds):
    _parse = parse
    join = "\n".join
    for _ in range(rounds):
        for raw in raws:
            join(_parse(raw, detail=True).layers)


def _latency_parse(raws, rounds):
    _parse = parse
    now = perf_counter_ns
    lat = [0] * (len(raws) * rounds)
    idx = 0
    for _ in range(rounds):
        for raw in raws:
            start = now()
            _parse(raw)
            lat[idx] = now() - start
            idx += 1
    return lat


def _latency_summary(samples, rounds):
    _parse = parse
    now = perf_counter_ns
    lat = [0] * (len(samples) * rounds)
    idx = 0
    for _ in range(rounds):
        for ts, raw in samples:
            start = now()
            _parse(raw).summary(ts)
            lat[idx] = now() - start
            idx += 1
    return lat


def _latency_verbose(raws, rounds):
    _parse = parse
    join = "\n".join
    now = perf_counter_ns
    lat = [0] * (len(raws) * rounds)
    idx = 0
    for _ in range(rounds):
        for raw in raws:
            start = now()
            join(_parse(raw, detail=True).layers)
            lat[idx] = now() - start
            idx += 1
    return lat


def _measure_clock():
    now = perf_counter_ns
    total = 0
    tick = 10**9
    for _ in range(CLOCK_SAMPLES):
        start = now()
        delta = now() - start
        total += delta
        if 0 < delta < tick:
            tick = delta
    return total * 1000 // CLOCK_SAMPLES, 0 if tick == 10**9 else tick


def measure(samples, rounds, baseline_rss):
    mode = os.environ["WIREFISH_MODE"]
    warmup_ms = int(os.environ.get("WIREFISH_WARMUP_MS", "150"))
    latency_rounds = int(os.environ.get("WIREFISH_LATENCY_ROUNDS", str(rounds)))
    raws = [raw for _, raw in samples]
    if mode == "parse":
        run_fn, lat_fn, data = _run_parse, _latency_parse, raws
    elif mode == "summary":
        run_fn, lat_fn, data = _run_summary, _latency_summary, samples
    elif mode == "verbose":
        run_fn, lat_fn, data = _run_verbose, _latency_verbose, raws
    else:
        raise ValueError(f"Unknown mode: {mode}")

    if warmup_ms > 0:
        deadline = perf_counter_ns() + warmup_ms * 1_000_000
        run_fn(data, 1)
        while perf_counter_ns() < deadline:
            run_fn(data, 1)

    gc.collect()
    cpu_start = process_time_ns()
    wall_start = perf_counter_ns()
    run_fn(data, rounds)
    elapsed = perf_counter_ns() - wall_start
    cpu = process_time_ns() - cpu_start
    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    if latency_rounds > 0:
        clock_ps, clock_tick = _measure_clock()
        lat = lat_fn(data, latency_rounds)
        lat.sort()
        p50, p95, p99 = (_percentile(lat, q) for q in (50, 95, 99))
    else:
        clock_ps = clock_tick = p50 = p95 = p99 = 0

    print("metrics", elapsed, cpu, baseline_rss, peak_rss, clock_ps, clock_tick, p50, p95, p99)


def load_samples(path):
    samples = []
    with open(path, "rb") as src:
        while header := src.read(12):
            ts_ms, size = struct.unpack("<QI", header)
            samples.append((ts_ms / 1000.0, src.read(size)))
    return samples


if __name__ == "__main__":
    baseline_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    measure(load_samples(sys.argv[1]), int(sys.argv[2]), baseline_rss)
