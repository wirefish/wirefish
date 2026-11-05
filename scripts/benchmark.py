"""Paired, offline wirefish performance measurements. Run from the repository root."""
import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from statistics import median

sys.path[:0] = ["python/src", "python/tests"]
from fixtures import arp, dns as dns_fixture, eth, ip4, tcp, udp
from parse import parse
from selfcheck import frames
from tui import read_pcap

FIELDS = (
    "elapsed_ns",
    "cpu_ns",
    "baseline_rss_bytes",
    "rss_bytes",
    "clock_overhead_ps",
    "clock_tick_ns",
    "raw_p50_ns",
    "raw_p95_ns",
    "raw_p99_ns",
)
MODES = ("parse", "summary", "verbose")
MODE_ORDERS = (
    ("parse", "summary", "verbose"),
    ("verbose", "summary", "parse"),
    ("summary", "verbose", "parse"),
    ("parse", "verbose", "summary"),
    ("verbose", "parse", "summary"),
    ("summary", "parse", "verbose"),
)
SEED = 20261215
BASE_TS_MS = 1_700_000_000_000


def build():
    output = subprocess.check_output([
        "cargo", "test", "--manifest-path", "rust/Cargo.toml", "--release",
        "--locked", "--no-run", "--message-format=json-render-diagnostics",
    ], text=True)
    for row in map(json.loads, output.splitlines()):
        if row.get("executable") and row["target"]["name"] == "wirefish" and row["profile"]["test"]:
            return [row["executable"], "packet_throughput", "--ignored", "--nocapture", "--format=terse"]
    raise RuntimeError("Rust test executable missing")


def _encode_qname(domain):
    parts = [bytes([len(label)]) + label.encode("latin-1") for label in domain.split(".") if label]
    return b"".join(parts) + b"\x00"


def _dns_rr(typ=1, cls=1, body=b"\x5d\xb8\xd8\x22", size=None, name=b"\xc0\x0c"):
    return name + struct.pack("!HHIH", typ, cls, 60, len(body) if size is None else size) + body


def _dns_payload(ident, flags, questions, answers):
    body = struct.pack("!6H", ident, flags, len(questions), len(answers), 0, 0)
    return body + b"".join(questions) + b"".join(answers)


def _build_demo():
    base = [raw for _, raw in frames()]
    rng = random.Random(SEED)
    # 100x balanced expansion (1,400 frames) in shuffled order to break 14-frame TAGE cycle memorization.
    expanded = base * 100
    rng.shuffle(expanded)
    return [(BASE_TS_MS + i * 85, raw) for i, raw in enumerate(expanded)]


def _build_udp(size):
    rng = random.Random(SEED + size)
    result = []
    # 256 varied frames: for udp-1500 this is ~384 KiB (> 128 KiB L1d), with varied IPs/ports/payloads.
    for i in range(256):
        src = f"192.168.{(i >> 4) & 15}.{(i % 250) + 1}"
        dst = f"10.{(i * 7) & 255}.{(i * 13) & 255}.{(i % 250) + 2}"
        sport = 10000 + rng.randrange(50000)
        dport = 8000 + rng.randrange(50000)
        ttl = rng.choice((32, 48, 64, 128))
        raw = ip4(17, udp(rng.randbytes(size - 42), sport=sport, dport=dport),
                  src=src, dst=dst, ttl=ttl)
        result.append((BASE_TS_MS + i * 17, raw))
    return result


def _build_dns():
    rng = random.Random(SEED + 53)
    domains = (
        "example.com",
        "api.v2.service.example.org",
        "cdn-01.edge.net",
        "mail.corp.internal",
        "a.b.c.d.example.net",
        "www.wirefish.dev",
        "ns1.dns.google",
        "metrics.cluster.local",
    )
    raws = []
    for i in range(128):
        dom = domains[i % len(domains)]
        qname = _encode_qname(dom)
        qtype = (1, 1, 28, 15, 16, 1, 5, 1)[i % 8]
        question = qname + struct.pack("!HH", qtype, 1)
        src = f"192.168.1.{(i % 200) + 10}"
        dst = f"8.8.{i % 4}.{(i % 2) * 4 + 4}"
        sport = 40000 + i * 37
        ident = (0x1000 + i * 19) & 0xFFFF
        kind = i % 8
        if kind in (0, 1):  # Standard queries (1 or 2 questions)
            qs = [question] if kind == 0 else [question, _encode_qname("sub." + dom) + struct.pack("!HH", 1, 1)]
            payload = _dns_payload(ident, 0x0100, qs, [])
            raw = ip4(17, udp(payload, sport=sport, dport=53), src=src, dst=dst)
        elif kind in (2, 3, 4):  # A responses with 1..4 answers
            n_ans = (kind - 1) + (i % 2)
            ans = [_dns_rr(1, 1, bytes([93, 184, 216, 10 + j + (i & 31)])) for j in range(n_ans)]
            payload = _dns_payload(ident, 0x8180, [question], ans)
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        elif kind == 5:  # CNAME + A chain with compression pointers
            cname_target = _encode_qname("target.example.net")
            ans = [_dns_rr(5, 1, cname_target), _dns_rr(1, 1, bytes([198, 51, 100, (i % 200) + 1]))]
            payload = _dns_payload(ident, 0x8180, [question], ans)
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        elif kind == 6:  # Non-A records (AAAA + TXT) skipped -> answers=-
            ans = [_dns_rr(28, 1, bytes(16)), _dns_rr(16, 1, b"\x05hello")]
            payload = _dns_payload(ident, 0x8180, [question], ans)
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        else:  # NXDOMAIN / empty answers or escaped label
            lbl = b"\x04a\xffb!\x03com\x00" + struct.pack("!HH", 1, 1)
            payload = _dns_payload(ident, 0x8183, [lbl if i % 16 == 7 else question], [])
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        raws.append(raw)
    rng.shuffle(raws)
    return [(BASE_TS_MS + i * 29, raw) for i, raw in enumerate(raws)]


def _build_truncated():
    # Balanced malformed/truncated frames across ALL protocol layers (not just Eth/ARP/IPv4 prefixes!).
    rng = random.Random(SEED + 999)
    demo = [raw for _, raw in frames()]
    q = dns_fixture()[12:]
    dns_base = lambda records, question=q, qd=1: ip4(
        17, udp(struct.pack("!6H", 1, 0x8180, qd, len(records), 0, 0) + question + b"".join(records))
    )
    groups = {
        "eth": [demo[0][:n] for n in range(14)],
        "arp": [arp(cut=c) for c in range(1, 28)] + [arp(htype=6), arp(ptype=0x86DD)],
        "ipv4": (
            [demo[4][:n] for n in range(14, 34)]
            + [demo[6][:n] for n in range(34, len(demo[6]), 4)]
            + [ip4(1, b"", ihl=4), ip4(1, b"", ihl=6), ip4(1, b"", tlen=8), ip4(1, b"", tlen=999)]
        ),
        "tcp": (
            [ip4(6, tcp()[:n]) for n in range(20)]
            + [ip4(6, tcp(off=4)), ip4(6, tcp(off=8)), ip4(6, tcp(off=15))]
        ),
        "udp": (
            [ip4(17, udp(b"")[:n]) for n in range(8)]
            + [ip4(17, udp(b"", ulen=k)) for k in range(8)]
            + [ip4(17, udp(b"xx", ulen=20)), ip4(17, udp(b"abc", ulen=99))]
        ),
        "icmp": [ip4(1, b"\x08\x00\x00\x00"[:n]) for n in range(4)],
        "dns": (
            [ip4(17, udp(dns_fixture()[:n])) for n in range(1, 12)]
            + [
                ip4(17, udp(dns_fixture(b"\xc0\x0c", tail=b""))),
                ip4(17, udp(dns_fixture(b"\xc0\xff", tail=b""))),
                ip4(17, udp(dns_fixture(b"\x07exam", tail=b""))),
                dns_base([], question=q[:-1]),
                dns_base([_dns_rr()[:5]]),
                dns_base([_dns_rr(size=3, body=b"abc")]),
                dns_base([_dns_rr(size=5)]),
                dns_base([_dns_rr(name=b"\xc0\xff")]),
                dns_base([_dns_rr(name=b"\xc0\x1d")]),
            ]
        ),
    }
    # Sample an equal quota (48 frames) from every protocol fault layer -> 336 balanced frames, shuffled!
    raws = []
    for layer_frames in groups.values():
        for i in range(48):
            raws.append(layer_frames[i % len(layer_frames)])
    rng.shuffle(raws)
    return [(BASE_TS_MS + i * 13, raw) for i, raw in enumerate(raws)]


def corpora(paths):
    yield "demo", _build_demo()
    for size in (64, 512, 1500):
        yield f"udp-{size}", _build_udp(size)
    yield "dns", _build_dns()
    yield "truncated", _build_truncated()
    for index, path in enumerate(paths, 1):
        yield f"pcap-{index}", [(round(ts * 1000), raw) for ts, raw in read_pcap(path)]


def _length_prefixed(data):
    return struct.pack("<I", len(data)) + data


def prepare(samples, source, expected):
    digest = hashlib.sha256()
    total_bytes = 0
    with source.open("wb") as src, expected.open("wb") as out:
        for ts_ms, raw in samples:
            entry = struct.pack("<QI", ts_ms, len(raw)) + raw
            digest.update(entry)
            src.write(entry)
            total_bytes += len(raw)
            ts = ts_ms / 1000.0
            fast = parse(raw)
            full = parse(raw, detail=True)
            if fast.error != full.error:
                sys.exit(f"Python fast/full error mismatch: {fast.error} != {full.error}")
            err = f"{fast.error[0]}: {fast.error[1]}" if fast.error else ""
            out.write(_length_prefixed(fast.summary(ts).encode()))
            out.write(_length_prefixed("\n".join(full.layers).encode()))
            out.write(_length_prefixed(err.encode()))
    return digest.hexdigest(), total_bytes


def run(command, env):
    result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        sys.exit(result.stdout or f"worker failed ({result.returncode})")
    return result.stdout


def parse_metrics(output):
    match = re.search(r"metrics ([0-9 ]+)", output)
    values = list(map(int, match[1].split())) if match else []
    if len(values) != len(FIELDS) or values[0] <= 0:
        sys.exit(f"Invalid metrics: {output}")
    if sys.platform != "darwin":
        values[2] *= 1024  # Linux reports KiB.
        values[3] *= 1024
    return dict(zip(FIELDS, values))


def _iqr(values):
    vals = sorted(values)
    n = len(vals)
    if n < 2:
        return 0.0
    mid = n // 2
    lo = vals[:mid]
    hi = vals[mid:] if n % 2 == 0 else vals[mid + 1:]
    return median(hi) - median(lo)


def calibrate_rounds(rust, source, n_samples, base_rounds, mode, env, min_ms):
    if min_ms <= 0:
        return base_rounds
    cal_env = dict(
        env,
        WIREFISH_INPUT=str(source),
        WIREFISH_ROUNDS=str(base_rounds),
        WIREFISH_MODE=mode,
        WIREFISH_WARMUP_MS="50",
        WIREFISH_LATENCY_ROUNDS="0",
    )
    row = parse_metrics(run(rust, cal_env))
    target_ns = min_ms * 1_000_000
    if row["elapsed_ns"] >= target_ns:
        return base_rounds
    scaled = math.ceil(base_rounds * (target_ns / row["elapsed_ns"]) * 1.1)
    return max(base_rounds, scaled)


def compare(rust, samples, directory, args):
    if not samples:
        sys.exit("Empty corpus")
    source, expected = directory / "frames", directory / "expected"
    digest, input_bytes = prepare(samples, source, expected)
    base_rounds = (args.frames + len(samples) - 1) // len(samples)
    env = dict(os.environ, WIREFISH_INPUT=str(source), WIREFISH_ROUNDS=str(base_rounds))
    env.pop("WIREFISH_EXPECTED", None)
    check = run(rust, dict(env, WIREFISH_EXPECTED=str(expected)))
    if "1 passed" not in check:
        sys.exit(check)

    mode_rounds = {}
    mode_latency_rounds = {}
    for mode in MODES:
        rounds = calibrate_rounds(rust, source, len(samples), base_rounds, mode, env, args.min_ms)
        mode_rounds[mode] = rounds
        count = len(samples) * rounds
        target_lat = min(count, max(len(samples), args.latency_frames))
        mode_latency_rounds[mode] = max(1, min(rounds, (target_lat + len(samples) - 1) // len(samples)))

    pairs = []
    for i in range(args.pairs):
        impl_order = ("python", "rust") if i % 2 == 0 else ("rust", "python")
        mode_order = MODE_ORDERS[i % len(MODE_ORDERS)]
        pair = {}
        for mode in mode_order:
            rounds = mode_rounds[mode]
            lat_rounds = mode_latency_rounds[mode]
            run_env = dict(
                env,
                WIREFISH_MODE=mode,
                WIREFISH_ROUNDS=str(rounds),
                WIREFISH_WARMUP_MS=str(args.warmup_ms),
                WIREFISH_LATENCY_ROUNDS=str(lat_rounds),
            )
            commands = {
                "python": [sys.executable, "python/tests/benchmark_worker.py", str(source), str(rounds)],
                "rust": rust,
            }
            for name in impl_order:
                pair.setdefault(name, {})[mode] = parse_metrics(run(commands[name], run_env))
        pairs.append(pair)

    counts = {mode: len(samples) * mode_rounds[mode] for mode in MODES}
    lat_counts = {mode: len(samples) * mode_latency_rounds[mode] for mode in MODES}
    return summarize(digest, len(samples), input_bytes, counts, lat_counts, pairs)


def summarize(digest, inputs, input_bytes, counts, lat_counts, pairs):
    stats = {}
    for mode in MODES:
        count = counts[mode] if isinstance(counts, dict) else counts
        lat_count = lat_counts[mode] if isinstance(lat_counts, dict) else lat_counts
        ratios = [p["python"][mode]["elapsed_ns"] / p["rust"][mode]["elapsed_ns"] for p in pairs]
        rates, fps_iqr, metrics = {}, {}, {}
        for name in ("python", "rust"):
            rows = [pair[name][mode] for pair in pairs]
            fps_vals = [count * 1e9 / row["elapsed_ns"] for row in rows]
            rates[name] = median(fps_vals)
            fps_iqr[name] = _iqr(fps_vals)
            clk_overhead_ns = median(row["clock_overhead_ps"] for row in rows) / 1000.0
            base_rss_mib = median(row["baseline_rss_bytes"] for row in rows) / 2**20
            peak_rss_mib = median(row["rss_bytes"] for row in rows) / 2**20
            raw_q = {q: median(row[f"raw_{q}_ns"] for row in rows) for q in ("p50", "p95", "p99")}
            net_q = {
                q: median(max(0.0, row[f"raw_{q}_ns"] - row["clock_overhead_ps"] / 1000.0) for row in rows)
                for q in ("p50", "p95", "p99")
            }
            metrics[name] = {
                "cpu_s_per_million": median(row["cpu_ns"] for row in rows) / (1000 * count),
                "baseline_rss_mib": base_rss_mib,
                "peak_rss_mib": peak_rss_mib,
                "rss_delta_mib": max(0.0, peak_rss_mib - base_rss_mib),
                "clock_overhead_ns": clk_overhead_ns,
                "clock_tick_ns": median(row["clock_tick_ns"] for row in rows),
                **{f"{q}_us": net_q[q] / 1000.0 for q in ("p50", "p95", "p99")},
                **{f"raw_{q}_us": raw_q[q] / 1000.0 for q in ("p50", "p95", "p99")},
            }
        stats[mode] = {
            "measured_frames": count,
            "latency_frames": lat_count,
            "median_fps": rates,
            "fps_iqr": fps_iqr,
            "medians": metrics,
            "rust_over_python": {
                "median": median(ratios),
                "min": min(ratios),
                "max": max(ratios),
                "ratio_of_medians": rates["rust"] / rates["python"],
            },
        }
    times = [{name: {mode: row["elapsed_ns"] for mode, row in modes.items()}
              for name, modes in pair.items()} for pair in pairs]
    return dict(
        sha256=digest,
        input_frames=inputs,
        input_bytes=input_bytes,
        measured_frames=counts,
        latency_frames=lat_counts,
        pairs_ns=times,
        stats=stats,
        measurements=pairs,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tz", default="UTC", help="timezone for summary formatting (e.g. UTC, UTC0, Asia/Seoul)")
    parser.add_argument("--frames", type=int, default=20000, help="minimum frames per mode and run")
    parser.add_argument("--min-ms", type=int, default=150, help="minimum measured duration (ms) for faster worker")
    parser.add_argument("--warmup-ms", type=int, default=150, help="minimum warmup duration (ms) per worker")
    parser.add_argument("--latency-frames", type=int, default=100000, help="target cap for per-frame latency samples")
    parser.add_argument("--pairs", type=int, default=6, help="even number of paired runs")
    parser.add_argument("--pcap", action="append", default=[], help="extra Ethernet pcap, repeatable")
    args = parser.parse_args()
    if args.frames < 1 or args.pairs < 2 or args.pairs % 2 or args.min_ms < 0 or args.warmup_ms < 0 or args.latency_frames < 1:
        parser.error("use positive --frames/--latency-frames, non-negative --min-ms/--warmup-ms, and even --pairs >= 2")
    os.environ["TZ"] = args.tz
    if hasattr(time, "tzset"):
        time.tzset()
    rust = build()
    report = dict(
        platform=platform.platform(),
        machine=platform.machine(),
        python=sys.version,
        rustc=subprocess.check_output(["rustc", "-Vv"], text=True).strip(),
        profile="release",
        timezone=args.tz,
        pairs=args.pairs,
        min_frames=args.frames,
        min_ms=args.min_ms,
        warmup_ms=args.warmup_ms,
        latency_frames_cap=args.latency_frames,
        order="counterbalanced (impl alternating, mode permuted)",
        workloads={},
    )
    with tempfile.TemporaryDirectory() as temp:
        for name, samples in corpora(args.pcap):
            print(name, file=sys.stderr, flush=True)
            report["workloads"][name] = compare(rust, samples, Path(temp), args)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
