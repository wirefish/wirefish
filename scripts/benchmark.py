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
from fixtures import arp, dns as dns_fixture, dns_packet, dns_rr, ip4, tcp, udp
from output import milliseconds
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


def _dns_payload(ident, flags, questions, answers):
    body = struct.pack("!6H", ident, flags, len(questions), len(answers), 0, 0)
    return body + b"".join(questions) + b"".join(answers)


def _build_demo():
    base = [raw for _, raw in frames()]
    rng = random.Random(SEED)
    expanded = base * 100
    rng.shuffle(expanded)
    return [(BASE_TS_MS + i * 85, raw) for i, raw in enumerate(expanded)]


def _build_udp(size):
    rng = random.Random(SEED + size)
    result = []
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
        qtype = (1, 28, 1, 1, 1, 1, 255, 1)[i % 8]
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
            n_ans = 1 + (i // 8) % 4
            ans = [dns_rr(1, 1, bytes([93, 184, 216, 10 + j + (i & 31)])) for j in range(n_ans)]
            payload = _dns_payload(ident, 0x8180, [question], ans)
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        elif kind == 5:  # CNAME + A chain with compression pointers
            cname_target = _encode_qname("target.example.net")
            target = 12 + len(question) + 12  # CNAME RDATA follows the compressed owner and RR header.
            ans = [dns_rr(5, body=cname_target),
                   dns_rr(body=bytes([198, 51, 100, i + 1]), name=struct.pack("!H", 0xc000 | target))]
            payload = _dns_payload(ident, 0x8180, [question], ans)
            raw = ip4(17, udp(payload, sport=53, dport=sport), src=dst, dst=src)
        elif kind == 6:  # Non-A records (AAAA + TXT) skipped -> answers=-
            ans = [dns_rr(28, 1, bytes(16)), dns_rr(16, 1, b"\x05hello")]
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
    rng = random.Random(SEED + 999)
    demo = [raw for _, raw in frames()]
    q = dns_fixture()[12:]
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
                dns_packet([], question=q[:-1]),
                dns_packet([dns_rr()[:5]]),
                dns_packet([dns_rr(size=3, body=b"abc")]),
                dns_packet([dns_rr(size=5)]),
                dns_packet([dns_rr(name=b"\xc0\xff")]),
                dns_packet([dns_rr(name=b"\xc0\x1d")]),
            ]
        ),
    }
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
        yield f"pcap-{index}", [(milliseconds(ts), raw) for ts, raw in read_pcap(path)]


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
            summary = fast.summary(ts)
            if summary != full.summary(ts):
                sys.exit("Python fast/full summary mismatch")
            if fast.error != full.error:
                sys.exit(f"Python fast/full error mismatch: {fast.error} != {full.error}")
            err = f"{fast.error[0]}: {fast.error[1]}" if fast.error else ""
            out.write(_length_prefixed(summary.encode()))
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
    if len(values) != len(FIELDS) or values[0] <= 0 or values[3] < values[2]:
        sys.exit(f"Invalid metrics: {output}")
    if sys.platform != "darwin":
        values[2] *= 1024  # Linux reports KiB.
        values[3] *= 1024
    return dict(zip(FIELDS, values))


def median_ci95(values):
    """Two-sided sign-test interval for independent paired ratios."""
    ordered = sorted(values)
    n = len(ordered)
    tail = 0
    # Each binomial tail may contain at most 2.5% of the probability mass.
    for i in range(n // 2):
        tail += math.comb(n, i)
        if 40 * tail > 2**n:
            return [ordered[i - 1], ordered[-i]] if i else None


def calibrate_rounds(rust, base_rounds, mode, env, min_ms):
    if min_ms <= 0:
        return base_rounds
    cal_env = dict(
        env,
        WIREFISH_MODE=mode,
        WIREFISH_WARMUP_MS="50",
        WIREFISH_LATENCY_ROUNDS="0",
    )
    row = parse_metrics(run(rust, cal_env))
    target_ns = min_ms * 1_000_000
    scaled = math.ceil(base_rounds * (target_ns / row["elapsed_ns"]) * 1.25)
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

    mode_rounds = {m: calibrate_rounds(rust, base_rounds, m, env, args.min_ms) for m in MODES}
    latency_rounds = math.ceil(args.latency_frames / len(samples))
    for attempt in range(3):
        mode_latency_rounds = {m: min(r, latency_rounds) for m, r in mode_rounds.items()}
        pairs = measure_pairs(rust, source, args, env, mode_rounds, mode_latency_rounds)
        if pairs:
            counts = {m: len(samples) * r for m, r in mode_rounds.items()}
            lat_counts = {m: len(samples) * r for m, r in mode_latency_rounds.items()}
            result = summarize(digest, len(samples), input_bytes, counts, lat_counts, pairs)
            result["restarts"] = attempt
            return result
    sys.exit("Minimum duration not reached after three attempts. Increase --frames.")


def measure_pairs(rust, source, args, env, mode_rounds, mode_latency_rounds):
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
                row = parse_metrics(run(commands[name], run_env))
                if row["elapsed_ns"] < args.min_ms * 1_000_000:
                    print(f"{name} {mode} below {args.min_ms} ms, discarding corpus run", file=sys.stderr)
                    mode_rounds[mode] *= 2
                    return None
                pair.setdefault(name, {})[mode] = row
        pairs.append(pair)

    return pairs


def summarize(digest, inputs, input_bytes, counts, lat_counts, pairs):
    stats = {}
    for mode in MODES:
        count = counts[mode]
        lat_count = lat_counts[mode]
        ratios = [p["python"][mode]["elapsed_ns"] / p["rust"][mode]["elapsed_ns"] for p in pairs]
        rates, fps_iqr, metrics = {}, {}, {}
        for name in ("python", "rust"):
            rows = [pair[name][mode] for pair in pairs]
            fps_vals = [count * 1e9 / row["elapsed_ns"] for row in rows]
            rates[name] = median(fps_vals)
            half = len(fps_vals) // 2
            ordered = sorted(fps_vals)
            fps_iqr[name] = median(ordered[-half:]) - median(ordered[:half])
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
                "rss_delta_mib": median(row["rss_bytes"] - row["baseline_rss_bytes"] for row in rows) / 2**20,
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
                "median_ci95": median_ci95(ratios),
                "min": min(ratios),
                "max": max(ratios),
                "ratio_of_medians": rates["rust"] / rates["python"],
            },
        }
    return dict(
        sha256=digest,
        input_frames=inputs,
        input_bytes=input_bytes,
        measured_frames=counts,
        latency_frames=lat_counts,
        stats=stats,
        measurements=pairs,
    )


def probe(*command):
    try:
        return subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def power_source():
    if sys.platform == "darwin":
        return (probe("pmset", "-g", "batt") or "unknown").splitlines()[0]
    return None


def source_hash():
    digest = hashlib.sha256()
    for pattern in ("scripts/benchmark.py", "python/src/*.py", "python/tests/benchmark_worker.py", "python/tests/fixtures.py",
                    "rust/src/*.rs", "rust/tests/*.rs", "rust/Cargo.*", "fixtures/demo.hex", "fixtures/reference-output.txt"):
        for path in sorted(Path(".").glob(pattern)):
            digest.update(str(path).encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tz", default="UTC", help="timezone for summary formatting (e.g. UTC, UTC0, Asia/Seoul)")
    parser.add_argument("--frames", type=int, default=20000, help="minimum frames per mode and run")
    parser.add_argument("--min-ms", type=int, default=150, help="minimum measured duration (ms) for faster worker")
    parser.add_argument("--warmup-ms", type=int, default=150, help="minimum warmup duration (ms) per worker")
    parser.add_argument("--latency-frames", type=int, default=100000, help="target latency samples, rounded up to complete input passes")
    parser.add_argument("--pairs", type=int, default=12, help="even number of paired runs (at least 6 for a 95% interval)")
    parser.add_argument("--demo-only", action="store_true", help="run only the mixed demo for controls")
    parser.add_argument("--pcap", action="append", default=[], help="extra Ethernet pcap, repeatable")
    args = parser.parse_args()
    if args.frames < 1 or args.pairs < 2 or args.pairs % 2 or args.min_ms < 0 or args.warmup_ms < 0 or args.latency_frames < 1:
        parser.error("use positive --frames/--latency-frames, non-negative --min-ms/--warmup-ms, and even --pairs >= 2")
    if args.demo_only and args.pcap:
        parser.error("--demo-only cannot be combined with --pcap")
    os.environ["TZ"] = args.tz
    if hasattr(time, "tzset"):
        time.tzset()
    rust = build()
    report = dict(
        measured_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        git_head=probe("git", "rev-parse", "HEAD"),
        git_dirty=bool(probe("git", "status", "--porcelain", "--untracked-files=no")),
        source_sha256=source_hash(),
        cpu=probe("sysctl", "-n", "machdep.cpu.brand_string") if sys.platform == "darwin" else platform.processor() or platform.machine(),
        power=power_source(),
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
        latency_frames_target=args.latency_frames,
        order="counterbalanced (impl alternating, mode permuted)",
        workloads={},
    )
    with tempfile.TemporaryDirectory() as temp:
        for name, samples in corpora(args.pcap):
            print(name, file=sys.stderr, flush=True)
            report["workloads"][name] = compare(rust, samples, Path(temp), args)
            if power_source() != report["power"]:
                sys.exit("Power source changed during measurement. Rerun on stable power.")
            if args.demo_only:
                break
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
