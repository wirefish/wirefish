"""Recompute the paired throughput table from a wirefish measurement JSON."""
import json
import sys
from pathlib import Path

from benchmark import MODES, summarize


def report(path):
    data = json.loads(path.read_text())
    print("| 입력 | 파싱 | 요약 | 상세 |")
    print("| --- | ---: | ---: | ---: |")
    for name, work in data["workloads"].items():
        pairs = work["measurements"]
        if len(pairs) != data["pairs"] or any(
            row["elapsed_ns"] < data["min_ms"] * 1_000_000
            for pair in pairs for modes in pair.values() for row in modes.values()
        ):
            sys.exit(f"{name}: invalid run count or duration")
        stats = summarize(work["sha256"], work["input_frames"], work["input_bytes"],
                          work["measured_frames"], work["latency_frames"], pairs)["stats"]
        if stats != work["stats"]:
            sys.exit(f"{name}: measurements disagree with saved statistics")
        columns = [name]
        for mode in MODES:
            ratio = stats[mode]["rust_over_python"]
            cell = f"{ratio['median']:.2f}"
            if bounds := ratio["median_ci95"]:
                cell += f" [{bounds[0]:.2f}, {bounds[1]:.2f}]"
            columns.append(cell)
        print("| " + " | ".join(columns) + " |")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 scripts/report.py <measurement.json>")
    report(Path(sys.argv[1]))
