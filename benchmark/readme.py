"""Refresh the root README from the published tsnet benchmark."""
import argparse
import json
from pathlib import Path

import report

HERE = Path(__file__).resolve().parent
README = HERE.parent / "README.md"
START = "<!-- benchmark:start -->"
END = "<!-- benchmark:end -->"


def measurements(data, pair):
    raw = data["raw"]
    up = report._ts(raw, "direct", "up", pair)
    binary = data["meta"]["binary_sizes"][pair.split("/")[0]]
    yield "Binary size", "MiB", [binary["bytes"] / 2**20], 2, False
    yield "CPU time", "s/GB", report._sum_key(up, ("sender_cpu_s_per_gb", "receiver_cpu_s_per_gb")), 2, False
    for mode in ("idle", "peak"):
        keys = (f"server_{mode}_rss_bytes", f"client_{mode}_rss_bytes")
        yield f"{mode.title()} memory", "MiB", report._sum_key(up, keys, 2**20), 1, False
    for path, label in (("direct", "Direct"), ("relay", "DERP")):
        for op, direction in (("up", "upload"), ("down", "download")):
            rows = report._ts(raw, path, op, pair)
            yield f"{label} {direction}", "MB/s", report._vals(rows, "mbps"), 1, True
    for mode in ("idle", "loaded"):
        rows = report._dl(data["delay"], f"{mode}/direct", pair)
        yield f"{mode.title()} RTT (p50)", "µs", report._vals(rows, "p50_us"), 1, False


def comparison(blood, go, higher):
    verdict = report.winner(go, blood, higher)
    if verdict == "no clear difference":
        return "No clear difference"
    ratio = report.stats(blood)[0] / report.stats(go)[0]
    if higher:
        return f"**{ratio:.2f}×** throughput"
    return f"**{abs(1 - ratio):.1%}** {'less' if ratio < 1 else 'more'}"


def summary(data):
    meta = data["meta"]
    if data["failures"] or meta["only"]:
        raise ValueError("Publish a successful full benchmark before refreshing the README")
    lines = [
        f"Local `tsnet` on {meta['cpu_model']} ({meta['cpu_cores']} cores), "
        f"{meta['os'].split('-')[0]} · `{meta['git_commit'][:7]}`",
        "",
        "| Metric | Blood | Go | BLOOD🩸 IMPACT |",
        "|:---|---:|---:|---:|",
    ]
    for bl, go in zip(measurements(data, "blood/blood"), measurements(data, "go/go")):
        label, unit, values, digits, higher = bl
        other = go[2]
        if not values or not other or min(values + other) <= 0:
            raise ValueError(f"Missing or invalid measurements: {label}")
        b, g = report.stats(values)[0], report.stats(other)[0]
        lines.append(f"| {label} | {b:.{digits}f} {unit} | {g:.{digits}f} {unit} | "
                     f"{comparison(values, other, higher)} |")
    lines += [
        "",
        f"Both endpoints use the same implementation. Throughput is the median of {meta['runs']} runs",
        f"per direction ({meta['size'] / 1e6:g} MB each). CPU and memory cover both endpoints during",
        "the direct upload benchmark. Overlapping ranges mean no clear difference.",
    ]
    return "\n".join(lines)


def updated(text, data):
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        raise ValueError("Expected one benchmark section in README.md")
    return text.split(START)[0] + START + "\n" + summary(data) + "\n" + END + text.split(END)[1]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the README is stale")
    args = parser.parse_args()
    current = README.read_text(encoding="utf-8")
    result = updated(current, json.loads((HERE / "results.json").read_text(encoding="utf-8")))
    if current != result:
        if args.check:
            raise SystemExit("Stale README table. Run python3 benchmark/readme.py")
        README.write_text(result, encoding="utf-8")
