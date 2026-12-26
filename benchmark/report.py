"""Markdown report and history rows for the tsnet benchmark."""
import csv
import io
import os
import statistics
import resources
def stats(vals):
    vals = [float(v) for v in vals if v is not None]
    return (statistics.median(vals), min(vals), max(vals)) if vals else None
def fmt(vals, digits=2):
    st = stats(vals)
    return "n/a" if st is None else "%.*f [%.*f..%.*f]" % (digits, st[0], digits, st[1], digits, st[2])
def winner(go_vals, blood_vals, higher_better=True):
    g, b = stats(go_vals), stats(blood_vals)
    if g is None or b is None:
        return "n/a"
    if higher_better:
        if b[1] > g[2]:
            return "Blood wins"
        return "Go wins" if g[1] > b[2] else "no clear difference"
    if b[2] < g[1]:
        return "Blood wins"
    return "Go wins" if g[2] < b[1] else "no clear difference"
def _ts(raw, path, op, pair):
    return [r for r in raw if not r.get("warmup") and r.get("path") == path
            and r.get("op") == op and r.get("pair") == pair]
def _dl(delay_raw, case, pair):
    return [r for r in (delay_raw or []) if r.get("case") == case and r.get("pair") == pair]
def _vals(recs, key):
    return [r.get(key) for r in recs if r.get(key) is not None]
def _sum_key(recs, keys, scale=1.0):
    return [sum(r[k] for k in keys) / scale for r in recs]
def _metric(label, bl, go, higher, digits, unit=""):
    w = winner(go, bl, higher)
    return "- %s: Blood/Blood %s%s vs Go/Go %s%s — %s" % (
        label, fmt(bl, digits), unit, fmt(go, digits), unit, w)
def summary_lines(meta, raw, delay_raw=None):
    go_up = _ts(raw, "direct", "up", "go/go"); bl_up = _ts(raw, "direct", "up", "blood/blood")
    go_dn = _ts(raw, "direct", "down", "go/go"); bl_dn = _ts(raw, "direct", "down", "blood/blood")
    go_idle = _dl(delay_raw, "idle/direct", "go/go"); bl_idle = _dl(delay_raw, "idle/direct", "blood/blood")
    go_load = _dl(delay_raw, "loaded/direct", "go/go"); bl_load = _dl(delay_raw, "loaded/direct", "blood/blood")
    sizes = meta.get("binary_sizes") or {}
    bsize = [sizes.get("blood", {}).get("bytes", 0) / 1048576.0] if sizes.get("blood") else []
    gsize = [sizes.get("go", {}).get("bytes", 0) / 1048576.0] if sizes.get("go") else []
    lines = [
        "# tsnet benchmark summary",
        "- Commit: `%s` (dirty: %s); Blood: `%s`; Go: `%s`; tailscale.com: `%s`" % (
            meta.get("git_commit", "unknown"), str(meta.get("git_dirty")).lower(),
            meta.get("blood_version", ""), meta.get("go_version", ""), meta.get("tailscale_version", "")),
        "- CPU: %s; cores: %s; OS: %s" % (meta.get("cpu_model", ""), meta.get("cpu_cores", ""), meta.get("os", "")),
        "- Load average before: `%s`; after: `%s`" % (meta.get("load_before", ""), meta.get("load_after", "")),
        _metric("Upload (direct MB/s)", _vals(bl_up, "mbps"), _vals(go_up, "mbps"), True, 1),
        _metric("Download (direct MB/s)", _vals(bl_dn, "mbps"), _vals(go_dn, "mbps"), True, 1),
        _metric("Idle p50 (us)", _vals(bl_idle, "p50_us"), _vals(go_idle, "p50_us"), False, 1),
        _metric("Loaded p50 (us)", _vals(bl_load, "p50_us"), _vals(go_load, "p50_us"), False, 1),
        _metric("CPU s/GB (direct up, sender+receiver)",
                _sum_key(bl_up, ("sender_cpu_s_per_gb", "receiver_cpu_s_per_gb")),
                _sum_key(go_up, ("sender_cpu_s_per_gb", "receiver_cpu_s_per_gb")), False, 2),
        _metric("Idle RSS MiB (direct up, server+client)",
                _sum_key(bl_up, ("server_idle_rss_bytes", "client_idle_rss_bytes"), 1048576.0),
                _sum_key(go_up, ("server_idle_rss_bytes", "client_idle_rss_bytes"), 1048576.0), False, 1),
        _metric("Peak RSS MiB (direct up, server+client)",
                _sum_key(bl_up, ("server_peak_rss_bytes", "client_peak_rss_bytes"), 1048576.0),
                _sum_key(go_up, ("server_peak_rss_bytes", "client_peak_rss_bytes"), 1048576.0), False, 1),
        _metric("Binary size MiB", bsize, gsize, False, 2),
    ]
    return lines
def delay_table(records):
    groups = {}
    for r in records:
        groups.setdefault((r["case"], r["pair"]), []).append(r)
    lines = ["| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |",
             "|---|---|---|---|---|---|"]
    for mode, path in (("idle", "direct"), ("loaded", "direct"), ("idle", "relay"), ("loaded", "relay")):
        case = "%s/%s" % (mode, path)
        if not any(groups.get((case, tag)) for tag in ("go/go", "go/blood", "blood/go", "blood/blood")):
            continue
        go = groups.get((case, "go/go"), []); bl = groups.get((case, "blood/blood"), [])
        v50 = winner(_vals(go, "p50_us"), _vals(bl, "p50_us"), False)
        v99 = winner(_vals(go, "p99_us"), _vals(bl, "p99_us"), False)
        vl = winner(_vals(go, "load_mbps"), _vals(bl, "load_mbps"), True) if mode == "loaded" else "n/a"
        verdict = "p50: %s; p99: %s" % (v50, v99) + ("; load: %s" % vl if mode == "loaded" else "")
        for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
            recs = groups.get((case, tag), [])
            if not recs:
                continue
            load_txt = fmt(_vals(recs, "load_mbps"), 1) if mode == "loaded" else "-"
            lines.append("| delay/%s | %s | %s | %s | %s | %s |" % (
                case, tag, fmt(_vals(recs, "p50_us"), 1), fmt(_vals(recs, "p99_us"), 1), load_txt, verdict))
    if len(lines) == 2:
        lines.append("| none | - | - | - | - | - |")
    return "\n".join(lines)
def build_markdown(meta, raw, delay_raw=None, failures=None):
    groups = {}
    for r in raw:
        if not r.get("warmup"):
            groups.setdefault((r["path"], r["op"], r["pair"]), []).append(r)
    lines = summary_lines(meta, raw, delay_raw) + ["", "## Details", "",
             "- Command: `%s`" % meta["command"], "- Date: %s" % meta["date"],
             "- Payload: %d bytes; %d counted run%s per pairing; one warm-up per pairing, not counted; pairing order rotated each round" % (
                 meta["size"], meta["runs"], "" if meta["runs"] == 1 else "s"),
             "- High load warning: %s" % ("yes" if meta["high_load_warning"] else "no"), "",
             "Throughput is measured at the receiver from first to last payload byte. Every transfer verifies the payload byte-exact. MB/s is decimal (1,000,000 bytes). A winner is named only when the Go/Go and Blood/Blood min..max ranges do not overlap; otherwise \"no clear difference\".", "",
             "## Throughput", "", "| Workload | Pair | MB/s median [min..max] | Go/Go vs Blood/Blood |", "|---|---|---|---|"]
    counts = {}
    for path, op in (("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down")):
        go_vals = [r["mbps"] for r in groups.get((path, op, "go/go"), [])]
        bl_vals = [r["mbps"] for r in groups.get((path, op, "blood/blood"), [])]
        if not go_vals and not bl_vals:
            continue
        v = winner(go_vals, bl_vals)
        counts[v] = counts.get(v, 0) + 1
        for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
            vals = [r["mbps"] for r in groups.get((path, op, tag), [])]
            if vals:
                lines.append("| tsnet %s %s | %s | %s | %s |" % (op, path, tag, fmt(vals), v))
    resources.add_markdown(lines, meta, groups, fmt, winner)
    lines += ["", "## Delay", "", delay_table(delay_raw or [])]
    if failures:
        lines += ["", "## Failed runs", "", "| Case | Pair | Error |", "|---|---|---|"]
        for f in failures:
            lines.append("| %s | %s | %s |" % (f.get("case", ""), f.get("pair", ""), str(f.get("error", "")).replace("|", "\\|")))
    lines += ["", "## Verdict summary", ""]
    lines.append(", ".join("%s: %d" % (k, counts[k]) for k in ("Blood wins", "Go wins", "no clear difference", "n/a") if k in counts))
    lines.append("")
    return "\n".join(lines)
HISTORY_HEADER = "date,commit,note,blood_bl_up_mbps,blood_bl_down_mbps,go_blood_up_mbps,blood_go_up_mbps,sender_cpu_s_per_gb,receiver_cpu_s_per_gb,idle_rss_mib,idle_p50_us,idle_p99_us"
def _med(recs, key, digits=2):
    st = stats(_vals(recs, key))
    return ("%.*f" % (digits, st[0])) if st else ""
def history_row(meta, raw, delay_raw, note):
    bl_up = _ts(raw, "direct", "up", "blood/blood")
    bl_dn = _ts(raw, "direct", "down", "blood/blood")
    gb_up = _ts(raw, "direct", "up", "go/blood")
    bg_up = _ts(raw, "direct", "up", "blood/go")
    idle = _dl(delay_raw, "idle/direct", "blood/blood")
    rss = _sum_key(bl_up, ("server_idle_rss_bytes", "client_idle_rss_bytes"), 1048576.0)
    vals = [meta.get("date", ""), meta.get("git_commit", ""), note,
            _med(bl_up, "mbps"), _med(bl_dn, "mbps"), _med(gb_up, "mbps"), _med(bg_up, "mbps"),
            _med(bl_up, "sender_cpu_s_per_gb", 3), _med(bl_up, "receiver_cpu_s_per_gb", 3),
            ("%.1f" % stats(rss)[0]) if stats(rss) else "",
            _med(idle, "p50_us", 1), _med(idle, "p99_us", 1)]
    out = io.StringIO()
    csv.writer(out, lineterminator="").writerow(vals)
    return out.getvalue()
def append_history(path, row):
    exists = os.path.exists(path) and os.path.getsize(path) > 0
    with open(path, "a", encoding="utf-8", newline="") as f:
        if not exists:
            f.write(HISTORY_HEADER + "\n")
        f.write(row + "\n")
