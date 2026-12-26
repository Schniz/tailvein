"""Resource metrics for the benchmark: binary size, CPU seconds per GB, memory."""
import os
import shutil
import subprocess
import sys
import time

GO_BUILD_FLAGS = 'go build -trimpath -ldflags=-s -w'
BLOOD_BUILD_FLAGS = 'blood build benchmark/blood --release'


def binary_sizes(tmp, go_bin, blood_bin):
    """Measure both release binaries. A stripped copy of the Blood binary is used if strip changes it."""
    go_bytes = os.path.getsize(go_bin)
    blood_release = os.path.getsize(blood_bin)
    blood_report = blood_release
    stripped_note = "no (strip not found)"
    strip = shutil.which("strip")
    if strip:
        copy = os.path.join(tmp, "bench-blood.stripped")
        shutil.copy2(blood_bin, copy)
        r = subprocess.run([strip, copy], capture_output=True, text=True)
        if r.returncode == 0:
            blood_report = os.path.getsize(copy)
            stripped_note = "yes (strip)"
        else:
            stripped_note = "no (strip failed: %s)" % r.stderr.strip()[:80]
    return {
        "go": {"bytes": go_bytes, "release_bytes": go_bytes, "flags": GO_BUILD_FLAGS,
               "stripped": "yes (-s -w)"},
        "blood": {"bytes": blood_report, "release_bytes": blood_release, "flags": BLOOD_BUILD_FLAGS,
                  "stripped": stripped_note},
    }


def rusage_maxrss_bytes(value, platform_name=None):
    """Convert ru_maxrss: bytes on macOS/Darwin, KiB on Linux."""
    if platform_name is None:
        platform_name = sys.platform
    return int(value) if platform_name == "darwin" else int(value) * 1024


def parse_ps_rss_kib(text):
    text = text.strip()
    if not text:
        raise RuntimeError("ps returned empty RSS")
    return int(text.splitlines()[0].strip())


def ps_rss_bytes(pid):
    r = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("ps RSS failed for pid %s: %s" % (pid, r.stderr.strip()))
    return parse_ps_rss_kib(r.stdout) * 1024


def wait_rusage(p, timeout):
    """Wait for child p with os.wait4; return (exit_code, peak_rss_bytes). Sets p.returncode."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            pid, status, ru = os.wait4(p.pid, os.WNOHANG)
        except ChildProcessError:
            return (p.returncode if p.returncode is not None else -1), 0
        if pid == p.pid:
            p.returncode = os.waitstatus_to_exitcode(status)
            return p.returncode, rusage_maxrss_bytes(ru.ru_maxrss)
        if time.monotonic() >= deadline:
            try:
                p.kill()
            except ProcessLookupError:
                pass
            pid, status, ru = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            raise RuntimeError("process timed out: %s" % " ".join(p.args))
        time.sleep(0.005)


def _mib(v):
    return v / (1024.0 * 1024.0)


def add_markdown(lines, meta, groups, fmt, winner):
    """Append the three resource tables to generated markdown lines."""
    sizes = meta["binary_sizes"]
    lines += ["", "## Binary size", "",
              "| Binary | Build flags | Stripped | Release bytes | Reported bytes | Size MiB |",
              "|---|---|---|---|---|---|"]
    for label, key in (("Go benchmark", "go"), ("Blood benchmark", "blood")):
        s = sizes[key]
        lines.append("| %s | `%s` | %s | %d | %d | %.2f |" % (
            label, s["flags"], s["stripped"], s["release_bytes"], s["bytes"], _mib(s["bytes"])))
    lines += ["", "## CPU seconds per GB", "",
              "| Workload | Pair | Sender CPU s/GB | Receiver CPU s/GB | Go/Go vs Blood/Blood |",
              "|---|---|---|---|---|"]
    order = [("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down")]
    for path, op in order:
        name = "tsnet %s %s" % (op, path)
        go_s = [r["sender_cpu_s_per_gb"] for r in groups.get((path, op, "go/go"), [])]
        bl_s = [r["sender_cpu_s_per_gb"] for r in groups.get((path, op, "blood/blood"), [])]
        go_r = [r["receiver_cpu_s_per_gb"] for r in groups.get((path, op, "go/go"), [])]
        bl_r = [r["receiver_cpu_s_per_gb"] for r in groups.get((path, op, "blood/blood"), [])]
        vs = "sender: %s; receiver: %s" % (winner(go_s, bl_s, False), winner(go_r, bl_r, False))
        first = True
        for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
            recs = groups.get((path, op, tag), [])
            if not recs:
                continue
            lines.append("| %s | %s | %s | %s | %s |" % (
                name, tag, fmt([r["sender_cpu_s_per_gb"] for r in recs], 3),
                fmt([r["receiver_cpu_s_per_gb"] for r in recs], 3), vs if first else ""))
            first = False
    lines += ["", "## Memory", "",
              "| Workload | Pair | Server idle MiB | Client idle MiB | Server peak MiB | Client peak MiB | Go/Go vs Blood/Blood |",
              "|---|---|---|---|---|---|---|"]
    for path, op in order:
        name = "tsnet %s %s" % (op, path)
        go_pk = [r["server_peak_rss_bytes"] / 1048576.0 for r in groups.get((path, op, "go/go"), [])]
        bl_pk = [r["server_peak_rss_bytes"] / 1048576.0 for r in groups.get((path, op, "blood/blood"), [])]
        go_cp = [r["client_peak_rss_bytes"] / 1048576.0 for r in groups.get((path, op, "go/go"), [])]
        bl_cp = [r["client_peak_rss_bytes"] / 1048576.0 for r in groups.get((path, op, "blood/blood"), [])]
        vs = "server: %s; client: %s" % (winner(go_pk, bl_pk, False), winner(go_cp, bl_cp, False))
        first = True
        for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
            recs = groups.get((path, op, tag), [])
            if not recs:
                continue
            def vals(key):
                return [r[key] / 1048576.0 for r in recs]
            lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                name, tag, fmt(vals("server_idle_rss_bytes"), 1), fmt(vals("client_idle_rss_bytes"), 1),
                fmt(vals("server_peak_rss_bytes"), 1), fmt(vals("client_peak_rss_bytes"), 1), vs if first else ""))
            first = False
