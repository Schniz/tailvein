#!/usr/bin/env python3
"""Throughput benchmark: Go tailscale.com/tsnet vs tailvein's Blood tsnet.

Usage: python3 benchmark/run.py [--size SIZE] [--only CASE] [--out DIR]
"""
import argparse
import fcntl
import getpass
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import resources

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INTEROP = os.path.join(ROOT, "interop")
BENCH_GO = os.path.join(HERE, "go")
AUTH_KEY = "tskey-auth-bench-key-123"
GO_MIN = (1, 27, 5)
PAIRINGS = [("go", "go"), ("go", "blood"), ("blood", "go"), ("blood", "blood")]
PAIR_TAG = {p: "%s/%s" % p for p in PAIRINGS}
TAGS = ["go/go", "go/blood", "blood/go", "blood/blood"]
TAILNET_NAME = "tail-scale.ts.net"


class BenchError(Exception):
    pass


def high_load():
    return os.getloadavg()[0] > max(2.0, (os.cpu_count() or 1) * 0.5)


def base_env(home):
    drop = ("TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL", "SSL_CERT_FILE", "SSL_CERT_DIR", "TSNET_FORCE_LOGIN")
    e = {k: v for k, v in os.environ.items() if not k.startswith("TS_DEBUG_") and k not in drop}
    e["HOME"] = home
    e["TS_NO_LOGS_NO_SUPPORT"] = "1"
    return e


def check_prereqs():
    if sys.version_info < (3, 9):
        raise BenchError("Python 3.9 or newer is required (found %s)" % platform.python_version())
    go = subprocess.run(["go", "version"], cwd=BENCH_GO, capture_output=True, text=True)
    m = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", go.stdout)
    if go.returncode != 0 or not m or (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) < GO_MIN:
        raise BenchError("Go %d.%d.%d or newer is required (found %r)" % (GO_MIN + (go.stdout.strip(),)))
    blood = shutil.which("blood")
    bv = subprocess.run([blood, "--version"], capture_output=True, text=True) if blood else None
    if not bv or bv.returncode != 0 or "blood 0.0.23" not in bv.stdout:
        raise BenchError("Blood 0.0.23 is required (found %r)" % ((bv.stdout or bv.stderr).strip() if bv else "no blood in PATH",))
    env = os.environ.copy()
    env["GOPROXY"] = "off"
    for mod in ("tailscale.com", "github.com/tailscale/wireguard-go"):
        r = subprocess.run(["go", "list", "-m", mod], cwd=BENCH_GO, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise BenchError("Go module %s is not in the module cache; run `go mod download` in benchmark/go once" % mod)
    return blood, m.group(0), bv.stdout.strip()


def run_build(argv, cwd, env, what):
    r = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise BenchError("%s failed:\n%s\n%s" % (what, r.stdout[-2000:], r.stderr[-2000:]))


def build_all(tmp, blood):
    env = os.environ.copy()
    env["GOPROXY"] = "off"
    print("building Go benchmark, Go testnet and Blood benchmark (release)...", flush=True)
    bgo = os.path.join(tmp, "bench-go")
    run_build(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", bgo, "."], BENCH_GO, env, "Go benchmark build")
    testnet = os.path.join(tmp, "testnet")
    run_build(["go", "build", "-o", testnet, "./cmd/testnet"], INTEROP, env, "testnet build")
    bblood = os.path.join(tmp, "bench-blood")
    benv = env.copy()
    benv["PATH"] = os.path.dirname(blood) + os.pathsep + benv.get("PATH", "")
    lock_path = os.path.join(tempfile.gettempdir(), "tailvein-blood-build-%s.lock" % hashlib.sha256(ROOT.encode()).hexdigest()[:16])
    with open(lock_path, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run_build([blood, "build", "benchmark/blood", "--release", "-o", bblood], ROOT, benv, "Blood benchmark build")
    sizes = resources.binary_sizes(tmp, bgo, bblood)
    return {"go": bgo, "blood": bblood}, testnet, sizes


def go_mod_version(mod):
    text = open(os.path.join(BENCH_GO, "go.mod"), encoding="utf-8").read()
    m = re.search(r"^\s*(?:require\s+)?%s\s+(\S+)" % re.escape(mod), text, re.M)
    return m.group(1) if m else "unknown"


def host_info():
    cpu, ram = "", 0.0
    if sys.platform == "darwin":
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
        ram = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout.strip() or 0) / 2**30
    else:
        try:
            cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.lower().startswith("model name")), "")
            ram = next((int(l.split()[1]) * 1024.0 / 2**30 for l in open("/proc/meminfo") if l.startswith("MemTotal:")), 0.0)
        except OSError:
            pass
    return platform.platform(), cpu or platform.processor() or "unknown", ram


def git_info():
    try:
        run = lambda *a: subprocess.run(["git", "-C", ROOT] + list(a), capture_output=True, text=True, check=True).stdout.strip()
        return run("rev-parse", "HEAD"), bool(run("status", "--porcelain"))
    except Exception:
        return "unknown", None


def command_display(argv):
    out, i = ["python3", "benchmark/run.py"], 0
    while i < len(argv):
        a = argv[i]
        if a == "--out" and i + 1 < len(argv):
            out += ["--out", "<dir>"]; i += 2; continue
        if a.startswith("--out="):
            out.append("--out=<dir>")
        else:
            out.append("<path>" if a.startswith(("/", "~")) else a)
        i += 1
    return " ".join(shlex.quote(x) for x in out)


def sanitize(text, label):
    plain = [socket.gethostname(), platform.node(), getpass.getuser(), os.environ.get("USER", ""),
             os.path.expanduser("~"), ROOT, tempfile.gettempdir()]
    for s in plain:
        if s and len(s) >= 4 and s in text:
            raise BenchError("%s contains forbidden local identifier %r" % (label, s))
    for pat, what in [(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IPv4 address"),
                      (r"fd7a:", "Tailscale IPv6 address"), (re.escape(TAILNET_NAME), "tailnet name"),
                      (r"tskey-auth-[A-Za-z0-9_-]+", "auth key"), (r"nodekey:", "node key")]:
        if re.search(pat, text):
            raise BenchError("%s contains forbidden %s" % (label, what))


def parse_size(v):
    m = re.fullmatch(r"(\d+)([KMG]?B?)?", v.strip(), re.IGNORECASE)
    mult = {"": 1, "B": 1, "K": 1000, "KB": 1000, "M": 1000000, "MB": 1000000, "G": 10**9, "GB": 10**9}.get((m.group(2) if m else "").upper() if m else "")
    if not m or mult is None:
        raise BenchError("bad --size %r (use bytes or KB/MB/GB)" % v)
    return int(m.group(1)) * mult


def stop_proc(p):
    if p is None:
        return
    if p.poll() is None:
        try:
            p.terminate(); p.wait(timeout=0.5)
        except ProcessLookupError:
            pass
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
    for f in (p.stdin, p.stdout, p.stderr):
        try:
            if f: f.close()
        except Exception:
            pass


def parse_result_line(text, tag):
    for line in text.splitlines():
        try:
            o = json.loads(line.strip())
            if o.get("event") == "result":
                return o
        except Exception:
            pass
    raise BenchError("%s: missing result line in %r" % (tag, text[-500:]))


def run_once(bins, env, work, info, pairing, path, op, size, timeout):
    server_kind, client_kind = pairing
    tag = "tsnet/%s/%s/%s" % (op, path, PAIR_TAG[pairing])
    sdir = os.path.join(work, "s"); cdir = os.path.join(work, "c")
    os.makedirs(sdir, exist_ok=True); os.makedirs(cdir, exist_ok=True)
    e = env.copy()
    if path == "relay":
        e["TS_DEBUG_ALWAYS_USE_DERP"] = "1"
        e["TS_DEBUG_NEVER_DIRECT_UDP"] = "1"
    common = ["--control-url=" + info["control_url"], "--auth-key=" + AUTH_KEY,
              "--ca=" + info["ca"], "--port=18080"]
    srv = cli = None
    try:
        srv = subprocess.Popen([bins[server_kind], "serve", "--dir=" + sdir, "--hostname=bench-srv"] + common,
                               env=e, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, bufsize=1)
        ready_line = srv.stdout.readline()
        if not ready_line:
            raise BenchError("%s: server not ready: %s" % (tag, srv.stderr.read()[-500:]))
        ready = json.loads(ready_line.strip())
        cli = subprocess.Popen([bins[client_kind], "client", "--dir=" + cdir, "--hostname=bench-cli",
                                "--target=" + ready["ip"], "--op=" + op, "--bytes=%d" % size] + common,
                               env=e, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, bufsize=1)
        cli_ready_line = cli.stdout.readline()
        if not cli_ready_line:
            raise BenchError("%s: client not ready: %s" % (tag, cli.stderr.read()[-500:]))
        cli_ready = json.loads(cli_ready_line.strip())
        if cli_ready.get("event") != "ready" or cli_ready.get("role") != "client":
            raise BenchError("%s: bad client ready %r" % (tag, cli_ready))
        time.sleep(2.0)
        srv_idle = resources.ps_rss_bytes(srv.pid)
        cli_idle = resources.ps_rss_bytes(cli.pid)
        cli.stdin.write("g\n")
        cli.stdin.flush()
        try:
            src, s_peak = resources.wait_rusage(srv, timeout)
        except RuntimeError as err:
            raise BenchError("%s: server timed out waiting for client ack (%s)" % (tag, err))
        if src != 0:
            raise BenchError("%s: server exit %s: %s" % (tag, src, srv.stderr.read()[-1000:]))
        srv_out = srv.stdout.read()
        cli.stdin.close()
        try:
            crc, c_peak = resources.wait_rusage(cli, 10)
        except RuntimeError:
            raise BenchError("%s: client did not exit after stdin EOF" % tag)
        cli_out, cli_err = cli.stdout.read(), cli.stderr.read()
        if crc != 0:
            raise BenchError("%s: client exit %s: %s" % (tag, crc, cli_err[-1000:]))
        sr = parse_result_line(srv_out, tag + " server")
        cr = parse_result_line(cli_out, tag + " client")
        if not sr.get("exact") or not cr.get("exact"):
            raise BenchError("%s: payload verification failed (server=%r client=%r)" % (tag, sr, cr))
        sender = sr if sr.get("role") == "sender" else cr
        receiver = sr if sr.get("role") == "receiver" else cr
        if sender.get("role") != "sender" or receiver.get("role") != "receiver" or "cpu_ns" not in sender or "cpu_ns" not in receiver:
            raise BenchError("%s: missing sender/receiver result fields" % tag)
        secs = float(receiver["seconds"])
        if secs <= 0:
            raise BenchError("%s: non-positive seconds" % tag)
        return {"kind": "tsnet", "path": path, "op": op, "server": server_kind,
                "client": client_kind, "pair": PAIR_TAG[pairing], "bytes": size,
                "seconds": secs, "mbps": (size / 1e6) / secs, "exact": True, "load1": os.getloadavg()[0],
                "sender_cpu_s_per_gb": float(sender["cpu_ns"]) / size,
                "receiver_cpu_s_per_gb": float(receiver["cpu_ns"]) / size,
                "server_idle_rss_bytes": srv_idle, "client_idle_rss_bytes": cli_idle,
                "server_peak_rss_bytes": s_peak, "client_peak_rss_bytes": c_peak,
                "server_crosscheck_peak_rss_bytes": sr.get("crosscheck_peak_rss_bytes"),
                "client_crosscheck_peak_rss_bytes": cr.get("crosscheck_peak_rss_bytes")}
    finally:
        stop_proc(cli); stop_proc(srv)
        shutil.rmtree(sdir, ignore_errors=True); shutil.rmtree(cdir, ignore_errors=True)


def measure(bins, env, work, info, scenarios, runs, size, timeout, raw):
    for path, op in scenarios:
        label = "tsnet/%s/%s" % (op, path)
        print("== %s (%d pairings, 1 warm-up + %d runs)" % (label, len(PAIRINGS), runs), flush=True)
        warned = False
        for pairing in PAIRINGS:
            if high_load() and not warned:
                print("WARNING: high load average %.2f during %s" % (os.getloadavg()[0], label), file=sys.stderr, flush=True)
                warned = True
            rec = run_once(bins, env, os.path.join(work, "warm"), info, pairing, path, op, size, timeout)
            rec["warmup"] = True; raw.append(rec)
        for rnd in range(runs):
            shift = rnd % len(PAIRINGS)
            for pairing in PAIRINGS[shift:] + PAIRINGS[:shift]:
                if high_load() and not warned:
                    print("WARNING: high load average %.2f during %s" % (os.getloadavg()[0], label), file=sys.stderr, flush=True)
                    warned = True
                rec = run_once(bins, env, os.path.join(work, "r%d" % rnd), info, pairing, path, op, size, timeout)
                rec["warmup"] = False; rec["run"] = rnd; raw.append(rec)
                print("  %-8s %s %.1f MB/s" % (PAIR_TAG[pairing], path, rec["mbps"]), flush=True)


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


def build_markdown(meta, raw):
    groups = {}
    for r in raw:
        if not r.get("warmup"):
            groups.setdefault((r["path"], r["op"], r["pair"]), []).append(r)
    lines = ["<!-- Generated by benchmark/run.py; do not edit by hand. -->", "# tsnet throughput results", "",
             "- Command: `%s`" % meta["command"], "- Date: %s" % meta["date"],
             "- Git commit: `%s` (dirty: %s)" % (meta["git_commit"], str(meta["git_dirty"]).lower()),
             "- Blood: `%s`; Go: `%s`; tailscale.com: `%s`" % (meta["blood_version"], meta["go_version"], meta["tailscale_version"]),
             "- OS: %s; CPU: %s, %d logical cores; RAM: %.1f GiB" % (meta["os"], meta["cpu_model"], meta["cpu_cores"], meta["ram_gib"]),
             "- Load average before: `%s`; after: `%s`; high load warning: %s" % (meta["load_before"], meta["load_after"], "yes" if meta["high_load_warning"] else "no"),
             "- Payload: %d bytes; %d counted run%s per pairing; one warm-up per pairing, not counted; pairing order rotated each round" % (meta["size"], meta["runs"], "" if meta["runs"] == 1 else "s"),
             "",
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
        for tag in TAGS:
            vals = [r["mbps"] for r in groups.get((path, op, tag), [])]
            if vals:
                lines.append("| tsnet %s %s | %s | %s | %s |" % (op, path, tag, fmt(vals), v))
    resources.add_markdown(lines, meta, groups, fmt, winner)
    lines += ["", "## Verdict summary", ""]
    lines.append(", ".join("%s: %d" % (k, counts[k]) for k in ("Blood wins", "Go wins", "no clear difference", "n/a") if k in counts))
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description="Go tsnet vs Blood tsnet TCP throughput benchmark.")
    ap.add_argument("--size", default=None, help="payload bytes or KB/MB/GB (default 256MB)")
    ap.add_argument("--only", action="append", default=[], help="substring filter for workloads")
    ap.add_argument("--out", default=HERE, help="output directory (default benchmark/)")
    args = ap.parse_args(argv)
    try:
        blood, go_ver, blood_ver = check_prereqs()
    except BenchError as e:
        print("prerequisite error: %s" % e, file=sys.stderr); return 2
    runs = 5
    try:
        size = parse_size(args.size) if args.size is not None else 256_000_000
    except BenchError as e:
        print("error: %s" % e, file=sys.stderr); return 2
    if size <= 0:
        print("error: --size must be positive", file=sys.stderr); return 2
    only = [x.lower() for x in args.only]
    scenarios = [("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down")]
    selected = [(p, o) for p, o in scenarios if not only or any(w in ("tsnet/%s/%s" % (o, p)).lower() for w in only)]
    if not selected:
        print("error: --only matched no workloads", file=sys.stderr); return 2
    timeout = max(60, min(1800, size // 1_000_000 * 4))
    tmp = tempfile.mkdtemp(prefix="tailvein-bench-")
    home = os.path.join(tmp, "home"); os.makedirs(home, exist_ok=True)
    work = os.path.join(tmp, "work"); os.makedirs(work, exist_ok=True)
    testnet = None
    raw = []
    try:
        bins, testnet_bin, sizes = build_all(tmp, blood)
        env = base_env(home)
        print("starting local testnet (control/DERP/STUN)...", flush=True)
        testnet = subprocess.Popen([testnet_bin, "--require-auth-key=" + AUTH_KEY], cwd=INTEROP, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, bufsize=1)
        while True:
            line = testnet.stdout.readline()
            if not line:
                raise BenchError("interop testnet did not become ready: %s" % testnet.stderr.read()[-1000:])
            try:
                o = json.loads(line.strip())
            except Exception:
                continue
            if o.get("event") == "ready":
                info = {"control_url": o["control_url"], "ca": o["ca_pem_path"]}; break
        env["SSL_CERT_FILE"] = info["ca"]
        load_before = os.getloadavg()
        measure(bins, env, work, info, selected, runs, size, timeout, raw)
        load_after = os.getloadavg()
        high = any((r.get("load1") or 0.0) > max(2.0, (os.cpu_count() or 1) * 0.5) for r in raw)
        commit, dirty = git_info()
        os_name, cpu, ram = host_info()
        meta = {"command": command_display(argv), "date": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "git_commit": commit, "git_dirty": dirty, "blood_version": blood_ver,
                "go_version": go_ver, "tailscale_version": go_mod_version("tailscale.com"),
                "os": os_name, "cpu_model": cpu, "cpu_cores": os.cpu_count() or 1, "ram_gib": ram,
                "load_before": " ".join("%.2f" % x for x in load_before),
                "load_after": " ".join("%.2f" % x for x in load_after),
                "size": size, "runs": runs, "only": list(args.only),
                "high_load_warning": high, "binary_sizes": sizes}
        md = build_markdown(meta, raw)
        js = json.dumps({"meta": meta, "raw": raw}, indent=2, sort_keys=True) + "\n"
        sanitize(md, "RESULTS.md"); sanitize(js, "results.json")
        out = os.path.abspath(args.out); os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "RESULTS.md"), "w", encoding="utf-8") as f:
            f.write(md)
        with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as f:
            f.write(js)
        print("wrote %s and %s" % (os.path.join(out, "RESULTS.md"), os.path.join(out, "results.json")), flush=True)
        print("load average before: %s; after: %s" % (meta["load_before"], meta["load_after"]), flush=True)
        return 0
    except KeyboardInterrupt:
        print("interrupted; cleaning up...", file=sys.stderr); return 130
    except BenchError as e:
        print("error: %s" % e, file=sys.stderr); return 1
    except Exception as e:
        print("error: %r" % (e,), file=sys.stderr); return 1
    finally:
        stop_proc(testnet)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    sys.exit(main())
