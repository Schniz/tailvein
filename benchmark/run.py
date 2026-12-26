#!/usr/bin/env python3
"""Throughput, resource and delay benchmark: Go tailscale.com/tsnet vs tailvein's Blood tsnet.
Usage: python3 benchmark/run.py [--size SIZE] [--only LABEL]... [--out DIR] [--history NOTE]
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
import subprocess
import sys
import tempfile
import time
import delay
import report
import resources
from report import append_history, build_markdown, fmt, history_row, stats, winner
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INTEROP = os.path.join(ROOT, "interop")
BENCH_GO = os.path.join(HERE, "go")
AUTH_KEY = "tskey-auth-bench-key-123"
GO_MIN = (1, 27, 5)
PAIRINGS = [("go", "go"), ("go", "blood"), ("blood", "go"), ("blood", "blood")]
PAIR_TAG = {p: "%s/%s" % p for p in PAIRINGS}
TAILNET_NAME = "tail-scale.ts.net"
TS_SCENARIOS = [("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down")]
class BenchError(Exception):
    pass
def high_load():
    return os.getloadavg()[0] > max(2.0, (os.cpu_count() or 1) * 0.5)
def base_env(home):
    drop = ("TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL", "SSL_CERT_FILE", "SSL_CERT_DIR", "TSNET_FORCE_LOGIN")
    e = {k: v for k, v in os.environ.items() if not k.startswith("TS_DEBUG_") and k not in drop}
    e["HOME"] = home
    e["TS_NO_LOGS_NO_SUPPORT"] = "1"
    # Benchmark explicitly enables the branch-local offload diagnostics.
    e["TS_EXPERIMENTAL_UDP_OFFLOAD_DIAG"] = "1"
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
def redact(text):
    for s in (socket.gethostname(), platform.node(), getpass.getuser(), os.environ.get("USER", ""),
              os.path.expanduser("~"), ROOT, tempfile.gettempdir()):
        if s and len(s) >= 4:
            text = re.sub(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(s), "<redacted>", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", text)
    text = re.sub(r"fd7a:[0-9a-fA-F:]+", "<ipv6>", text)
    text = re.sub(r"tskey-auth-[A-Za-z0-9_-]+", "<auth-key>", text)
    text = re.sub(r"nodekey:[0-9a-fA-F]+", "<node-key>", text)
    return text.replace(TAILNET_NAME, "<tailnet>")
def sanitize(text, label):
    plain = [socket.gethostname(), platform.node(), getpass.getuser(), os.environ.get("USER", ""),
             os.path.expanduser("~"), ROOT, tempfile.gettempdir()]
    for s in plain:
        if s and len(s) >= 4 and re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(s), text):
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
def proc_net_counters():
    vals = {}
    for path in ("/proc/net/snmp", "/proc/net/netstat"):
        try:
            lines = open(path, encoding="ascii").read().splitlines()
        except OSError:
            continue
        for i in range(0, len(lines) - 1, 2):
            heads = lines[i].split()
            row = lines[i + 1].split()
            if len(heads) < 2 or not heads[0].endswith(":") or len(row) != len(heads):
                continue
            prefix = heads[0][:-1]
            for k, v in zip(heads[1:], row[1:]):
                try:
                    vals["%s.%s" % (prefix, k)] = int(v)
                except ValueError:
                    pass
    return vals


def counter_delta(before, after, key):
    if key not in before or key not in after:
        return None
    return after[key] - before[key]


def derp_bytes(info):
    p = info["testnet"]
    p.stdin.write("derp-bytes\n")
    p.stdin.flush()
    deadline = time.time() + 10
    while time.time() < deadline:
        line = p.stdout.readline()
        if not line:
            raise BenchError("testnet closed while reading derp bytes")
        try:
            o = json.loads(line.strip())
        except Exception:
            continue
        if "bytes_received" in o:
            if not o.get("ok"):
                raise BenchError("derp-bytes failed: %s" % o.get("error"))
            return int(o["bytes_received"])
    raise BenchError("derp-bytes timed out")


def relayed_problem(path, relayed_bytes, payload):
    if path == "relay":
        if relayed_bytes < payload:
            return "want relay path, DERP carried %d of %d bytes" % (relayed_bytes, payload)
        return None
    if path == "direct":
        limit = int(payload * 0.05)
        if relayed_bytes > limit:
            return "want direct path, DERP carried %d of %d bytes (>5%%)" % (relayed_bytes, payload)
        return None
    return "unknown path %r" % (path,)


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
        relayed_before = derp_bytes(info)
        net_before = proc_net_counters()
        cli.stdin.write("g\n")
        cli.stdin.flush()
        try:
            src, s_peak = resources.wait_rusage(srv, timeout)
        except RuntimeError as err:
            raise BenchError("%s: server timed out waiting for client ack (%s)" % (tag, err))
        srv_err = srv.stderr.read()
        if src != 0:
            raise BenchError("%s: server exit %s: %s" % (tag, src, srv_err[-1000:]))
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
        relayed = max(0, derp_bytes(info) - relayed_before)
        net_after = proc_net_counters()
        problem = relayed_problem(path, relayed, size)
        if problem is not None:
            raise BenchError("%s: %s (server via %r, client via %r)" % (
                tag, problem, sr.get("via"), cr.get("via")))
        secs = float(receiver["seconds"])
        if secs <= 0:
            raise BenchError("%s: non-positive seconds" % tag)
        via = redact(receiver.get("via")) if isinstance(receiver.get("via"), str) else receiver.get("via")
        server_via = redact(sr.get("via")) if isinstance(sr.get("via"), str) else sr.get("via")
        client_via = redact(cr.get("via")) if isinstance(cr.get("via"), str) else cr.get("via")
        offload_counters = ""
        for line in srv_err.splitlines():
            if line.startswith("tsnet udp-offload:"):
                offload_counters = line.strip()
        client_offload_counters = ""
        for line in cli_err.splitlines():
            if line.startswith("tsnet udp-offload:"):
                client_offload_counters = line.strip()
        return {"kind": "tsnet", "path": path, "op": op, "server": server_kind,
                "client": client_kind, "pair": PAIR_TAG[pairing], "bytes": size,
                "offload_counters": offload_counters,
                "client_offload_counters": client_offload_counters,
                "relayed_bytes": relayed,
                "via": via, "server_via": server_via, "client_via": client_via,
                "seconds": secs, "mbps": (size / 1e6) / secs, "exact": True, "load1": os.getloadavg()[0],
                "sender_cpu_s_per_gb": float(sender["cpu_ns"]) / size,
                "receiver_cpu_s_per_gb": float(receiver["cpu_ns"]) / size,
                "server_cpu_s_per_gb": float(sr["cpu_ns"]) / size,
                "client_cpu_s_per_gb": float(cr["cpu_ns"]) / size,
                "udp_rcvbuf_errors_delta": counter_delta(net_before, net_after, "Udp.RcvbufErrors"),
                "udp_in_errors_delta": counter_delta(net_before, net_after, "Udp.InErrors"),
                "udp_sndbuf_errors_delta": counter_delta(net_before, net_after, "Udp.SndbufErrors"),
                "tcp_retrans_segs_delta": counter_delta(net_before, net_after, "Tcp.RetransSegs"),
                "tcp_timeouts_delta": counter_delta(net_before, net_after, "TcpExt.TCPTimeouts"),
                "server_idle_rss_bytes": srv_idle, "client_idle_rss_bytes": cli_idle,
                "server_peak_rss_bytes": s_peak, "client_peak_rss_bytes": c_peak,
                "server_crosscheck_peak_rss_bytes": sr.get("crosscheck_peak_rss_bytes"),
                "client_crosscheck_peak_rss_bytes": cr.get("crosscheck_peak_rss_bytes")}
    finally:
        stop_proc(cli); stop_proc(srv)
        shutil.rmtree(sdir, ignore_errors=True); shutil.rmtree(cdir, ignore_errors=True)
class Progress:
    def __init__(self, total):
        self.total = total; self.done = 0; self.t0 = time.time()
    def tick(self, label, pair, msg, ok=True):
        self.done += 1
        print("[%*d/%d] %s %s %s (elapsed %.1fs)" % (
            len(str(self.total)), self.done, self.total, label, pair, msg, time.time() - self.t0), flush=True)
def _try_run(fn, label, pair, failures, progress, show):
    try:
        rec = fn()
    except Exception as e:
        msg = redact(str(e))
        failures.append({"case": label, "pair": pair, "error": msg})
        progress.tick(label, pair, "FAILED: " + msg.splitlines()[0][:180], False)
        return None
    progress.tick(label, pair, show(rec), True)
    return rec
def measure_ts(bins, env, work, info, jobs, runs, size, timeout, raw, failures, progress):
    for path, op, pairs in jobs:
        label = "tsnet/%s/%s" % (op, path)
        for pairing in pairs:
            tag = PAIR_TAG[pairing]
            rec = _try_run(lambda p=pairing: run_once(bins, env, os.path.join(work, "warm"), info, p, path, op, size, timeout),
                           label + " [warm-up]", tag, failures, progress, lambda r: "%.1f MB/s" % r["mbps"])
            if rec is not None:
                rec["warmup"] = True; raw.append(rec)
        for rnd in range(runs):
            shift = rnd % len(pairs)
            for pairing in pairs[shift:] + pairs[:shift]:
                tag = PAIR_TAG[pairing]
                rec = _try_run(lambda p=pairing, r=rnd: run_once(bins, env, os.path.join(work, "r%d" % r), info, p, path, op, size, timeout),
                               label, tag, failures, progress, lambda r: "%.1f MB/s" % r["mbps"])
                if rec is not None:
                    rec["warmup"] = False; rec["run"] = rnd; raw.append(rec)
def measure_delay(bins, env, work, info, jobs, delay_raw, failures, progress):
    for mode, path, pairs in jobs:
        label = delay.label(mode, path)
        for rnd in range(delay.DELAY_RUNS[mode]):
            shift = rnd % len(pairs)
            for pairing in pairs[shift:] + pairs[:shift]:
                tag = PAIR_TAG[pairing]
                rec = _try_run(lambda m=mode, pa=path, p=pairing: delay.run_case(bins, env, info, work, m, pa, p),
                               label, tag, failures, progress,
                               lambda r: "p50 %.1f us p99 %.1f us%s" % (
                                   r["p50_us"], r["p99_us"],
                                   (" load %.1f MB/s" % r["load_mbps"]) if r["load_mbps"] is not None else ""))
                if rec is not None:
                    rec["run"] = rnd; delay_raw.append(rec)
def select_jobs(only):
    words = [x.lower() for x in only]
    ts_jobs = [(path, op, PAIRINGS) for path, op in TS_SCENARIOS
               if not words or any(w in ("tsnet/%s/%s" % (op, path)).lower() for w in words)]
    dl_jobs = [(mode, path, PAIRINGS) for mode, path in delay.CASES
               if not words or any(w in delay.label(mode, path).lower() for w in words)]
    return ts_jobs, dl_jobs
def total_runs(ts_jobs, dl_jobs, runs):
    return (sum(len(pairs) * (1 + runs) for _, _, pairs in ts_jobs)
            + sum(len(pairs) * delay.DELAY_RUNS[mode] for mode, _, pairs in dl_jobs))
def prepare(tmp, home, blood):
    bins, testnet_bin, sizes = build_all(tmp, blood)
    env = base_env(home)
    print("starting local testnet (control/DERP/STUN)...", flush=True)
    testnet = subprocess.Popen([testnet_bin, "--require-auth-key=" + AUTH_KEY], cwd=INTEROP, env=env,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, bufsize=1)
    try:
        while True:
            line = testnet.stdout.readline()
            if not line:
                raise BenchError("interop testnet did not become ready: %s" % testnet.stderr.read()[-1000:])
            try:
                o = json.loads(line.strip())
            except Exception:
                continue
            if o.get("event") == "ready":
                info = {"control_url": o["control_url"], "ca": o["ca_pem_path"], "testnet": testnet}; break
    except Exception:
        stop_proc(testnet)
        raise
    env["SSL_CERT_FILE"] = info["ca"]
    return bins, testnet, info, env, sizes
def history_run(args, blood, go_ver, blood_ver, size, runs):
    commit, dirty = git_info()
    if dirty:
        print("error: refusing --history: git tree is dirty", file=sys.stderr); return 2
    ts_jobs = [("direct", "up", [("go", "blood"), ("blood", "go"), ("blood", "blood")]),
               ("direct", "down", [("blood", "blood")])]
    dl_jobs = [("idle", "direct", [("blood", "blood")])]
    total = total_runs(ts_jobs, dl_jobs, runs)
    timeout = max(60, min(1800, size // 1_000_000 * 4))
    tmp = tempfile.mkdtemp(prefix="tailvein-history-")
    home = os.path.join(tmp, "home"); os.makedirs(home, exist_ok=True)
    work = os.path.join(tmp, "work"); os.makedirs(work, exist_ok=True)
    testnet = None
    try:
        bins, testnet, info, env, _ = prepare(tmp, home, blood)
        load_before = os.getloadavg()
        raw = []; delay_raw = []; failures = []
        progress = Progress(total)
        print("running %d runs" % total, flush=True)
        measure_ts(bins, env, work, info, ts_jobs, runs, size, timeout, raw, failures, progress)
        measure_delay(bins, env, work, info, dl_jobs, delay_raw, failures, progress)
        load_after = os.getloadavg()
        if failures:
            print("error: %d run(s) failed; history not appended" % len(failures), file=sys.stderr); return 1
        meta = {"date": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "git_commit": commit,
                "git_dirty": False, "load_before": " ".join("%.2f" % x for x in load_before),
                "load_after": " ".join("%.2f" % x for x in load_after)}
        row = history_row(meta, raw, delay_raw, args.history)
        path = os.path.join(HERE, "history.csv")
        sanitize(row + "\n", "history.csv")
        append_history(path, row)
        print("appended %s" % os.path.relpath(path, ROOT), flush=True)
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
def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description="Go tsnet vs Blood tsnet throughput, resources and delay benchmark.")
    ap.add_argument("--size", default=None, help="payload bytes or KB/MB/GB (default 256MB)")
    ap.add_argument("--only", action="append", default=[], help="substring filter for workload labels (repeatable): tsnet/up/direct, delay/idle/direct, ...")
    ap.add_argument("--out", default=HERE, help="output directory (default benchmark/)")
    ap.add_argument("--history", default=None, metavar="NOTE", help="run direct cases and append one row to benchmark/history.csv")
    args = ap.parse_args(argv)
    if args.history is not None:
        _, dirty = git_info()
        if dirty:
            print("error: refusing --history: git tree is dirty", file=sys.stderr); return 2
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
    if args.history is not None:
        return history_run(args, blood, go_ver, blood_ver, size, runs)
    ts_jobs, dl_jobs = select_jobs(args.only)
    if not ts_jobs and not dl_jobs:
        print("error: --only matched no workloads", file=sys.stderr); return 2
    total = total_runs(ts_jobs, dl_jobs, runs)
    timeout = max(60, min(1800, size // 1_000_000 * 4))
    tmp = tempfile.mkdtemp(prefix="tailvein-bench-")
    home = os.path.join(tmp, "home"); os.makedirs(home, exist_ok=True)
    work = os.path.join(tmp, "work"); os.makedirs(work, exist_ok=True)
    testnet = None
    raw = []; delay_raw = []; failures = []
    try:
        bins, testnet, info, env, sizes = prepare(tmp, home, blood)
        load_before = os.getloadavg()
        progress = Progress(total)
        print("running %d runs" % total, flush=True)
        measure_ts(bins, env, work, info, ts_jobs, runs, size, timeout, raw, failures, progress)
        measure_delay(bins, env, work, info, dl_jobs, delay_raw, failures, progress)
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
        md = build_markdown(meta, raw, delay_raw, failures)
        js = json.dumps({"meta": meta, "raw": raw, "delay": delay_raw, "failures": failures}, indent=2, sort_keys=True) + "\n"
        sanitize(md, "RESULTS.md"); sanitize(js, "results.json")
        out = os.path.abspath(args.out); os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "RESULTS.md"), "w", encoding="utf-8") as f:
            f.write(md)
        with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as f:
            f.write(js)
        print("wrote %s and %s" % (os.path.join(out, "RESULTS.md"), os.path.join(out, "results.json")), flush=True)
        print("load average before: %s; after: %s" % (meta["load_before"], meta["load_after"]), flush=True)
        if failures:
            print("error: %d run(s) failed; partial results written" % len(failures), file=sys.stderr)
            return 1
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
