#!/usr/bin/env python3
"""Benchmark Go tailscale.com/tsnet and tailvein's Blood tsnet on the same workloads.

Usage:
  python3 benchmark/run.py [--quick] [--runs N] [--size BYTES] [--only CASE ...]
                           [--out DIR]

Default writes benchmark/RESULTS.md and benchmark/results.json. Nothing here
contacts the real Tailscale service or public relays; local control/DERP/STUN
servers come from interop/.
"""
import argparse
import atexit
import fcntl
import getpass
import hashlib
import json
import os
import platform
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INTEROP = os.path.join(ROOT, "interop")
BENCH_GO = os.path.join(HERE, "go")
BENCH_BLOOD = os.path.join(HERE, "blood")
TOOLCHAIN = os.path.expanduser("~/.blood/toolchains/v0.0.23")
GO_MIN = (1, 27, 5)
AUTH_KEY = "tskey-auth-bench-key-123"
PAIRINGS = [("go", "go"), ("go", "blood"), ("blood", "go"), ("blood", "blood")]
PAIR_TAG = {p: "%s/%s" % p for p in PAIRINGS}
CHUNK = 65536
UP_A, UP_B = 131, 17
DN_A, DN_B = 73, 5
LATENCY_MESSAGES = 500
LATENCY_MSG_SIZE = 1024
TAILCAT_PORT = 18080
FORBIDDEN_TAILNET = "tail-scale.ts.net"


def log(msg):
    print(msg, flush=True)


def warn(msg):
    print("WARNING: " + msg, file=sys.stderr, flush=True)


class BenchError(Exception):
    pass


# ---------------------------------------------------------------------------
# Prerequisites and builds
# ---------------------------------------------------------------------------

def find_blood():
    cand = shutil.which("blood")
    if cand:
        return cand
    fallback = os.path.join(TOOLCHAIN, "blood")
    if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
        return fallback
    raise BenchError(
        "Blood 0.0.23 not found: install it or add %s to PATH" % TOOLCHAIN
    )


def check_prereqs():
    if sys.version_info < (3, 9):
        raise BenchError("Python 3.9 or newer is required (found %s)" % platform.python_version())
    try:
        go_ver = subprocess.run(
            ["go", "version"], cwd=BENCH_GO, capture_output=True, text=True, timeout=30
        )
    except FileNotFoundError:
        raise BenchError("Go %d.%d.%d or newer is required: `go` was not found in PATH" % GO_MIN)
    if go_ver.returncode != 0:
        raise BenchError("Go %d.%d.%d or newer is required: %s" % (GO_MIN + (go_ver.stderr.strip() or "go version failed",)))
    m = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", go_ver.stdout)
    if not m:
        raise BenchError("Go %d.%d.%d or newer is required: cannot parse %r" % (GO_MIN + (go_ver.stdout.strip(),)))
    have = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    if have < GO_MIN:
        raise BenchError(
            "Go %d.%d.%d or newer is required (found %s)" % (GO_MIN + (go_ver.stdout.strip(),))
        )
    blood = find_blood()
    bv = subprocess.run([blood, "--version"], capture_output=True, text=True, timeout=30)
    if bv.returncode != 0 or "blood 0.0.23" not in bv.stdout:
        raise BenchError(
            "Blood 0.0.23 is required (found %r)" % ((bv.stdout or bv.stderr).strip() or "no output")
        )
    # The Go module cache must contain the pinned modules; builds use GOPROXY=off.
    env = build_env()
    for mod in ("tailscale.com", "github.com/tailscale/wireguard-go", "github.com/tailscale/tailcat"):
        r = subprocess.run(
            ["go", "list", "-m", mod], cwd=BENCH_GO, env=env, capture_output=True, text=True, timeout=60
        )
        if r.returncode != 0:
            raise BenchError(
                "Go module %s is not in the module cache; run `go mod download` in benchmark/go once" % mod
            )
    return blood, go_ver.stdout.strip(), bv.stdout.strip()


def build_env():
    e = os.environ.copy()
    # Keep builds offline and deterministic.
    e["GOPROXY"] = "off"
    e.setdefault("GOTOOLCHAIN", "auto")
    return e


def blood_env(blood_bin):
    e = os.environ.copy()
    bindir = os.path.dirname(blood_bin)
    e["PATH"] = bindir + os.pathsep + e.get("PATH", "")
    return e


def blood_lock():
    tag = hashlib.sha256(ROOT.encode()).hexdigest()[:16]
    path = os.path.join(tempfile.gettempdir(), "tailvein-blood-build-%s.lock" % tag)
    fh = open(path, "w")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


def run_checked(argv, cwd, env, what, timeout=600):
    r = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise BenchError("%s failed:\n%s\n%s" % (what, r.stdout[-2000:], r.stderr[-4000:]))
    return r.stdout.strip()


def build_all(tmp, blood_bin):
    bins = {}
    env = build_env()
    log("building Go benchmark and interop helpers (release, offline)...")
    bins["bench_go"] = os.path.join(tmp, "bench-go")
    run_checked(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", bins["bench_go"], "."],
        BENCH_GO, env, "Go benchmark build",
    )
    bins["tailcat_go"] = os.path.join(tmp, "tailcat-go")
    run_checked(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", bins["tailcat_go"], "github.com/tailscale/tailcat/cmd/tailcat"],
        BENCH_GO, env, "Go tailcat build",
    )
    bins["testnet"] = os.path.join(tmp, "testnet")
    run_checked(["go", "build", "-o", bins["testnet"], "./cmd/testnet"], INTEROP, env, "testnet build")
    bins["derphelper"] = os.path.join(tmp, "derphelper")
    run_checked(["go", "build", "-o", bins["derphelper"], "./cmd/derphelper"], INTEROP, env, "derphelper build")

    log("building Blood benchmark and tailcat (release)...")
    benv = blood_env(blood_bin)
    lock = blood_lock()
    try:
        bins["bench_blood"] = os.path.join(tmp, "bench-blood")
        run_checked(
            [blood_bin, "build", "benchmark/blood", "--release", "-o", bins["bench_blood"]],
            ROOT, benv, "Blood benchmark build",
        )
        bins["tailcat_blood"] = os.path.join(tmp, "tailcat-blood")
        run_checked(
            [blood_bin, "build", "cmd/tailcat", "--release", "-o", bins["tailcat_blood"]],
            ROOT, benv, "Blood tailcat build",
        )
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    bins["bench"] = {"go": bins["bench_go"], "blood": bins["bench_blood"]}
    bins["tailcat"] = {"go": bins["tailcat_go"], "blood": bins["tailcat_blood"]}
    return bins


# ---------------------------------------------------------------------------
# Process helpers, cleanup, rusage
# ---------------------------------------------------------------------------

ALL_PROCS = []
ALL_PROCS_LOCK = threading.Lock()


def track(p):
    with ALL_PROCS_LOCK:
        ALL_PROCS.append(p)
    return p


def run_rusage(p, timeout=None):
    """Wait for a child started by us with os.wait4 and return (rc, cpu_s, rss_mb)."""
    deadline = None if timeout is None else time.monotonic() + timeout
    timed_out = False
    while True:
        try:
            pid, status, ru = os.wait4(p.pid, os.WNOHANG)
        except ChildProcessError:
            return (p.returncode if p.returncode is not None else -1), 0.0, 0.0
        if pid == p.pid:
            break
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            try:
                p.kill()
            except ProcessLookupError:
                pass
            pid, status, ru = os.wait4(p.pid, 0)
            break
        time.sleep(0.005)
    try:
        rc = os.waitstatus_to_exitcode(status)
    except Exception:
        rc = -1
    p.returncode = rc
    cpu = ru.ru_utime + ru.ru_stime
    if sys.platform == "darwin":
        rss_mb = ru.ru_maxrss / (1024.0 * 1024.0)
    else:
        rss_mb = ru.ru_maxrss / 1024.0
    if timed_out:
        raise BenchError("process timed out: %s" % " ".join(p.args))
    return rc, float(cpu), float(rss_mb)


class Reader:
    """Drains stdout lines and stderr bytes from a Popen without blocking."""

    def __init__(self, p, binary_stdout=False):
        self.p = p
        self.lines = []
        self.err = bytearray()
        self.cv = threading.Condition()
        self.eof_out = False
        self.eof_err = False
        self.binary_stdout = binary_stdout
        self._ol = p.stdout
        self._el = p.stderr
        self.t_out = threading.Thread(target=self._read_out, daemon=True) if p.stdout else None
        self.t_err = threading.Thread(target=self._read_err, daemon=True) if p.stderr else None
        if self.t_out:
            self.t_out.start()
        if self.t_err:
            self.t_err.start()

    def _read_out(self):
        try:
            f = self._ol
            if self.binary_stdout:
                while True:
                    chunk = os.read(f.fileno(), 65536)
                    if not chunk:
                        break
                    with self.cv:
                        self.lines.append(chunk)
                        self.cv.notify_all()
            else:
                for line in iter(f.readline, b""):
                    s = line.decode("utf-8", "replace").strip()
                    if s:
                        with self.cv:
                            self.lines.append(s)
                            self.cv.notify_all()
        finally:
            with self.cv:
                self.eof_out = True
                self.cv.notify_all()

    def _read_err(self):
        try:
            while True:
                chunk = os.read(self._el.fileno(), 65536)
                if not chunk:
                    break
                with self.cv:
                    self.err.extend(chunk)
                    self.cv.notify_all()
        finally:
            with self.cv:
                self.eof_err = True
                self.cv.notify_all()

    def wait_pred(self, pred, timeout):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                for item in self.lines:
                    if pred(item):
                        return item
                if self.eof_out:
                    return None
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                self.cv.wait(min(rem, 0.05))

    def join(self):
        for t in (self.t_out, self.t_err):
            if t:
                t.join(timeout=2.0)

    def err_text(self):
        with self.cv:
            return bytes(self.err).decode("utf-8", "replace")


def stop_proc(p, sig=signal.SIGTERM, grace=2.0):
    if p.poll() is not None:
        return
    try:
        p.send_signal(sig)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        try:
            pid, _, _ = os.wait4(p.pid, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == p.pid:
            p.returncode = 0
            return
        time.sleep(0.01)
    try:
        p.kill()
    except ProcessLookupError:
        pass
    try:
        _, _, _ = os.wait4(p.pid, 0)
    except ChildProcessError:
        pass
    p.returncode = -9


def cleanup_procs():
    with ALL_PROCS_LOCK:
        procs = list(ALL_PROCS)
    for p in procs:
        if p.poll() is None:
            try:
                p.terminate()
            except ProcessLookupError:
                pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and any(p.poll() is None for p in procs):
        time.sleep(0.02)
    for p in procs:
        if p.poll() is None:
            try:
                p.kill()
            except ProcessLookupError:
                pass
    for p in procs:
        if p.poll() is None:
            try:
                os.wait4(p.pid, 0)
            except ChildProcessError:
                pass


@atexit.register
def _atexit_cleanup():
    cleanup_procs()


class Child:
    def __init__(self, label, argv, env):
        self.label = label
        self.argv = list(argv)
        self.p = track(subprocess.Popen(
            self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, env=env,
        ))
        self.r = Reader(self.p)

    def wait(self, timeout=None):
        rc, cpu, rss = run_rusage(self.p, timeout=timeout)
        self.r.join()
        return rc, cpu, rss

    def stop(self):
        stop_proc(self.p)
        self.r.join()


# ---------------------------------------------------------------------------
# Workload helpers
# ---------------------------------------------------------------------------

def make_pattern_bytes(n, a, b):
    return bytes(((i * a + b) & 0xFF) for i in range(n))


PAT_UP = make_pattern_bytes(CHUNK, UP_A, UP_B)
PAT_DN = make_pattern_bytes(CHUNK, DN_A, DN_B)


class PatternVerifier:
    """Checks a byte stream against the 256-byte period pattern at any offset."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.len = len(pattern)
        self.total = 0
        self.ok = True

    def feed(self, data):
        off = self.total % self.len
        i = 0
        n = len(data)
        while i < n and self.ok:
            take = min(self.len - off, n - i)
            if data[i:i + take] != self.pattern[off:off + take]:
                self.ok = False
            i += take
            off += take
            if off == self.len:
                off = 0
        self.total += n


def loadavg():
    try:
        return os.getloadavg()
    except OSError:
        return (0.0, 0.0, 0.0)


def load1():
    return loadavg()[0]


def high_load():
    return load1() > max(2.0, (os.cpu_count() or 1) * 0.5)


def base_child_env(tmp_home, ca_path=None):
    e = os.environ.copy()
    for k in list(e):
        if k.startswith("TS_DEBUG_") or k in (
            "TAILCAT_DERPMAP_URL", "TAILCAT_ADDR_FILE", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "TS_NO_LOGS_NO_SUPPORT", "TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL",
            "TSNET_FORCE_LOGIN",
        ):
            del e[k]
    e["HOME"] = tmp_home
    e["TS_NO_LOGS_NO_SUPPORT"] = "1"
    if ca_path:
        e["SSL_CERT_FILE"] = ca_path
    return e


def relay_env(env, path):
    e = env.copy()
    if path == "relay":
        e["TS_DEBUG_ALWAYS_USE_DERP"] = "1"
        e["TS_DEBUG_NEVER_DIRECT_UDP"] = "1"
    return e


def expected_ok(exact, label, stderr_text=""):
    if not exact:
        raise BenchError("payload verification failed for %s%s" % (
            label, ("\n" + stderr_text[-1000:]) if stderr_text else ""))


# ---------------------------------------------------------------------------
# Local servers from interop/
# ---------------------------------------------------------------------------

class TestNet:
    def __init__(self, bin_path, env):
        self.p = track(subprocess.Popen(
            [bin_path, "--require-auth-key=" + AUTH_KEY],
            cwd=INTEROP, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1,
        ))
        deadline = time.time() + 120
        self.ready = None
        while time.time() < deadline:
            line = self.p.stdout.readline()
            if not line:
                break
            try:
                obj = json.loads(line.strip())
            except Exception:
                continue
            if obj.get("event") == "ready":
                self.ready = obj
                break
        if not self.ready:
            err = self.p.stderr.read() if self.p.stderr else ""
            raise BenchError("interop testnet did not become ready: %s" % err[-2000:])

    def close(self):
        try:
            if self.p.stdin:
                self.p.stdin.write("quit\n")
                self.p.stdin.flush()
        except Exception:
            pass
        stop_proc(self.p)
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            try:
                if f:
                    f.close()
            except Exception:
                pass


class DerpHelper:
    def __init__(self, bin_path, env):
        self.p = track(subprocess.Popen(
            [bin_path], cwd=INTEROP, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        ))
        line = self.p.stdout.readline()
        if not line:
            raise BenchError("interop derphelper did not become ready")
        self.ready = json.loads(line.strip())
        if self.ready.get("event") != "ready":
            raise BenchError("interop derphelper bad ready line: %r" % line[:200])

    def close(self):
        stop_proc(self.p)
        for f in (self.p.stdout, self.p.stderr):
            try:
                if f:
                    f.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Tsnet benchmark
# ---------------------------------------------------------------------------

def run_tsnet_once(ctx, pairing, path, op, size, timeout):
    server_kind, client_kind = pairing
    tag = "tsnet/%s/%s/%s" % (op, path, PAIR_TAG[pairing])
    sdir = tempfile.mkdtemp(prefix="srv-", dir=ctx["state_base"])
    cdir = tempfile.mkdtemp(prefix="cli-", dir=ctx["state_base"])
    env = relay_env(ctx["ts_env"], path)
    common = [
        "--control-url=" + ctx["testnet"].ready["control_url"],
        "--auth-key=" + AUTH_KEY,
        "--ca=" + ctx["testnet"].ready["ca_pem_path"],
        "--port=%d" % TAILCAT_PORT,
        "--messages=%d" % LATENCY_MESSAGES,
        "--msg-size=%d" % LATENCY_MSG_SIZE,
    ]
    srv = Child("srv", [ctx["bins"]["bench"][server_kind], "serve",
                        "--dir=" + sdir, "--hostname=bench-srv"] + common, env)
    try:
        ready_line = srv.r.wait_pred(lambda s: '"event":"ready"' in s, 30)
        if not ready_line:
            srv.stop()
            raise BenchError("%s: server not ready: %s" % (tag, srv.r.err_text()[-1000:]))
        try:
            ready = json.loads(ready_line)
        except Exception as e:
            srv.stop()
            raise BenchError("%s: server bad ready %r: %s" % (tag, ready_line, e))
        ip = ready["ip"]
        srv_start_ms = ready["node_start_ms"]
        extra = ["--target=" + ip, "--op=" + op, "--bytes=%d" % size]
        cli = Child("cli", [ctx["bins"]["bench"][client_kind], "client",
                            "--dir=" + cdir, "--hostname=bench-cli"] + common + extra, env)
        crc, ccpu, crss = cli.wait(timeout=timeout)
        if crc != 0:
            srv.stop()
            raise BenchError("%s: client exit %s: %s" % (tag, crc, cli.r.err_text()[-1000:]))
        src, scpu, srss = srv.wait(timeout=60)
        if src != 0:
            raise BenchError("%s: server exit %s: %s" % (tag, src, srv.r.err_text()[-1000:]))
        def parse(lines):
            for s in lines:
                try:
                    o = json.loads(s)
                except Exception:
                    continue
                if o.get("event") in ("ready", "result"):
                    yield o
        srv_objs = list(parse(srv.r.lines))
        cli_objs = list(parse(cli.r.lines))
        srv_ready = [o for o in srv_objs if o.get("event") == "ready" and o.get("role") == "server"]
        cli_ready = [o for o in cli_objs if o.get("event") == "ready" and o.get("role") == "client"]
        if not srv_ready or not cli_ready:
            raise BenchError("%s: missing ready event" % tag)
        cli_start_ms = cli_ready[0]["node_start_ms"]
        rec = {
            "kind": "tsnet", "op": op, "path": path,
            "server": server_kind, "client": client_kind,
            "pair": PAIR_TAG[pairing],
            "server_node_start_ms": srv_start_ms,
            "client_node_start_ms": cli_start_ms,
            "server_cpu_s": scpu, "client_cpu_s": ccpu,
            "server_rss_mb": srss, "client_rss_mb": crss,
        }
        if op == "latency":
            res = [o for o in cli_objs if o.get("event") == "result" and o.get("op") == "latency"]
            if not res:
                raise BenchError("%s: no latency result; srv_lines=%r cli_lines=%r" % (
                    tag, srv.r.lines, cli.r.lines))
            r = res[0]
            expected_ok(bool(r.get("exact")), tag, cli.r.err_text())
            rec.update({
                "connect_ms": float(r["connect_ms"]),
                "p50_ms": float(r["p50_ms"]),
                "p99_ms": float(r["p99_ms"]),
            })
            # Node start uses the ready values above; no GB throughput.
            rec.pop("server_cpu_s")
            rec.pop("client_cpu_s")
            rec.pop("server_rss_mb")
            rec.pop("client_rss_mb")
        else:
            want_role = "receiver"
            pool = srv_objs if op == "up" else cli_objs
            res = [o for o in pool if o.get("event") == "result" and o.get("role") == want_role]
            if not res:
                raise BenchError("%s: no receiver result; srv_lines=%r cli_lines=%r srv_err=%r cli_err=%r" % (
                    tag, srv.r.lines, cli.r.lines, srv.r.err_text()[-500:], cli.r.err_text()[-500:]))
            r = res[0]
            expected_ok(bool(r.get("exact")), tag, (srv.r.err_text() + cli.r.err_text()))
            secs = float(r["seconds"])
            if secs <= 0:
                raise BenchError("%s: non-positive seconds" % tag)
            rec.update({
                "seconds": secs,
                "mbps": (size / 1e6) / secs,
                "connect_ms": float(r.get("connect_ms", 0.0)),
                "server_cpu_s_per_gb": scpu / (size / 1e9),
                "client_cpu_s_per_gb": ccpu / (size / 1e9),
                "server_rss_mb": srss,
                "client_rss_mb": crss,
            })
            # Remove raw CPU fields from throughput metadata? keep only per-GB in raw.
            rec.pop("server_cpu_s")
            rec.pop("client_cpu_s")
        return rec
    finally:
        stop_proc(srv.p)
        shutil.rmtree(sdir, ignore_errors=True)
        shutil.rmtree(cdir, ignore_errors=True)


def measure_tsnet(ctx, scenarios, pairings, runs, size, timeout, raw):
    for path, op in scenarios:
        label = "tsnet/%s/%s" % (op, path)
        if not ctx["selected"](label):
            continue
        log("== %s (%d pairings, %d warm-up + %d runs)" % (label, len(pairings), 1, runs))
        warned = False
        # One warm-up per pairing, not counted.
        for pairing in pairings:
            if high_load() and not warned:
                warn("high load average %.2f during %s" % (load1(), label))
                warned = True
            rec = run_tsnet_once(ctx, pairing, path, op, size, timeout)
            rec["warmup"] = True
            rec["load1"] = load1()
            raw.append(rec)
        for rnd in range(runs):
            shift = rnd % len(pairings)
            order = pairings[shift:] + pairings[:shift]
            for pairing in order:
                if high_load() and not warned:
                    warn("high load average %.2f during %s" % (load1(), label))
                    warned = True
                rec = run_tsnet_once(ctx, pairing, path, op, size, timeout)
                rec["warmup"] = False
                rec["run"] = rnd
                rec["load1"] = load1()
                raw.append(rec)
                if "mbps" in rec:
                    log("  %-8s %s %.1f MB/s" % (PAIR_TAG[pairing], path, rec["mbps"]))
                else:
                    log("  %-8s %s p50=%.3f ms p99=%.3f ms" % (
                        PAIR_TAG[pairing], path, rec["p50_ms"], rec["p99_ms"]))


# ---------------------------------------------------------------------------
# Tailcat CLI benchmark
# ---------------------------------------------------------------------------

LISTEN_RE = re.compile(rb"Server listening[^\n]*: (tc[A-Za-z0-9_-]+)")


def tailcat_genkey(bin_path, key_path, derp, env, client=False):
    argv = [bin_path, "genkey", "--key=" + key_path, "--derpmap-url=" + derp["derpmap_url"]]
    if client:
        argv.append("--client")
    else:
        argv.append("--region=1")
    p = track(subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    rc, _, _ = run_rusage(p, timeout=30)
    out = p.stdout.read()
    err = p.stderr.read().decode("utf-8", "replace")
    p.stdout.close()
    p.stderr.close()
    if rc != 0:
        raise BenchError("tailcat genkey failed: %s" % err[-1000:])
    text = out.decode("utf-8", "replace").strip()
    if not text.startswith("tc"):
        raise BenchError("tailcat genkey bad output %r" % text[:100])
    return text


def wait_tailcat_server_ready(child, timeout=30):
    m = child.r.wait_pred(lambda b: LISTEN_RE.search(b) is not None, timeout)
    if not m:
        child.stop()
        raise BenchError("tailcat server did not print listening address: %s" % child.r.err_text()[-1000:])
    mm = LISTEN_RE.search(m)
    return mm.group(1).decode()


class TailcatServer:
    def __init__(self, label, argv, env):
        self.p = track(subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0,
        ))
        self.err = bytearray()
        self.cv = threading.Condition()
        self.eof = False
        self.t = threading.Thread(target=self._read_err, daemon=True)
        self.t.start()

    def _read_err(self):
        try:
            while True:
                chunk = os.read(self.p.stderr.fileno(), 65536)
                if not chunk:
                    break
                with self.cv:
                    self.err.extend(chunk)
                    self.cv.notify_all()
        finally:
            with self.cv:
                self.eof = True
                self.cv.notify_all()

    def wait_addr(self, timeout=30):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                m = LISTEN_RE.search(bytes(self.err))
                if m:
                    return m.group(1).decode()
                if self.eof:
                    break
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self.cv.wait(min(rem, 0.05))
        raise BenchError("tailcat server not ready: %s" % self.err_text()[-1000:])

    def err_text(self):
        with self.cv:
            return bytes(self.err).decode("utf-8", "replace")

    def stop(self):
        stop_proc(self.p)
        self.t.join(timeout=2.0)


class TailcatPipeReceiver:
    """Reads a pattern stream from a pipe, times first/last byte, verifies bytes."""

    def __init__(self, fd):
        self.fd = fd
        self.verifier = PatternVerifier(PAT_UP)
        self.first = None
        self.last = None
        self.total = 0
        self.error = None
        self.done = threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        try:
            while True:
                chunk = os.read(self.fd, CHUNK)
                if not chunk:
                    break
                now = time.perf_counter()
                if self.first is None:
                    self.first = now
                self.last = now
                self.total += len(chunk)
                self.verifier.feed(chunk)
        except Exception as e:
            self.error = e
        finally:
            self.done.set()

    def wait(self, timeout):
        if not self.done.wait(timeout):
            raise BenchError("tailcat receiver timed out")
        if self.error:
            raise BenchError("tailcat receiver error: %s" % self.error)
        if self.first is None or self.last is None:
            raise BenchError("tailcat receiver got no bytes")
        return self.last - self.first, self.total, self.verifier.ok


def run_tailcat_up(ctx, pairing, path, size, timeout):
    server_kind, client_kind = pairing
    key_path = ctx["tailcat_keys"][server_kind]
    derp = ctx["derp"].ready
    env = relay_env(ctx["tail_env"], path)
    tag = "tailcat/up/%s/%s" % (path, PAIR_TAG[pairing])
    srv_argv = [ctx["bins"]["tailcat"][server_kind], "serve", "--key=" + key_path,
                "--derpmap-url=" + derp["derpmap_url"], "--full-address"]
    srv = TailcatServer("tailcat-srv", srv_argv, env)
    cli = None
    try:
        addr = srv.wait_addr(30)
        cli_argv = [ctx["bins"]["tailcat"][client_kind], "--derpmap-url=" + derp["derpmap_url"], addr]
        cli = track(subprocess.Popen(
            cli_argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0,
        ))
        cli_out = bytearray()
        cli_err = bytearray()
        def drain_cli_out():
            while True:
                b = os.read(cli.stdout.fileno(), 65536)
                if not b:
                    break
                cli_out.extend(b)
        def drain_cli_err():
            while True:
                b = os.read(cli.stderr.fileno(), 65536)
                if not b:
                    break
                cli_err.extend(b)
        tco = threading.Thread(target=drain_cli_out, daemon=True)
        tce = threading.Thread(target=drain_cli_err, daemon=True)
        tco.start(); tce.start()
        recv = TailcatPipeReceiver(srv.p.stdout.fileno())
        send_err = []
        def send_stdin():
            try:
                block = PAT_UP
                rem = size
                fd = cli.stdin.fileno()
                while rem > 0:
                    take = min(CHUNK, rem)
                    data = block[:take]
                    view = memoryview(data)
                    while view:
                        n = os.write(fd, view)
                        view = view[n:]
                    rem -= take
                cli.stdin.close()
            except Exception as e:
                send_err.append(e)
        ts = threading.Thread(target=send_stdin, daemon=True)
        ts.start()
        crc, ccpu, crss = run_rusage(cli, timeout=timeout)
        ts.join(timeout=5)
        if send_err:
            raise BenchError("%s: client stdin write failed: %s" % (tag, send_err[0]))
        src, scpu, srss = run_rusage(srv.p, timeout=timeout)
        srv.t.join(timeout=2)
        tco.join(timeout=2); tce.join(timeout=2)
        if crc != 0:
            raise BenchError("%s: tailcat client exit %s: %s" % (tag, crc, bytes(cli_err)[-1000:]))
        if src != 0:
            raise BenchError("%s: tailcat server exit %s: %s" % (tag, src, srv.err_text()[-1000:]))
        if bytes(cli_out):
            raise BenchError("%s: unexpected client stdout %r" % (tag, bytes(cli_out)[:100]))
        secs, got, exact = recv.wait(5)
        expected_ok(exact, tag, srv.err_text())
        if got != size:
            raise BenchError("%s: received %d of %d bytes" % (tag, got, size))
        if secs <= 0:
            raise BenchError("%s: non-positive receiver time" % tag)
        return {
            "kind": "tailcat", "op": "up", "path": path,
            "server": server_kind, "client": client_kind, "pair": PAIR_TAG[pairing],
            "seconds": secs, "mbps": (size / 1e6) / secs,
            "server_cpu_s_per_gb": scpu / (size / 1e9),
            "client_cpu_s_per_gb": ccpu / (size / 1e9),
            "server_rss_mb": srss, "client_rss_mb": crss,
        }
    finally:
        stop_proc(srv.p)
        if cli is not None:
            stop_proc(cli)
        srv.t.join(timeout=1.0)
        try:
            if srv.p.stdout:
                srv.p.stdout.close()
        except Exception:
            pass


def run_tailcat_down(ctx, pairing, path, size, timeout):
    server_kind, client_kind = pairing
    key_path = ctx["tailcat_keys"][server_kind]
    derp = ctx["derp"].ready
    env = relay_env(ctx["tail_env"], path)
    tag = "tailcat/down/%s/%s" % (path, PAIR_TAG[pairing])
    # Local target: accept the server's relay connection and send the pattern.
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    target_port = lsock.getsockname()[1]
    send_stop = threading.Event()
    send_result = {}
    def target():
        try:
            conn, _ = lsock.accept()
            conn.settimeout(30)
            rem = size
            while rem > 0 and not send_stop.is_set():
                take = min(CHUNK, rem)
                conn.sendall(PAT_DN[:take])
                rem -= take
            conn.close()
        except Exception as e:
            send_result["error"] = e
        finally:
            try:
                lsock.close()
            except Exception:
                pass
    tt = threading.Thread(target=target, daemon=True)
    tt.start()
    spec = "%d:127.0.0.1:%d" % (TAILCAT_PORT, target_port)
    srv_argv = [ctx["bins"]["tailcat"][server_kind], "serve", "--key=" + key_path,
                "--derpmap-url=" + derp["derpmap_url"], "--full-address", spec]
    srv = TailcatServer("tailcat-srv", srv_argv, env)
    cli = None
    try:
        addr = srv.wait_addr(30)
        cli_argv = [ctx["bins"]["tailcat"][client_kind], "--derpmap-url=" + derp["derpmap_url"],
                    addr, str(TAILCAT_PORT)]
        cli = track(subprocess.Popen(
            cli_argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0,
        ))
        err = bytearray()
        def drain_err():
            while True:
                b = os.read(cli.stderr.fileno(), 65536)
                if not b:
                    break
                err.extend(b)
        tce = threading.Thread(target=drain_err, daemon=True)
        tce.start()
        verifier = PatternVerifier(PAT_DN)
        first = None
        last = None
        got = 0
        deadline = time.monotonic() + timeout
        while got < size:
            if time.monotonic() > deadline:
                raise BenchError("%s: timed out reading %d of %d" % (tag, got, size))
            r, _, _ = select.select([cli.stdout.fileno()], [], [], 1.0)
            if not r:
                if cli.poll() is not None:
                    break
                continue
            chunk = os.read(cli.stdout.fileno(), CHUNK)
            if not chunk:
                break
            now = time.perf_counter()
            if first is None:
                first = now
            last = now
            got += len(chunk)
            verifier.feed(chunk)
        # Let the client observe EOF and exit.
        try:
            cli.stdin.close()
        except Exception:
            pass
        crc, ccpu, crss = run_rusage(cli, timeout=timeout)
        tce.join(timeout=2)
        send_stop.set()
        # The server keeps serving until we stop it; take its rusage from wait4.
        try:
            srv.p.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            _, scpu, srss = run_rusage(srv.p, timeout=15)
        except BenchError:
            scpu, srss = 0.0, 0.0
        srv.t.join(timeout=2)
        tt.join(timeout=5)
        if crc != 0:
            raise BenchError("%s: tailcat client exit %s: %s" % (tag, crc, bytes(err)[-1000:]))
        if first is None or last is None:
            raise BenchError("%s: no payload received" % tag)
        if got != size:
            raise BenchError("%s: received %d of %d bytes" % (tag, got, size))
        expected_ok(verifier.ok, tag, bytes(err).decode("utf-8", "replace"))
        secs = last - first
        if secs <= 0:
            raise BenchError("%s: non-positive receiver time" % tag)
        return {
            "kind": "tailcat", "op": "down", "path": path,
            "server": server_kind, "client": client_kind, "pair": PAIR_TAG[pairing],
            "seconds": secs, "mbps": (size / 1e6) / secs,
            "server_cpu_s_per_gb": scpu / (size / 1e9),
            "client_cpu_s_per_gb": ccpu / (size / 1e9),
            "server_rss_mb": srss, "client_rss_mb": crss,
        }
    finally:
        send_stop.set()
        stop_proc(srv.p)
        if cli is not None:
            stop_proc(cli)
        srv.t.join(timeout=1.0)
        try:
            if cli and cli.stdout:
                cli.stdout.close()
        except Exception:
            pass
        try:
            lsock.close()
        except Exception:
            pass


def measure_tailcat(ctx, scenarios, pairings, runs, size, timeout, raw):
    selected_any = any(ctx["selected"]("tailcat/%s/%s" % (op, path)) for path, op in scenarios)
    if not selected_any:
        return
    log("preparing tailcat keys...")
    env = ctx["tail_env"]
    keys = {}
    for kind in ("go", "blood"):
        kp = os.path.join(ctx["tmp"], "key-%s.json" % kind)
        tailcat_genkey(ctx["bins"]["tailcat"][kind], kp, ctx["derp"].ready, env)
        keys[kind] = kp
    ctx["tailcat_keys"] = keys
    for path, op in scenarios:
        label = "tailcat/%s/%s" % (op, path)
        if not ctx["selected"](label):
            continue
        fn = run_tailcat_up if op == "up" else run_tailcat_down
        log("== %s (%d pairings, 1 warm-up + %d runs)" % (label, len(pairings), runs))
        warned = False
        for pairing in pairings:
            if high_load() and not warned:
                warn("high load average %.2f during %s" % (load1(), label))
                warned = True
            rec = fn(ctx, pairing, path, size, timeout)
            rec["warmup"] = True
            rec["load1"] = load1()
            raw.append(rec)
        for rnd in range(runs):
            shift = rnd % len(pairings)
            order = pairings[shift:] + pairings[:shift]
            for pairing in order:
                if high_load() and not warned:
                    warn("high load average %.2f during %s" % (load1(), label))
                    warned = True
                rec = fn(ctx, pairing, path, size, timeout)
                rec["warmup"] = False
                rec["run"] = rnd
                rec["load1"] = load1()
                raw.append(rec)
                log("  %-8s %s %.1f MB/s" % (PAIR_TAG[pairing], path, rec["mbps"]))


# ---------------------------------------------------------------------------
# Statistics and markdown
# ---------------------------------------------------------------------------

def stats(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return None
    return (statistics.median(vals), min(vals), max(vals))


def fmt_stat(vals, digits=2):
    st = stats(vals)
    if st is None:
        return "n/a"
    med, lo, hi = st
    return ("%.*f [%.*f..%.*f]" % (digits, med, digits, lo, digits, hi))


def winner(go_vals, blood_vals, higher_better):
    g = stats(go_vals)
    b = stats(blood_vals)
    if g is None or b is None:
        return "n/a"
    _, gmin, gmax = g
    _, bmin, bmax = b
    if higher_better:
        if bmin > gmax:
            return "Blood wins"
        if gmin > bmax:
            return "Go wins"
    else:
        if bmax < gmin:
            return "Blood wins"
        if gmax < bmin:
            return "Go wins"
    return "no clear difference"


def md_table(headers, rows):
    out = ["| " + " | ".join(str(h) for h in headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |")
    return "\n".join(out)


def workload_name(kind, op, path):
    return "%s %s %s" % (kind, op, path)


def group_tsnet_tailcat(raw):
    """Returns grouped counted records: groups[(kind, path, op, pair)] = [records]."""
    groups = {}
    for r in raw:
        if r.get("warmup"):
            continue
        key = (r["kind"], r["path"], r["op"], r["pair"])
        groups.setdefault(key, []).append(r)
    return groups


def pair_records(groups, kind, path, op, pair):
    return groups.get((kind, path, op, pair), [])


def build_markdown(meta, raw):
    lines = []
    lines.append("<!-- Generated by benchmark/run.py; do not edit by hand. -->")
    lines.append("# Benchmark results")
    lines.append("")
    lines.append("- Command: `%s`" % meta["command"])
    lines.append("- Date: %s" % meta["date"])
    lines.append("- Git commit: `%s` (dirty: %s)" % (meta["git_commit"], str(meta["git_dirty"]).lower()))
    lines.append("- Blood: `%s`" % meta["blood_version"])
    lines.append("- Go: `%s`" % meta["go_version"])
    lines.append("- tailscale.com: `%s`" % meta["tailscale_version"])
    lines.append("- tailcat: `%s`" % meta["tailcat_version"])
    lines.append("- OS: %s" % meta["os"])
    lines.append("- CPU: %s, %d logical cores" % (meta["cpu_model"], meta["cpu_cores"]))
    lines.append("- RAM: %.1f GiB" % meta["ram_gib"])
    lines.append("- Load average before: `%s`" % meta["load_before"])
    lines.append("- Load average after: `%s`" % meta["load_after"])
    lines.append("- Load average at start: `%s`" % meta["load_start"])
    lines.append("- Payload: %d bytes per transfer" % meta["size"])
    lines.append("- Runs: %d counted run%s per pairing; one warm-up per pairing, not counted; pairing order rotated each round" % (meta["runs"], "" if meta["runs"] == 1 else "s"))
    if meta["quick"]:
        lines.append("- Quick mode: yes (reduced size and runs; not a baseline)")
    lines.append("- High load warning raised during run: %s" % ("yes" if meta["high_load_warning"] else "no"))
    lines.append("")
    lines.append("Throughput is measured at the receiver from the first to the last payload byte. "
                 "Every transfer verifies the payload byte-exact (warm-up and counted). "
                 "MB/s uses decimal megabytes (1,000,000 bytes). CPU seconds per GB uses decimal GB; "
                 "peak RSS is from `wait4` rusage. Higher is better for throughput; lower is better "
                 "for CPU, RSS, latency and setup. A winner is named only when the min..max ranges "
                 "do not overlap; otherwise the verdict is \"no clear difference\".")
    lines.append("")
    lines.append("## Throughput")
    lines.append("")
    groups = group_tsnet_tailcat(raw)
    throughput_order = [
        ("tsnet", "direct", "up"), ("tsnet", "direct", "down"),
        ("tsnet", "relay", "up"), ("tsnet", "relay", "down"),
        ("tailcat", "direct", "up"), ("tailcat", "direct", "down"),
        ("tailcat", "relay", "up"), ("tailcat", "relay", "down"),
    ]
    verdicts = []
    rows = []
    for kind, path, op in throughput_order:
        go_vals = [r["mbps"] for r in pair_records(groups, kind, path, op, "go/go") if "mbps" in r]
        blood_vals = [r["mbps"] for r in pair_records(groups, kind, path, op, "blood/blood") if "mbps" in r]
        if not go_vals and not blood_vals:
            continue
        v = winner(go_vals, blood_vals, True)
        verdicts.append(("%s throughput" % workload_name(kind, op, path), v))
        for pair in pairings_in_order():
            recs = pair_records(groups, kind, path, op, pair)
            vals = [r["mbps"] for r in recs if "mbps" in r]
            if not vals:
                continue
            rows.append([workload_name(kind, op, path), pair, fmt_stat(vals), v])
    lines.append(md_table(["Workload", "Pair", "MB/s median [min..max]", "Go/Go vs Blood/Blood"], rows))
    lines.append("")
    lines.append("## CPU seconds per GB")
    lines.append("")
    rows = []
    for kind, path, op in throughput_order:
        recs_any = [r for pair in pairings_in_order() for r in pair_records(groups, kind, path, op, pair)]
        if not recs_any:
            continue
        vs = {}
        for side in ("server", "client"):
            go_vals = [r.get("%s_cpu_s_per_gb" % side) for r in pair_records(groups, kind, path, op, "go/go")]
            bl_vals = [r.get("%s_cpu_s_per_gb" % side) for r in pair_records(groups, kind, path, op, "blood/blood")]
            v = winner(go_vals, bl_vals, False)
            vs[side] = v
            verdicts.append(("%s %s CPU/GB" % (workload_name(kind, op, path), side), v))
        for pair in pairings_in_order():
            recs = pair_records(groups, kind, path, op, pair)
            if not recs:
                continue
            rows.append([
                workload_name(kind, op, path), pair,
                fmt_stat([r.get("server_cpu_s_per_gb") for r in recs], 3),
                fmt_stat([r.get("client_cpu_s_per_gb") for r in recs], 3),
                "server: %s; client: %s" % (vs["server"], vs["client"]),
            ])
    lines.append(md_table(["Workload", "Pair", "Server CPU s/GB median [min..max]", "Client CPU s/GB median [min..max]", "Go/Go vs Blood/Blood"], rows))
    lines.append("")
    lines.append("## Peak RSS")
    lines.append("")
    rows = []
    for kind, path, op in throughput_order:
        recs_any = [r for pair in pairings_in_order() for r in pair_records(groups, kind, path, op, pair)]
        if not recs_any:
            continue
        vs = {}
        for side in ("server", "client"):
            go_vals = [r.get("%s_rss_mb" % side) for r in pair_records(groups, kind, path, op, "go/go")]
            bl_vals = [r.get("%s_rss_mb" % side) for r in pair_records(groups, kind, path, op, "blood/blood")]
            v = winner(go_vals, bl_vals, False)
            vs[side] = v
            verdicts.append(("%s %s RSS" % (workload_name(kind, op, path), side), v))
        for pair in pairings_in_order():
            recs = pair_records(groups, kind, path, op, pair)
            if not recs:
                continue
            rows.append([
                workload_name(kind, op, path), pair,
                fmt_stat([r.get("server_rss_mb") for r in recs], 1),
                fmt_stat([r.get("client_rss_mb") for r in recs], 1),
                "server: %s; client: %s" % (vs["server"], vs["client"]),
            ])
    lines.append(md_table(["Workload", "Pair", "Server RSS MiB median [min..max]", "Client RSS MiB median [min..max]", "Go/Go vs Blood/Blood"], rows))
    lines.append("")
    lines.append("## Round-trip latency and connection setup")
    lines.append("")
    rows = []
    for kind, path, op in [("tsnet", "direct", "latency"), ("tsnet", "relay", "latency")]:
        recs_any = [r for pair in pairings_in_order() for r in pair_records(groups, kind, path, op, pair)]
        if not recs_any:
            continue
        go_p50 = [r.get("p50_ms") for r in pair_records(groups, kind, path, op, "go/go")]
        bl_p50 = [r.get("p50_ms") for r in pair_records(groups, kind, path, op, "blood/blood")]
        go_p99 = [r.get("p99_ms") for r in pair_records(groups, kind, path, op, "go/go")]
        bl_p99 = [r.get("p99_ms") for r in pair_records(groups, kind, path, op, "blood/blood")]
        go_con = [r.get("connect_ms") for r in pair_records(groups, kind, path, op, "go/go")]
        bl_con = [r.get("connect_ms") for r in pair_records(groups, kind, path, op, "blood/blood")]
        v50 = winner(go_p50, bl_p50, False)
        v99 = winner(go_p99, bl_p99, False)
        vc = winner(go_con, bl_con, False)
        verdicts.append(("%s round-trip p50" % workload_name(kind, op, path), v50))
        verdicts.append(("%s round-trip p99" % workload_name(kind, op, path), v99))
        verdicts.append(("%s connection setup" % workload_name(kind, op, path), vc))
        for pair in pairings_in_order():
            recs = pair_records(groups, kind, path, op, pair)
            if not recs:
                continue
            rows.append([
                workload_name(kind, op, path), pair,
                fmt_stat([r.get("p50_ms") for r in recs], 3),
                fmt_stat([r.get("p99_ms") for r in recs], 3),
                fmt_stat([r.get("connect_ms") for r in recs], 3),
                "p50: %s; p99: %s; setup: %s" % (v50, v99, vc),
            ])
    lines.append(md_table(["Workload", "Pair", "p50 ms median [min..max]", "p99 ms median [min..max]", "Setup ms median [min..max]", "Go/Go vs Blood/Blood"], rows))
    lines.append("")
    lines.append("## Node start to Running")
    lines.append("")
    starts = {}
    for r in raw:
        if r.get("warmup") or r.get("kind") != "tsnet":
            continue
        for role in ("server", "client"):
            key = (r["server"] if role == "server" else r["client"], role)
            val = r.get("%s_node_start_ms" % role)
            if val is not None:
                starts.setdefault(key, []).append(val)
    rows = []
    for role in ("server", "client"):
        go_vals = starts.get(("go", role), [])
        bl_vals = starts.get(("blood", role), [])
        v = winner(go_vals, bl_vals, False)
        verdicts.append(("node start to Running (%s)" % role, v))
        if go_vals:
            rows.append(["Go", role, fmt_stat(go_vals, 1), v])
        if bl_vals:
            rows.append(["Blood", role, fmt_stat(bl_vals, 1), v])
    lines.append(md_table(["Implementation", "Role", "Node start ms median [min..max]", "Go vs Blood"], rows))
    lines.append("")
    lines.append("## Verdict summary")
    lines.append("")
    counts = {}
    for _, v in verdicts:
        counts[v] = counts.get(v, 0) + 1
    lines.append("Go/Go vs Blood/Blood verdicts: " + ", ".join(
        "%s: %d" % (k, counts[k]) for k in ("Blood wins", "Go wins", "no clear difference", "n/a") if k in counts))
    lines.append("")
    for name, v in verdicts:
        lines.append("- %s: %s" % (name, v))
    lines.append("")
    return "\n".join(lines)


def pairings_in_order():
    return [tag for tag in ("go/go", "go/blood", "blood/go", "blood/blood")]


# ---------------------------------------------------------------------------
# Metadata and sanitizer
# ---------------------------------------------------------------------------

def git_info():
    try:
        commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True).stdout.strip()
        status = subprocess.run(["git", "-C", ROOT, "status", "--porcelain"],
                                capture_output=True, text=True, check=True).stdout.strip()
        return commit, bool(status)
    except Exception:
        return "unknown", None


def os_info():
    if sys.platform == "darwin":
        v = platform.mac_ver()[0] or platform.release()
        return "macOS %s (%s)" % (v, platform.machine())
    if sys.platform.startswith("linux"):
        name = ""
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        name = line.split("=", 1)[1].strip().strip('"')
                        break
        except OSError:
            pass
        base = name or platform.system()
        return "Linux %s %s (%s)" % (base, platform.release(), platform.machine())
    return "%s %s (%s)" % (platform.system(), platform.release(), platform.machine())


def cpu_model():
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            pass
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or "unknown"


def ram_gib():
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=10)
            return int(r.stdout.strip()) / (1024.0 ** 3)
        if sys.platform.startswith("linux"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        return int(line.split()[1]) * 1024.0 / (1024.0 ** 3)
    except Exception:
        pass
    return 0.0


def go_mod_version(mod):
    try:
        with open(os.path.join(BENCH_GO, "go.mod"), "r", encoding="utf-8") as f:
            for line in f:
                m = re.match(r"\s*([^\s]+)\s+(\S+)", line)
                if m and m.group(1) == mod:
                    return m.group(2)
    except OSError:
        pass
    return "unknown"


def command_display(argv):
    out = ["python3", "benchmark/run.py"]
    args = list(argv)
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--out":
            out.append("--out")
            if i + 1 < len(args):
                out.append("<dir>")
                i += 2
                continue
            i += 1
            continue
        if a.startswith("--out="):
            out.append("--out=<dir>")
            i += 1
            continue
        if a.startswith("/") or a.startswith("~") or a.startswith(os.path.expanduser("~")):
            out.append("<path>")
        else:
            out.append(a)
        i += 1
    return " ".join(shlex.quote(x) for x in out)


def load_str(avg):
    return " ".join("%.2f" % x for x in avg)


def check_safe_text(text, label):
    forbidden = []
    for v in (socket.gethostname(), platform.node(), getpass.getuser(), os.environ.get("USER", "")):
        if v and len(v) >= 3:
            forbidden.append(v)
    for p in (os.path.expanduser("~"), ROOT, HERE, tempfile.gettempdir()):
        if p and len(p) >= 4:
            forbidden.append(p)
    for s in forbidden:
        if s in text:
            raise BenchError("%s contains forbidden local identifier %r" % (label, s))
    for pat, what in [
        (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IPv4 address"),
        (r"fd7a:", "Tailscale IPv6 address"),
        (re.escape(FORBIDDEN_TAILNET), "tailnet name"),
        (r"tskey-auth-[A-Za-z0-9_-]+", "auth key"),
        (r"nodekey:", "node key"),
        (r"\bdisco(?:key)?:", "disco key"),
    ]:
        if re.search(pat, text):
            raise BenchError("%s contains forbidden %s" % (label, what))


def parse_size(v):
    m = re.fullmatch(r"(\d+)([KMG]?B?)?", v.strip(), re.IGNORECASE)
    if not m:
        raise BenchError("bad --size value %r (use bytes or KB/MB/GB)" % v)
    n = int(m.group(1))
    unit = (m.group(2) or "").upper()
    if unit in ("", "B"):
        return n
    if unit in ("K", "KB"):
        return n * 1_000
    if unit in ("M", "MB"):
        return n * 1_000_000
    if unit in ("G", "GB"):
        return n * 1_000_000_000
    raise BenchError("bad --size unit in %r" % v)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Benchmark Go tsnet/tailcat against Blood tsnet/tailcat.")
    parser.add_argument("--quick", action="store_true", help="small size and one counted run for a quick check")
    parser.add_argument("--runs", type=int, default=None, help="counted runs per pairing (default 5; 1 with --quick)")
    parser.add_argument("--size", default=None, help="payload bytes or KB/MB/GB (default 1GB; 50MB with --quick)")
    parser.add_argument("--only", action="append", default=[], help="substring filter for workloads (repeatable)")
    parser.add_argument("--out", default=HERE, help="output directory for RESULTS.md and results.json (default benchmark/)")
    args = parser.parse_args(argv)

    load_start = loadavg()
    try:
        blood_bin, go_version_full, blood_version = check_prereqs()
    except BenchError as e:
        print("prerequisite error: %s" % e, file=sys.stderr)
        return 2

    quick = bool(args.quick)
    runs = args.runs if args.runs is not None else (1 if quick else 5)
    if runs < 1:
        print("error: --runs must be at least 1", file=sys.stderr)
        return 2
    if not quick and runs < 5:
        warn("default baseline uses at least 5 counted runs; --runs=%d requested" % runs)
    try:
        size = parse_size(args.size) if args.size is not None else (50_000_000 if quick else 1_000_000_000)
    except BenchError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if size <= 0:
        print("error: --size must be positive", file=sys.stderr)
        return 2
    only = [x.lower() for x in args.only]

    def selected(label):
        if not only:
            return True
        low = label.lower()
        return any(o in low for o in only)

    scenarios = [("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down"),
                 ("direct", "latency"), ("relay", "latency")]
    tailcat_scenarios = [("direct", "up"), ("direct", "down"), ("relay", "up"), ("relay", "down")]
    any_tsnet = any(selected("tsnet/%s/%s" % (op, path)) for path, op in scenarios)
    any_tailcat = any(selected("tailcat/%s/%s" % (op, path)) for path, op in tailcat_scenarios)
    if not any_tsnet and not any_tailcat:
        print("error: --only matched no workloads", file=sys.stderr)
        return 2

    tmp = tempfile.mkdtemp(prefix="benchmark-")
    testnet = None
    derp = None
    tmp_home = os.path.join(tmp, "home")
    os.makedirs(tmp_home, exist_ok=True)
    state_base = os.path.join(tmp, "states")
    os.makedirs(state_base, exist_ok=True)
    raw = []
    out_dir = os.path.abspath(args.out)
    rc = 0
    try:
        bins = build_all(tmp, blood_bin)
        if any_tsnet:
            log("starting local testnet (control/DERP/STUN)...")
            testnet = TestNet(bins["testnet"], base_child_env(tmp_home))
            if high_load():
                warn("high load average %.2f before benchmark" % load1())
        if any_tailcat:
            log("starting local DERP/STUN helper...")
            derp = DerpHelper(bins["derphelper"], base_child_env(tmp_home))
        ts_env = base_child_env(tmp_home, testnet.ready["ca_pem_path"] if testnet else None)
        tail_env = base_child_env(tmp_home, derp.ready["ca_pem_path"] if derp else None)
        ctx = {
            "bins": bins, "testnet": testnet, "derp": derp,
            "ts_env": ts_env, "tail_env": tail_env,
            "tmp": tmp, "state_base": state_base,
            "selected": selected,
            "env": ts_env,
        }
        load_before = loadavg()
        pairings = PAIRINGS
        if any_tsnet:
            measure_tsnet(ctx, scenarios, pairings, runs, size, max(120, min(900, size // 1_000_000 * 2)), raw)
        if any_tailcat:
            measure_tailcat(ctx, tailcat_scenarios, pairings, runs, size, max(120, min(900, size // 1_000_000 * 2)), raw)
        load_after = loadavg()
        high = any((r.get("load1") or 0.0) > max(2.0, (os.cpu_count() or 1) * 0.5) for r in raw)
        commit, dirty = git_info()
        meta = {
            "command": command_display(argv),
            "date": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "git_commit": commit,
            "git_dirty": dirty,
            "blood_version": blood_version,
            "go_version": re.search(r"go\d+\.\d+\.\d+", go_version_full).group(0) if re.search(r"go\d+\.\d+\.\d+", go_version_full) else go_version_full,
            "tailscale_version": go_mod_version("tailscale.com"),
            "tailcat_version": go_mod_version("github.com/tailscale/tailcat"),
            "os": os_info(),
            "cpu_model": cpu_model(),
            "cpu_cores": os.cpu_count() or 1,
            "ram_gib": ram_gib(),
            "load_before": load_str(load_before),
            "load_after": load_str(load_after),
            "load_start": load_str(load_start),
            "size": size,
            "runs": runs,
            "quick": quick,
            "only": list(args.only),
            "high_load_warning": high,
        }
        md = build_markdown(meta, raw)
        js = json.dumps({"meta": meta, "raw": raw}, indent=2, sort_keys=True) + "\n"
        check_safe_text(md, "RESULTS.md")
        check_safe_text(js, "results.json")
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "RESULTS.md"), "w", encoding="utf-8") as f:
            f.write(md)
        with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
            f.write(js)
        log("wrote %s and %s" % (os.path.join(out_dir, "RESULTS.md"), os.path.join(out_dir, "results.json")))
        log("load average before: %s; after: %s" % (meta["load_before"], meta["load_after"]))
        return 0
    except KeyboardInterrupt:
        print("interrupted; cleaning up...", file=sys.stderr)
        rc = 130
    except BenchError as e:
        print("error: %s" % e, file=sys.stderr)
        rc = 1
    except Exception:
        traceback.print_exc()
        rc = 1
    finally:
        cleanup_procs()
        if testnet is not None:
            testnet.close()
        if derp is not None:
            derp.close()
        cleanup_procs()
        shutil.rmtree(tmp, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
