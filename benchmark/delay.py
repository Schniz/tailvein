#!/usr/bin/env python3
"""64-byte round-trip delay benchmark, imported by run.py. Standalone entry delegates to run.py."""
import json
import os
import shutil
import subprocess
import sys

CASES = [("idle", "direct"), ("loaded", "direct"), ("idle", "relay"), ("loaded", "relay")]
DELAY_RUNS = {"idle": 5, "loaded": 3}


def label(mode, path):
    return "delay/%s/%s" % (mode, path)


def run_case(bins, env, info, work, mode, path, pairing):
    import run
    server_kind, client_kind = pairing
    tag = "%s/%s" % (label(mode, path), run.PAIR_TAG[pairing])
    sdir, cdir = os.path.join(work, "s"), os.path.join(work, "c")
    os.makedirs(sdir, exist_ok=True); os.makedirs(cdir, exist_ok=True)
    e = env.copy()
    if path == "relay":
        e["TS_DEBUG_ALWAYS_USE_DERP"] = "1"
        e["TS_DEBUG_NEVER_DIRECT_UDP"] = "1"
    load = "1" if mode == "loaded" else "0"
    common = ["--control-url=" + info["control_url"], "--auth-key=" + run.AUTH_KEY,
              "--ca=" + info["ca"], "--port=18080", "--op=latency", "--load=" + load]
    srv = cli = None
    try:
        srv = subprocess.Popen([bins[server_kind], "serve", "--dir=" + sdir, "--hostname=bench-srv"] + common,
                               env=e, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, bufsize=1)
        ready_line = srv.stdout.readline()
        if not ready_line:
            raise run.BenchError("%s: server not ready: %s" % (tag, srv.stderr.read()[-500:]))
        ip = json.loads(ready_line.strip())["ip"]
        cli = subprocess.Popen([bins[client_kind], "client", "--dir=" + cdir, "--hostname=bench-cli",
                                "--target=" + ip] + common, env=e, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        cr = cli.stdout.readline()
        if not cr:
            raise run.BenchError("%s: client not ready: %s" % (tag, cli.stderr.read()[-500:]))
        relayed_before = run.derp_bytes(info)
        cli.stdin.write("g\n"); cli.stdin.flush()
        srv.wait(timeout=120)
        srv_out = srv.stdout.read(); srv_err = srv.stderr.read()
        cli.stdin.close()
        cli.wait(timeout=30)
        cli_out = cli.stdout.read(); cli_err = cli.stderr.read()
        if srv.returncode != 0:
            raise run.BenchError("%s: server exit %s: %s" % (tag, srv.returncode, srv_err[-500:]))
        if cli.returncode != 0:
            raise run.BenchError("%s: client exit %s: %s" % (tag, cli.returncode, cli_err[-500:]))
        lat = None; load_mbps = None; load_bytes = 0
        for line in cli_out.splitlines():
            try:
                o = json.loads(line.strip())
            except Exception:
                continue
            if o.get("event") == "result" and o.get("op") == "latency":
                lat = o
        for line in srv_out.splitlines():
            try:
                o = json.loads(line.strip())
            except Exception:
                continue
            if o.get("event") == "load":
                load_mbps = float(o["mbps"])
                load_bytes = int(o.get("bytes", 0))
        if lat is None:
            raise run.BenchError("%s: missing latency result" % tag)
        if mode == "loaded" and load_mbps is None:
            raise run.BenchError("%s: missing load result" % tag)
        relayed = max(0, run.derp_bytes(info) - relayed_before)
        payload = 2 * (200 + 5000) * 64 + load_bytes
        problem = run.relayed_problem(path, relayed, payload)
        if problem is not None:
            raise run.BenchError("%s: %s (via %r)" % (tag, problem, lat.get("via")))
        via = run.redact(lat.get("via")) if isinstance(lat.get("via"), str) else lat.get("via")
        return {"kind": "delay", "case": "%s/%s" % (mode, path), "path": path, "mode": mode,
                "pair": run.PAIR_TAG[pairing], "via": via, "relayed_bytes": relayed,
                "p50_us": float(lat["p50_us"]), "p99_us": float(lat["p99_us"]),
                "max_us": float(lat["max_us"]), "load_mbps": load_mbps}
    finally:
        run.stop_proc(cli); run.stop_proc(srv)
        shutil.rmtree(sdir, ignore_errors=True); shutil.rmtree(cdir, ignore_errors=True)


if __name__ == "__main__":
    import run
    sys.exit(run.main(["--only", "delay"] + sys.argv[1:]))
