#!/usr/bin/env python3
"""Round-trip delay benchmark: 64-byte ping-pong, idle and loaded, direct and relay."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

import run

CASES = [("idle", "direct"), ("loaded", "direct"), ("idle", "relay"), ("loaded", "relay")]
def run_case(bins, env, info, work, mode, path, pairing):
    server_kind, client_kind = pairing
    tag = "%s/%s/%s" % (mode, path, run.PAIR_TAG[pairing])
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
            raise RuntimeError("%s: server not ready: %s" % (tag, srv.stderr.read()[-500:]))
        ip = json.loads(ready_line.strip())["ip"]
        cli = subprocess.Popen([bins[client_kind], "client", "--dir=" + cdir, "--hostname=bench-cli",
                                "--target=" + ip] + common, env=e, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        cr = cli.stdout.readline()
        if not cr:
            raise RuntimeError("%s: client not ready: %s" % (tag, cli.stderr.read()[-500:]))
        cli.stdin.write("g\n"); cli.stdin.flush()
        srv.wait(timeout=120)
        srv_out = srv.stdout.read(); srv_err = srv.stderr.read()
        cli.stdin.close()
        cli.wait(timeout=30)
        cli_out = cli.stdout.read(); cli_err = cli.stderr.read()
        if srv.returncode != 0:
            raise RuntimeError("%s: server exit %s: %s" % (tag, srv.returncode, srv_err[-500:]))
        if cli.returncode != 0:
            raise RuntimeError("%s: client exit %s: %s" % (tag, cli.returncode, cli_err[-500:]))
        lat = None; load_mbps = None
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
        if lat is None:
            raise RuntimeError("%s: missing latency result" % tag)
        if mode == "loaded" and load_mbps is None:
            raise RuntimeError("%s: missing load result" % tag)
        return {"case": "%s/%s" % (mode, path), "pair": run.PAIR_TAG[pairing],
                "p50_us": float(lat["p50_us"]), "p99_us": float(lat["p99_us"]),
                "max_us": float(lat["max_us"]), "load_mbps": load_mbps}
    finally:
        run.stop_proc(cli); run.stop_proc(srv)
        shutil.rmtree(sdir, ignore_errors=True); shutil.rmtree(cdir, ignore_errors=True)
def table(records):
    groups = {}
    for r in records:
        groups.setdefault((r["case"], r["pair"]), []).append(r)
    lines = ["| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |",
             "|---|---|---|---|---|---|"]
    for mode, path in CASES:
        case = "%s/%s" % (mode, path)
        go = groups.get((case, "go/go"), []); bl = groups.get((case, "blood/blood"), [])
        v50 = run.winner([r["p50_us"] for r in go], [r["p50_us"] for r in bl], False)
        v99 = run.winner([r["p99_us"] for r in go], [r["p99_us"] for r in bl], False)
        vl = run.winner([r["load_mbps"] for r in go if r["load_mbps"] is not None],
                        [r["load_mbps"] for r in bl if r["load_mbps"] is not None], True) if mode == "loaded" else "n/a"
        verdict = "p50: %s; p99: %s" % (v50, v99) + ("; load: %s" % vl if mode == "loaded" else "")
        for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
            recs = groups.get((case, tag), [])
            if not recs:
                continue
            load_vals = [r["load_mbps"] for r in recs if r["load_mbps"] is not None]
            load_txt = run.fmt(load_vals, 1) if mode == "loaded" else "-"
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                case, tag, run.fmt([r["p50_us"] for r in recs], 1),
                run.fmt([r["p99_us"] for r in recs], 1), load_txt, verdict))
    return "\n".join(lines)
def main():
    ap = argparse.ArgumentParser(description="64-byte tsnet round-trip delay benchmark.")
    ap.add_argument("--only", action="append", default=[], help="case filter, e.g. idle/direct or loaded/relay")
    ap.add_argument("--pairs", default="", help="comma-separated pair tags, e.g. go/go,blood/blood")
    args = ap.parse_args()
    cases = [(m, p) for m, p in CASES if not args.only or any(w in ("%s/%s" % (m, p)).lower() for w in [x.lower() for x in args.only])]
    pairs = [tuple(x.split("/")) for x in args.pairs.split(",") if x.strip()] or run.PAIRINGS
    try:
        blood, _, _ = run.check_prereqs()
    except run.BenchError as e:
        print("prerequisite error: %s" % e, file=sys.stderr); return 2
    tmp = tempfile.mkdtemp(prefix="tailvein-delay-")
    home = os.path.join(tmp, "home"); os.makedirs(home, exist_ok=True)
    work = os.path.join(tmp, "work"); os.makedirs(work, exist_ok=True)
    testnet = None
    try:
        bins, testnet_bin, _ = run.build_all(tmp, blood)
        env = run.base_env(home)
        testnet = subprocess.Popen([testnet_bin, "--require-auth-key=" + run.AUTH_KEY], cwd=run.INTEROP,
                                   env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, bufsize=1)
        while True:
            line = testnet.stdout.readline()
            if not line:
                raise RuntimeError("testnet not ready")
            try:
                o = json.loads(line.strip())
            except Exception:
                continue
            if o.get("event") == "ready":
                info = {"control_url": o["control_url"], "ca": o["ca_pem_path"]}; break
        env["SSL_CERT_FILE"] = info["ca"]
        records = []
        for mode, path in cases:
            runs = 3 if mode == "loaded" else 5
            for rnd in range(runs):
                shift = rnd % len(pairs)
                for pairing in pairs[shift:] + pairs[:shift]:
                    rec = run_case(bins, env, info, work, mode, path, pairing)
                    rec["run"] = rnd; records.append(rec)
        print(table(records))
        return 0
    except Exception as e:
        print("error: %s" % e, file=sys.stderr); return 1
    finally:
        run.stop_proc(testnet)
        shutil.rmtree(tmp, ignore_errors=True)
if __name__ == "__main__":
    sys.exit(main())
