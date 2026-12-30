# tsnet benchmark

`benchmark/run.py` compares Go `tailscale.com/tsnet` and tailvein's Blood `tsnet` on one machine:
TCP throughput (up/down, direct/relay-only), resources (binary size, CPU s/GB, idle/peak memory)
and 64-byte round-trip delay (idle/loaded, direct/relay-only), for all four Go/Blood pairings.
It builds release binaries once, starts the local control/DERP/STUN testnet from `interop/`,
verifies every payload byte-exact, and writes `benchmark/RESULTS.md` plus `benchmark/results.json`.
`RESULTS.md` starts with a 12-line summary of Go/Go vs Blood/Blood winners. Nothing contacts the
real Tailscale service or public relays.

## Requirements

- Python 3.9 or newer (standard library only).
- Go 1.27.5 or newer, with the pinned modules in the Go module cache (`benchmark/go/go.mod` and
  `interop/go.mod`). If a build says a module is missing, run `go mod download` in `benchmark/go`
  and in `interop/` once.
- Blood 0.0.28 on `PATH`, with the workspace packages fetched (`blood pkg fetch` once).
- On Linux: Clang 16 or newer and `lld` (`sudo apt install clang lld`), needed by Blood to
  build and test.

## Run

```sh
python3 benchmark/run.py                                  # 256 MB payload, all workloads
python3 benchmark/run.py --size 50MB --only tsnet/up/direct --only delay/idle/direct --out DIR
python3 benchmark/run.py --size 1GB
python3 benchmark/run.py --history "short note"           # append one history.csv row
```

Options:

- `--size N`: payload bytes, or decimal `KB`/`MB`/`GB` (default `256MB`). Used by throughput and history.
- `--only TEXT`: keep workloads whose label contains `TEXT`; repeat the option to select several.
  Labels: `tsnet/up/direct`, `tsnet/down/direct`, `tsnet/up/relay`, `tsnet/down/relay`,
  `delay/idle/direct`, `delay/loaded/direct`, `delay/idle/relay`, `delay/loaded/relay`.
  Throughput and delay labels can be mixed in one run.
- `--out DIR`: output directory (default `benchmark/`).
- `--history NOTE`: run only the direct cases needed for a history row (Blood/Blood direct up/down,
  Go/Blood pairs direct up, CPU s/GB and idle RSS from Blood/Blood direct up, idle delay from
  Blood/Blood direct) and append one row to `benchmark/history.csv`. It refuses to append when the
  git tree is dirty. Columns: `date,commit,note,blood_bl_up_mbps,blood_bl_down_mbps,go_blood_up_mbps,
  blood_go_up_mbps,sender_cpu_s_per_gb,receiver_cpu_s_per_gb,idle_rss_mib,idle_p50_us,idle_p99_us`.
  Run it before and after a speed change on the same machine; do not merge if Blood/Blood is worse
  with non-overlapping ranges.

`python3 benchmark/delay.py` is a thin entry point that delegates to `run.py --only delay ...`.

`python3 benchmark/run.py` updates the root README table automatically after a successful full
run. Commit the table and generated results together. Filtered and failed runs write partial
results to `.tmp.dontcommit/benchmark-partial/` by default. Runs with a separate `--out` directory
and `--history` runs leave the table alone.

After importing `benchmark/results.json` from another machine, run `python3 benchmark/readme.py`.
Use `python3 benchmark/readme.py --check` to detect drift without running benchmarks.

## UDP GSO/GRO offload (Linux, opt-in)

Plain `tsnet` keeps UDP offload disabled and does not link the adapter FFI. Linux programs can
provide the `pkg/udpoffload` layer and call `tsnet.Server.start_with_udp_offload`, then select
the mode with `TS_EXPERIMENTAL_UDP_OFFLOAD` (`gso`, `gro`, `both`, or unset/`off`).
The benchmark binary uses this seam. Example:

```sh
TS_EXPERIMENTAL_UDP_OFFLOAD=both python3 benchmark/run.py \
  --size 256MB --only tsnet/up/direct --out DIR
```

Leave the variable unset for the default off path. Go benchmark binaries ignore it.

Release opt-in check at commit `5e32ba7` (256 MB direct, 5 counted runs each, same VM):

```sh
python3 benchmark/run.py --history "linux-udp-offload off"
TS_EXPERIMENTAL_UDP_OFFLOAD=both python3 benchmark/run.py --history "linux-udp-offload both"
```

- Blood/Blood direct up: 269.9 -> 527.1 MB/s median; direct down: 272.1 -> 526.9 MB/s.
- Cross pairs (up): Go/Blood 229.2 -> 572.1 MB/s; Blood/Go 283.1 -> 357.6 MB/s.
- CPU s/GB (up): sender 3.835 -> 1.777, receiver 3.798 -> 1.979.
- Go/Go control (`PAIRINGS=[("go","go")]`, 256 MB direct up/down, 5 counted): up 816.1 MB/s, down 839.7 MB/s.
- Default off ranges overlap the published `32ee90b` baseline rows; every transfer was byte-exact with direct DERP checks passing.

## Method

- One Go program and one Blood program share the same CLI, protocol, 64 KiB buffer size and
  one-JSON-object-per-line output. Either can be server or client.
- Throughput: one warm-up per pairing (not counted), then 5 counted runs, pairing order rotated.
  `direct` uses default path selection; `relay` sets `TS_DEBUG_ALWAYS_USE_DERP=1` and
  `TS_DEBUG_NEVER_DIRECT_UDP=1` on both processes. Measured at the receiver from first to last
  payload byte; MB/s is decimal (1,000,000 bytes).
- Resources: CPU seconds per GB come from each program's process CPU during the transfer; idle RSS
  is sampled with `ps` 2 s after the client connects; peak RSS comes from `wait4`; binary size uses
  stripped release builds.
- Delay: 200 warm-up + 5,000 counted 64-byte round trips, p50/p99/max in microseconds (nearest
  rank). Idle cases run 5 counted runs; loaded cases run 3 counted runs with a second connection
  sending client->server and report load MB/s. The latency client waits for a start byte.
- A winner is named only when Go/Go and Blood/Blood min..max ranges do not overlap; otherwise
  "no clear difference". Every run prints one progress line `[n/total] ... (elapsed ...s)`.
- A failed run names its case, keeps all other results, writes partial outputs and exits 1.
- `RESULTS.md`, `results.json` and `history.csv` are checked to contain no host name, user name,
  home path, IP, auth key, node key or tailnet name; delay output is included in the check.

## Limits

- The host is shared. Load averages before and after are in the summary; each raw sample records
  `load1` and high load triggers a warning. Repeat comparisons on a quiet host.
- The testnet and DERP run on loopback on one machine. This does not measure WAN latency, loss,
  public relays, connection setup or node startup time.
- Full default run: 4 throughput workloads x 4 pairings x (1 warm-up + 5) = 96 runs, plus
  64 delay runs = 160 runs; expect roughly 20-30 minutes on a loaded host. `--only` selects a subset.
- `run.py` uses temporary directories for state and build output and removes them on exit or
  Ctrl-C. No output depends on `.tmp.dontcommit`.
