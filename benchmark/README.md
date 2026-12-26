# tsnet and tailcat benchmark

`benchmark/run.py` compares Go tailscale.com's `tsnet` and `tailcat` with tailvein's Blood
`tsnet` and `tailcat`. It builds release binaries, starts local control/DERP/STUN servers from
`interop/`, runs all four Go/Blood pairings, verifies every payload byte-exact, and writes
`benchmark/RESULTS.md` plus raw samples in `benchmark/results.json`.

Nothing here contacts the real Tailscale service, public relays or the internet.

## Requirements

- Python 3.9 or newer (standard library only).
- Go 1.27.5 or newer. The Go module cache must contain the pinned modules; if a build reports
  a missing module, run `go mod download` in `benchmark/go` once.
- Blood 0.0.23 on `PATH`, or at `~/.blood/toolchains/v0.0.23/blood`. The workspace pin in
  `workspace.blood` is 0.0.23.

`run.py` checks these first and prints a clear message for each missing prerequisite.

## Run

```sh
python3 benchmark/run.py                 # default: 1 GB payload, 5 counted runs, all pairings
python3 benchmark/run.py --quick         # 50 MB payload, 1 counted run, all pairings
python3 benchmark/run.py --runs 7 --size 2GB --only tsnet/up/direct
python3 benchmark/run.py --out /some/dir # write RESULTS.md and results.json in another directory
```

Options:

- `--quick`: 50 MB payload and 1 counted run for a quick check. Do not use it for a baseline.
- `--runs N`: counted runs per pairing (default 5; 1 with `--quick`).
- `--size N`: payload size in bytes, or with `KB`, `MB`, `GB` suffixes (decimal; default
  `1GB`; 50 MB with `--quick`).
- `--only TEXT`: keep workloads whose label contains `TEXT` (repeatable). Labels are
  `tsnet/up/direct`, `tsnet/down/relay`, `tsnet/latency/direct`, `tailcat/up/direct`, and so on.
- `--out DIR`: output directory (default `benchmark/`). Default writes the committed
  `benchmark/RESULTS.md` and `benchmark/results.json`.

The default output is generated. Never edit `RESULTS.md` by hand.

## What is measured

Two small programs, `benchmark/go/main.go` and `benchmark/blood/main.blood`, have the same
command line, workload protocol, 64 KiB buffer size and JSON line output. Either can be the
server or the client, so each pairing is fair to inspect side by side.

- **Throughput up and down, direct and relay-only**: a 64 KiB-chunk byte stream between two
  tsnet nodes over a TCP connection. The receiver times from the first payload byte to the last
  payload byte. Each chunk is compared byte-exact (`std.bytes.eq` in Blood, `bytes.Equal` in
  Go); this check has the same cost on both sides. The default payload is 1,000,000,000 bytes
  (decimal 1 GB). `direct` is the default path selection on the local testnet; `relay` sets
  `TS_DEBUG_ALWAYS_USE_DERP=1` and `TS_DEBUG_NEVER_DIRECT_UDP=1` on both processes.
- **Round-trip latency**: 500 sequential 1024-byte message frames after 20 warm-up frames on
  one connection. p50 and p99 use nearest-rank percentiles over the 500 round trips.
- **Connection setup**: client `Dial` time for the latency connection. Node start is excluded
  and reported separately.
- **Node start to Running**: each process times from starting its tsnet node until `Up` returns
  Running. The table aggregates the server and client roles by implementation across all
  counted tsnet runs.
- **CPU seconds per GB and peak RSS**: measured externally with `wait4` rusage for the server
  and client processes. CPU is divided by decimal GB of payload; RSS is peak resident set.
  Process startup and shutdown are included; at the default 1 GB payload they are a small
  fraction. Helper servers (local testnet/DERP) are shared infrastructure and are not included.
- **tailcat CLI 1 GB pipe**: the Go and Blood `tailcat` binaries, all four pairings, direct
  and relay-only, up and down. Up writes client stdin and reads the one-shot server stdout; down
  serves a local target stream and reads client stdout. The receiver in `run.py` reads the pipe
  endpoint, timestamps first to last byte and verifies the pattern; the same Python read path is
  used for all pairings. Go tailcat is pinned by the module version in `benchmark/go/go.mod`.

## Method

- Each workload has one warm-up per pairing (not counted), then counted runs.
- The pairing order is rotated every round (`go/go`, `go/blood`, `blood/go`, `blood/blood`), so
  load drift does not always hit the same pair.
- Both sides are built in release mode: Blood `--release`; Go `-trimpath -ldflags="-s -w"`.
- MB/s uses decimal megabytes. A winner is named only when the min..max ranges of Go/Go and
  Blood/Blood do not overlap; otherwise the verdict is "no clear difference".
- `RESULTS.md` and `results.json` contain no host name, user name, home path, IP or tailnet
  name; `run.py` rejects output that contains any of them.

## Known limits

- The host is shared. Load averages before, after and at start are in the header; each raw
  sample records `load1`. `run.py` prints a warning when load is high. Repeat a comparison on a
  quiet host if the load changed much.
- The local testnet and DERP relay run on loopback on one machine. This measures the user-space
  stacks and local relay path, not WAN latency, loss or public relay capacity.
- The `direct` case is default path selection on loopback; it may start on DERP and upgrade.
  The `relay` case forces DERP-only.
- CPU and RSS include process startup and teardown. CPU seconds per GB includes both sides'
  cryptography, copies, syscalls, engine loop and relay threads, not only the network path.
- The tailcat down case stops the long-lived server after each transfer, so its server RSS is
  measured at that point.
- Default runs take tens of minutes at 1 GB and 5 counted runs on a loaded machine. `--quick`
  is for smoke tests only.
- macOS arm64 and Linux paths are supported. The Linux path requires a Linux Go toolchain,
  Linux Blood 0.0.23 and the same module cache; see the benchmark notes in the final report for
  what was actually exercised on Linux.
