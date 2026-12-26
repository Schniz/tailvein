# tsnet throughput benchmark

`benchmark/run.py` compares Go `tailscale.com/tsnet` and tailvein's Blood `tsnet` on TCP
throughput, up and down, direct and relay-only, for all four Go/Blood pairings. It builds release
binaries, starts the local control/DERP/STUN testnet from `interop/`, verifies every payload
byte-exact, and writes `benchmark/RESULTS.md` plus raw samples in `benchmark/results.json`.

Nothing here contacts the real Tailscale service or public relays.

## Requirements

- Python 3.9 or newer (standard library only).
- Go 1.27.5 or newer, with the pinned modules in the Go module cache (`benchmark/go/go.mod`).
  If a build says a module is missing, run `go mod download` in `benchmark/go` once.
- Blood 0.0.23 on `PATH`.

`run.py` checks these first and prints a clear message for each missing prerequisite.

## Run

```sh
python3 benchmark/run.py                                  # 256 MB payload, 5 counted runs
python3 benchmark/run.py --size 50MB --only tsnet/up/direct --out DIR
python3 benchmark/run.py --size 1GB                       # more data per transfer
```

Options:

- `--size N`: payload bytes, or decimal `KB`/`MB`/`GB` (default `256MB`).
- `--only TEXT`: keep workloads whose label contains `TEXT` (repeatable). Labels are
  `tsnet/up/direct`, `tsnet/down/direct`, `tsnet/up/relay`, `tsnet/down/relay`.
- `--out DIR`: output directory (default `benchmark/`).

The default output is generated. Never edit `RESULTS.md` by hand.

## Method

- One small Go program and one small Blood program share the same command line, protocol,
  64 KiB buffer size and one-JSON-object-per-line output. Either can be server or client.
- `direct` uses default path selection on the local testnet; `relay` sets
  `TS_DEBUG_ALWAYS_USE_DERP=1` and `TS_DEBUG_NEVER_DIRECT_UDP=1` on both processes.
- Throughput is measured at the receiver from the first to the last payload byte. Every chunk
  is compared byte-exact (`std.bytes.eq` in Blood, `bytes.Equal` in Go).
- Each workload has one warm-up per pairing (not counted), then 5 counted runs. Pairing order
  rotates each round. Both sides are built in release mode.
- Control clock: the client sends a done byte, the server waits for it before exiting, and the
  client waits for the runner to close its stdin after the server has exited. This guarantees
  both sides know the other is done without sleeping. See `benchmark/blood/main.blood`.
- MB/s is decimal (1,000,000 bytes). A winner is named only when Go/Go and Blood/Blood min..max
  ranges do not overlap; otherwise the verdict is "no clear difference".
- `RESULTS.md` and `results.json` contain no host name, user name, home path, IP or tailnet
  name; `run.py` rejects output that contains any of them.

## Limits

- The host is shared. Load averages before and after are in the header; each raw sample records
  `load1`. `run.py` warns when load is high. Repeat comparisons on a quiet host.
- The testnet and DERP run on loopback on one machine. This does not measure WAN latency, loss,
  public relays, round-trip latency, connection setup or node startup time. CPU seconds per GB
  are measured inside each program only during the transfer; memory idle is sampled by the
  runner with `ps` 2 s after the client connects, and peak RSS comes from `wait4` rusage.
  Binary size uses stripped release builds; both flags and any strip difference are in RESULTS.md.
- `direct` may start on DERP and upgrade on loopback; `relay` is DERP-only.
- `run.py` uses temporary directories for state and build output and removes them on exit or
  Ctrl-C. No output depends on `.tmp.dontcommit`.

## Delay benchmark

`python3 benchmark/delay.py` measures 64-byte round-trip latency: 200 warm-up exchanges, then
5,000 counted exchanges (p50, p99 and max in microseconds, nearest rank). Idle runs alone;
loaded runs a second connection client->server until the latency client finishes and reports its
MB/s. Options: `--only idle/direct` (or `loaded/relay`, etc.), `--pairs go/go,blood/blood`.

Default full run: 4 cases x 4 pairings x 5 counted runs = 80 runs. Measured here: idle/relay
10 runs = 68 s including build; loaded/direct 10 runs = about 300 s on this loaded host.
Estimated full run: about 23-30 minutes; loaded relay is the main uncertainty. If it exceeds
25 minutes, cut loaded counted runs from 5 to 3 (saves about 8-10 minutes), or reduce loaded
relay to go/go and blood/blood (saves about half of loaded relay time).
