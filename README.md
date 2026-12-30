# tailvein

A Blood port of Tailscale's `tsnet` library and `tailcat` CLI. The protocol packages are
SANS-I/O state machines; `tsnet` is the only package that owns sockets, threads and clocks.

> **This is a fun adventure. YMMV.** Tailscale is battle-tested and built by cryptography
> experts; this port is neither. If you need something to rely on, use
> [the real thing](https://github.com/tailscale/tailscale). This project is not affiliated
> with or endorsed by Tailscale.
>
> **Warning:** Blood's cryptography and TLS/HTTP stack are unaudited. This port is not for
> production.

`Conn.write` returning success means the bytes are queued, not acknowledged by the peer; before exiting or closing the server, wait for the peer or call `Server.drain_tcp`.

The workspace pins Blood **0.0.28** in `workspace.blood`; commands in this folder select
`~/.blood/toolchains/v0.0.28` automatically. Check with `blood --version`.

## Benchmarks

<!-- benchmark:start -->
Local `tsnet` on AMD Ryzen 7 7735HS with Radeon Graphics (8 cores), Linux · `268b5e3`

| Metric | Blood | Go | BLOOD🩸 IMPACT |
|:---|---:|---:|---:|
| Binary size | 3.80 MiB | 22.00 MiB | **82.7%** less |
| CPU time | 3.32 s/GB | 5.15 s/GB | **35.6%** less |
| Idle memory | 11.9 MiB | 81.5 MiB | **85.3%** less |
| Peak memory | 38.4 MiB | 97.9 MiB | **60.8%** less |
| Direct upload | 929.8 MB/s | 803.2 MB/s | **1.16×** throughput |
| Direct download | 922.6 MB/s | 825.0 MB/s | **1.12×** throughput |
| DERP upload | 176.1 MB/s | 95.9 MB/s | **1.84×** throughput |
| DERP download | 175.4 MB/s | 90.6 MB/s | **1.94×** throughput |
| Idle RTT (p50) | 99.7 µs | 110.6 µs | **9.8%** less |
| Loaded RTT (p50) | 460.6 µs | 461.0 µs | No clear difference |

Both endpoints use the same implementation. Throughput is the median of 5 runs
per direction (256 MB each). CPU and memory cover both endpoints during
the direct upload benchmark. Overlapping ranges mean no clear difference.
<!-- benchmark:end -->

[Full results and ranges](benchmark/RESULTS.md) · [Raw data](benchmark/results.json) · [Run the benchmark](benchmark/README.md)

## What works

- **`tsnet`**: the Go-style public API — `Server.start` / `start_static`, `Server.listen`,
  `Server.listen_ssh`, `Server.listen_packet`, `Server.listen_any`, `Server.dial`,
  `Listener.accept`, `Conn` read / write / half-close, `SSHListener.accept`, `SSHSession`
  read / write / exit / close, `Server.up` / `status` / `tailscale_ips` / `cert_domains` /
  `whois` / `ping`, graceful shutdown, interactive login, persistent node keys, the
  control-free static netmap seam used by tailcat, and `Server.listen_tls` over TLS 1.3 with
  ACME DNS-01 certificates (obtain, persist under `<dir>/certs`, and renew). `ListenSSH` accepts
  none auth gated by the netmap `SSHPolicy` and fails closed; it persists an OpenSSH ed25519
  host key (`ssh/ssh_host_ed25519_key`, mode 0600) in the state directory, advertises it in
  `Hostinfo.SSH_HostKeys`, and handshakes on a bounded worker pool with a per-peer pending cap
  so stalled peers do not block other peers.
  It advertises capability version 152 with ML-KEM-768 hybrid post-quantum WireGuard
  handshakes (falling back to classic WireGuard per peer), verifies and syncs Tailnet Lock (TKA)
  authority updates and rejects unsigned peers when lock is enabled, and has a Geneve/VNI peer
  relay client (allocation, bind handshake, Geneve send/receive and direct > peer relay > DERP
  path selection) with authorization checks for relay targets and relay users. The peer relay
  server state machine is in `pkg/udprelay` for tests and golden vectors; `tsnet` does not link
  or run a relay server, matching Go `tsnet`.
- **`cmd/tailcat`**: `serve` (one-shot stdout, port sets, ranges, host:port and Unix-socket
  targets, catch-all Unix socket, proxy targets, `--allow`, `--psk`, `--log` and the idle-client
  sweep), `forward`, `ping` (`--until-direct`), `parse`, `resolve`, `genkey`, `printpub`,
  `version` and `help`. DERP-only paths honour `TS_DEBUG_ALWAYS_USE_DERP` and
  `TS_DEBUG_NEVER_DIRECT_UDP`. `serve` caps concurrent relayed connections at 1024 (override
  with `TAILCAT_MAX_CONNECTIONS`).
- **Libraries**: `pkg/tailcat` (address wire format, keys, DERP map, Meow handshake), plus the
  protocol and transport packages under `pkg/` (`nacl`, `tskey`, `tailcfg`, `disco`, `stun`,
  `derp`, `wg`, `ipstack`, `pktfilter`, `netcheck`, `control`, `magicsock`, `acme`, `ssh`).

## Unsupported

- **`tsnet`**: Funnel, OAuth / workload identity federation, DERP hash pins, and running a
  peer relay server. `ListenSSH` runs session channels only: no OS
  user switching, PTY spawning, port forwarding, session recording, check mode
  (`holdAndDelegate`), or non-ed25519 host key types.
- **`tailcat`**: SSH, file copy/listing/receive, `exec`, exit-node, SOCKS5, web/browse, QR
  codes, `--hybrid`, and DNS TXT address lookup.

Unsupported tailcat features fail with `tailcat: not supported: <feature>`.

## Build and test

```sh
blood check                 # type-check the whole workspace
blood lint                  # must report zero findings
blood test                  # unit and integration tests
blood build interop/live -o .tmp.dontcommit/live
blood build cmd/tailcat -o .tmp.dontcommit/tailcat
```

To cross-build `cmd/tailcat` for Linux from macOS:

```sh
BLOOD_MUSL_SYSROOT=<sysroot> blood build cmd/tailcat --release --target x86_64-unknown-linux-musl -o <out>
```

The sysroot needs the Debian `musl-dev` files plus `crtbeginT.o`, `crtend.o`, `libgcc.a` and
`libgcc_eh.a` (from `libgcc-12-dev`) copied into `usr/lib/x86_64-linux-musl`. This was the
working recipe.

Put temporary output under `.tmp.dontcommit/` (ignored by git). Do not write it in the root.

## Examples

**tsnet** — `interop/live/main.blood` is a small driver over the public `tsnet` API. Start the
local Go testnet from `interop/` (`go run ./cmd/testnet`), then run the built driver with the
control URL, CA path, state dir and auth key it prints:

```sh
blood build interop/live -o .tmp.dontcommit/live
.tmp.dontcommit/live <control_url> <ca_pem_path> <state_dir> <auth_key> serve 0
```

See `interop/README.md` for the full driver protocol and the Go peers it can dial.

**hello** — `examples/hello` is a small tsnet HTTP server. It listens on `:80` and answers
`hello <peer name>\n` using `whois` for the remote peer's tailnet address:

```sh
blood build examples/hello -o .tmp.dontcommit/hello
.tmp.dontcommit/hello [STATE_DIR] [HOSTNAME]
```

**tailcat** — with a local DERP/STUN/map helper from `interop/` (`go run ./cmd/derphelper`
prints `derpmap_url`, `ca_pem_path` and `derp_port`):

```sh
B=.tmp.dontcommit/tailcat
$B genkey --key=my-server --region=1 --force
SSL_CERT_FILE=<ca_pem_path> $B serve --key=my-server --derpmap-url=<derpmap_url> \
    --full-address 8080:127.0.0.1:8080 &
# Use the tc... address printed on stderr:
SSL_CERT_FILE=<ca_pem_path> $B --derpmap-url=<derpmap_url> <tc-addr> 8080
```

`interop/tailcat_checks.py` sets this whole local setup up for you.

## Checks

```sh
blood check && blood lint && blood test
python3 interop/live_checks.py       # tsnet vs Go testnet (local control/DERP/STUN)
python3 interop/tailcat_checks.py    # tailcat Go/Blood in all four combinations
```

Both interop suites build the Go helper binaries from the local module cache and start local
servers only. Automatic tests do not contact the Tailscale service or public relays.
`interop/live_checks.py` and `interop/tailcat_checks.py` serialize Blood builds with a file
lock so they can run in the same checkout.

On 2026-12-25, `tsnet` was tested by hand against the real Tailscale service: interactive
login, MagicDNS, TCP, UDP and ping from a macOS peer, `whois`, an HTTP server reached from a
phone on a mobile network, and ephemeral node removal after close. `tsnet` dialling out from
Blood was not tested on the real service.

Also on 2026-12-25, `tailcat` was tested by hand between a macOS arm64 host and a Linux
x86_64 host on the same LAN: direct paths and paths forced through public DERP relays (New
York and Tokyo), with Go/Blood in both roles and Blood/Blood, using a 20 MB echo with a
byte-exact compare. `tailcat` was not tested between hosts behind two different NATs, nor on
networks that block UDP (it has no HTTPS latency fallback, so region selection is random
there). The login HTTP 410 recovery was tested on local servers only.

## Layout

- `workspace.blood`: workspace members, compiler pin and grants.
- `tsnet/`: public `tsnet` API, engine, static control-free seam and data plane.
- `pkg/`: SANS-I/O protocol and transport packages.
- `cmd/tailcat/`: tailcat CLI, relay modules and tests.
- `examples/hello/`: tsnet HTTP hello example.
- `interop/`: Go harness and local servers for live checks.
- `docs/architecture.md`: package design rules.
- `AGENTS.md`: compiler pin, design rules and merge gate.

## License

BSD-3-Clause. See `LICENSE`. Ported files name their upstream path in a
`// Ported from <upstream path>` header. `pkg/nacl/LICENSE` covers the code ported from
`golang.org/x/crypto`, and `pkg/wg/LICENSE` (MIT) covers the WireGuard port.
