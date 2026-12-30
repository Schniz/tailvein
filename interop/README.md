# interop harness

Go tools for interoperability tests of the Blood `tsnet` port.

This module uses the published `tailscale.com` module pinned to commit
`b3c6c8175794` and the published `github.com/tailscale/tailcat` module pinned
to `v0.0.0-20261225025342-99a157626aa2`. It does not use the temporary
reference checkout.

Nothing here contacts `tailscale.com` or the internet at runtime. `testnet`
sets `TS_NO_LOGS_NO_SUPPORT` before it starts any Tailscale package. The STUN,
DERP and control servers bind only to `127.0.0.1`. `tsnet` also opens local
wildcard UDP sockets and a peer API listener. A check with `lsof -nP -a -p
PID -i` during a run shows only loopback connections and local sockets.

## Requirements

- Go 1.27.5 (the pinned Tailscale module needs it; Go downloads the toolchain
  if needed)

Run all commands from the `interop/` directory.

## testnet

```sh
go run ./cmd/testnet [--require-auth-key=KEY] [--verbose] [--derp-http]
```

Flags:

- `--require-auth-key=KEY`: control accepts only this auth key. `go-peer`
  uses it too.
- `--verbose`: write diagnostics to stderr.
- `--derp-http`: serve DERP over plain HTTP. The default serves DERP over TLS
  with a local CA. The CA is reported in `ca_pem_path`. The DERP map node
  always has `InsecureForTests: true`, as in Tailscale's test harness.

`testnet` starts:

- a STUN server on `127.0.0.1` (UDP)
- a DERP server on `127.0.0.1` (TLS 1.3 or plain HTTP)
- a `testcontrol.Server` control server on `127.0.0.1` (plain HTTP)
- a local ACME v2 test CA on `127.0.0.1` (HTTPS, `tailscale.com/tstest/acmetest`) that validates
  dns-01 challenges against the TXT records from testcontrol's `/machine/set-dns` hook
- one real Go `tsnet.Server` peer named `go-peer` in a temp state directory

`go-peer` listens on:

| Port | Proto | Behavior |
|------|-------|----------|
| 7 | TCP | echo until EOF |
| 7 | UDP (IPv4 and IPv6 tailnet IP) | echo one datagram |
| 80 | TCP | HTTP `GET` returns `hello from go-peer` (status 200) |
| 9 | TCP | sink/source: read 4-byte big-endian `N`; send `N` bytes of `byte((i*131+17) & 0xff)`; send 32-byte SHA-256 of those bytes; close |

### Ready line

When ready, `testnet` prints one JSON line to stdout:

```json
{"event":"ready","control_url":"http://127.0.0.1:60182","derp_region_id":1,"derp_node_name":"t1","derp_url":"https://127.0.0.1:60180/derp","derp_scheme":"https","derp_port":60180,"stun_port":63131,"stun_test_ip":"127.0.0.1","derp_node_insecure_for_tests":true,"ca_pem_path":"/tmp/tsnet-testnet-.../ca.pem","go_peer_hostname":"go-peer","go_peer_ipv4":"100.64.0.1","go_peer_ipv6":"fd7a:115c:a1e0:ab12:4843:cd96:6240:1","go_peer_node_key":"nodekey:...","go_peer_machine_key":"mkey:...","derp_server_key":"nodekey:...","no_logs_no_support":true}
```

`ca_pem_path` is the CA for DERP TLS and the local ACME HTTPS server; the certificate is
valid for `127.0.0.1` (IP SAN and DNS SAN) and `localhost`. `acme_directory_url` and
`acme_root_pem_path` point at the local ACME test CA and the PEM root that signs its issued
certificates (set `TS_DEBUG_ACME_DIRECTORY_URL` in the Blood node to use it).

### Commands

Read one command per line from stdin. Each command prints one JSON line.
All answers have `"ok": bool` and, on failure, `"error": string`.

Bytes in commands: the payload is the literal rest of the line. To pass
binary bytes, write `hex:<hex bytes>` as the payload.

| Command | Action | Answer fields |
|---------|--------|---------------|
| `dial <ip> <port> <payload>` | `go-peer` dials TCP, writes payload, half-closes, reads until EOF | `reply`, `reply_hex`, `reply_len` |
| `udp <ip> <port> <payload>` | `go-peer` sends one UDP datagram and reads one reply | `reply`, `reply_hex`, `reply_len` |
| `http <ip> <port>` | `go-peer` does `GET http://<ip>:<port>/` | `status_code`, `body`, `body_hex`, `body_len` |
| `tls-dial <ip> <port> <sni> <root_pem> <payload>` | `go-peer` dials TCP, does a TLS 1.3 handshake with the given root and SNI, writes payload, half-closes, reads until EOF | `reply`, `reply_hex`, `reply_len`, `version`, `serial`, `not_after`, `server_name`, `alpn` |
| `ping <ip>` | disco ping and TSMP ping from `go-peer` | `ip`, `disco`, `tsmp` |
| `nodes` | all nodes known to control | `nodes`: array of `id`, `stable_id`, `name`, `hostname`, `addresses`, `allowed_ips`, `node_key`, `machine_key`, `disco_key`, `user`, `online`, `machine_authorized`, `ssh_host_keys` |
| `status` | `go-peer` status | `backend_state`, `health`, `self`, `peers`; each peer has `public_key`, `hostname`, `dns_name`, `tailscale_ips`, `cur_addr`, `relay`, `addrs`, `online`, `active`, `last_handshake`, `rx_bytes`, `tx_bytes`, `in_network_map`, `in_magic_sock`, `in_engine` |
| `block-udp on\|off` | set `TS_DEBUG_ALWAYS_USE_DERP` and `TS_DEBUG_NEVER_DIRECT_UDP`, then rebind magicsock | `block_udp` |
| `ssh <ip> <port> <user> <command>` | `go-peer` dials the Blood node with the Go `golang.org/x/crypto/ssh` client (none auth) and runs `command` | `output`, `output_hex`, `output_len`, `output_sha256`, `exit_status`, `stage` |
| `ssh-policy allow-any\|deny\|check\|expired\|empty` | publish an SSH policy to every node through testcontrol | `mode` |
| `ssh-stall <ip> <port> <seconds>` | `go-peer` opens a TCP connection to the SSH port, sends no bytes, and holds it open for `seconds` | `seconds` |
| `ssh-key-parse <path>` | parse a private key file with Go `golang.org/x/crypto/ssh` | `key`, `type`, `lines` |
| `quit` | close and exit cleanly | `ok` |

Each `ping` entry (`disco`, `tsmp`) has: `type`, `ok`, `error`, `ip`,
`node_ip`, `node_name`, `latency_seconds`, `endpoint`, `derp_region_id`,
`derp_region_code`, `peer_api_port`.

`block-udp on` makes new peer paths use DERP only. It rebinds magicsock and
resets endpoint states. Use it before a Blood node connects to assert the
DERP path. `status` then shows `relay: "test"` and an empty `cur_addr`.

`testnet` exits cleanly on stdin EOF and on SIGTERM/SIGINT. It removes its
temp directories.

## tailcat interop checks

`tailcat_checks.py` runs the Go `tailcat` CLI and the Blood `cmd/tailcat`
binary against each other over a local DERP relay.

```sh
python3 interop/tailcat_checks.py --server go --client go
python3 interop/tailcat_checks.py --server go --client blood
python3 interop/tailcat_checks.py --server blood --client blood --only ping
python3 interop/tailcat_checks.py --list
```

Flags:

- `--server go|blood`, `--client go|blood`: kinds to test, repeatable. The
  default runs all four combinations.
- `--only CHECK`: run only checks whose name contains `CHECK`; repeatable.
  `--list` prints the check names.
- `--timeout SECONDS`: timeout per check (default 240).
- `--keep-tmp`: keep the temporary directory.

Each check prints `PASS` or `FAIL`. A failure prints the stderr and stdout tail
of every process started for that check. The script stops all child processes
before it exits and exits non-zero if any check fails.

Builds:

- Go `tailcat`: `github.com/tailscale/tailcat/cmd/tailcat` at the version
  pinned by the `tool` line in `go.mod`, built with `GOPROXY=off` (Go module
  cache only). If the cache is cold, run `go mod download` in `interop/` once.
- Blood `tailcat`: `blood build cmd/tailcat -o ...` from the workspace root
  with the 0.0.28 toolchain.
- `cmd/derphelper`: local DERP relay + TLS CA + DERP-map HTTP server on
  `127.0.0.1`, plus a STUN server unless `--no-stun` is set. It prints one
  JSON ready line (`event`, `derpmap_url`, `ca_pem_path`, `derp_port`,
  `stun_port`, `no_stun`, `region_id`, `derp_url`, `state_dir`). With
  `--no-stun`, `stun_port` is 0 and the DERP map node has no `STUNPort`.

To force DERP-only paths, the script starts the server and client with
`TS_DEBUG_ALWAYS_USE_DERP=1` and `TS_DEBUG_NEVER_DIRECT_UDP=1` (the magicsock
knobs Tailscale's integration tests use). Every tailcat process gets a fresh
`HOME` per combination and `SSL_CERT_FILE` set to the helper's CA;
`TAILCAT_DERPMAP_URL`, `TAILCAT_ADDR_FILE` and `TS_DEBUG_*` are cleared first.

### Go tailcat behaviour

The exact Go behaviour the Blood port must match. Messages from Go's `log`
package start with `YYYY/MM/DD HH:MM:SS `. Usage errors print the selected
command's help to stderr, a blank line, then the error line last. Unless noted,
successful commands exit 0 with empty stderr.

| Check | Go behaviour |
|-------|-------------|
| `small-text` | Server stderr has `# Selected bootstrap relay region 1, local test`, `# Proxying port 18080 to 127.0.0.1:<port>`, and `# 🐈 Server listening with saved key "<path>": <tc-addr>`. Client `tailcat --derpmap-url=<url> <addr> 18080` copies stdin and stdout; both directions arrive; exit 0. |
| `empty-input` | Client with closed stdin exits 0, stdout and stderr empty. |
| `half-close` | Client half-closes stdin and receives the full echo, exit 0. One-shot `tailcat serve` (no ports) copies the single connection to stdout, exits 0; the client (default port 1) exits 0 with empty stdout. |
| `client-port` | `tailcat <addr> 18080` and `tailcat <addr>` (port 1, served by mapping `1:127.0.0.1:<port>`) both echo and exit 0. |
| `serve-targets` | One serve spec accepts `P`, `P1-P2`, `HOST:PORT` mapping and `PORT:unix-socket` target. `serve <socket-path>` is a catch-all socket target; server stderr has `# Proxying all other ports to unix:<path>`; client on default port 1 reaches it. All exit 0. |
| `forward` | Stderr prints `# forwarding 127.0.0.1:<local-port> -> remote localhost:18080`. SIGINT exits 0. |
| `ping` | `ping <addr>` prints `pong in <duration> via DERP(1)` (full-address region has no code) and exits 0. `ping --until-direct --timeout=20s` prints `pong in <duration> via <ip>:<port>` (direct; may be 127.0.0.1 or a LAN address) and exits 0. |
| `persistent-key` | `genkey --key=<path> --region=1` prints the short `<tc-addr>` to stdout and `# wrote file to <path>` to stderr, exit 0. A second genkey on the same path without `--force` exits 1 with `<ts> <path> already exists; use --force to overwrite`. `genkey --embed-derp-map` prints the same address as `serve --full-address`. Restarting the server with the same key prints the same address. Server SIGINT ends it by signal (wait status -SIGINT, shell 130). |
| `psk-wrong` | Client given an address with the same server key but a different PSK fails at tunnel dial: exit 1 after about 10.0s, stdout empty, stderr `<ts> Dial: context deadline exceeded`. (`ping` still succeeds: meow/disco are not PSK-protected.) |
| `allow-list` | Allowed client exits 0. With `--log`, server logs `<ts> [peer] allowed key=nodekey:<pub>`. A refused client fails at Ping: exit 1 after about 10.0s, stdout empty, stderr `<ts> tailcat Ping: context deadline exceeded`; server logs `<ts> [peer] refused key=nodekey:<pub> reason=not-in-allow`. |
| `direct-path` | `ping --until-direct` reaches `via <ip>:<port>`. Server `--log` shows `[conn] open peer=nodekey:<pub> proto=tcp port=18080 service=forward via=direct:<ip>:<port>`. |
| `derp-only` | With the no-STUN helper and the two env knobs: `ping` prints `pong in <duration> via DERP(1)`, exit 0. `ping --until-direct --timeout=2s` exits 1 after about 2s with DERP pongs on stdout and `<ts> no direct path to the server after 2s` on stderr. Data echo exits 0. Server `--log` shows `via=unknown` on `[conn] open` (not `derp:` and never `direct:`). |
| `two-clients` | Two concurrent clients each get their own echo and exit 0. |
| `client-restart` | SIGKILL client: wait status -SIGKILL. A new client connects and echoes, exit 0; the server stays up. |
| `server-killed` | A connected client does **not** exit when the server is SIGKILLed (measured >170s: the userspace netstack gets no FIN/RST). A client started after the server is dead exits 1 after about 10.05s, stdout empty, stderr `<ts> tailcat Ping: context deadline exceeded`. |
| `addr-errors` | All bad inputs exit 1 with empty stdout. Exact errors: `parse not-an-address` -> `tailcat address doesn't start with "tc"`; `parse tcAAAA` -> `CBOR unmarshal: cbor: 2 bytes of extraneous data starting at index 1`; `parse` (no arg) -> help + `parse requires one <tc-addr> argument`; `resolve not-an-address` -> `<ts> argument "not-an-address" is neither a valid tailcat address nor a DNS name`; `resolve <addr>.` -> `<ts> argument contains a valid tailcat address as a DNS label; refusing DNS lookup`; client `not-an-address` -> `<ts> argument ... neither a valid tailcat address nor a DNS name`; `server_name.example` -> `<ts> invalid DNS name "server_name.example": name contains invalid character '_'`; `server..example` -> `<ts> invalid DNS name "server..example": name contains an empty label`; `<addr> 99999` -> help + `invalid port number "99999"`; `<addr> 1.2.3:80` -> help + `invalid IP:port "1.2.3:80"`; `<addr> 80 extra` -> help + `too many arguments; client mode takes <tc-addr> [<port>]`; `ping` -> help + `ping requires one <tc-addr> argument`; `genkey --client --region=1 --key=...` -> help + `genkey --client does not take --region; client keys have no DERP region`. `parse <valid>` exits 0 and prints JSON containing `"ServerPublic": "nodekey:`. |
| `ctrl-c` | Connected client on SIGINT exits 1 with empty stdout and stderr. Server has no SIGINT handler and dies by signal (wait status -SIGINT). `forward` cancels on SIGINT and exits 0. |
| `bulk-100mb` | Client uploads 100 MiB and downloads 100 MiB in separate connections; both checksums match; exit 0. On this machine upload took about 2-3s and download about 2s. |
| `full-duplex` | Client and server send and receive 16 MiB at the same time; both checksums match; exit 0 in under 1s. |

## Vector generator

```sh
go run ./cmd/vectors
```

This writes the deterministic golden vectors to `vectors/*.json`. Running it
twice gives byte-identical files. Every byte value is lowercase hex. All
values come from the real Go packages.

Keys in the vectors are derived from fixed labels with SHA-256 and clamped
where Tailscale clamps private keys.

### `vectors/keys.json`

- `node`, `node_peer`, `machine`, `machine_peer`: `private_hex`,
  `private_text`, `public_hex`, `public_text`, `public_untyped_hex`,
  `public_short`, `public_shard` (machine has no shard)
- `disco`, `disco_peer`: `private_hex`, `public_hex`, `public_text`,
  `public_short`, `shared_with_peer_hex` (symmetric precomputed NaCl box key)
- `tl`: `private_hex` (64 bytes), `private_text`, `public_hex`,
  `public_text`, `public_cli`, `key_id_hex`
- `derp_mesh_hex`, `derp_mesh_json`
- `seals`: `node`, `machine`, `disco`; each has sender/recipient keys,
  `nonce_hex`, `cleartext_hex`, `sealed_hex` = `nonce || naclbox ciphertext`.
  `disco` uses the precomputed shared key.

`key.SealTo` uses a random nonce. The generator uses `nacl/box` with a fixed
nonce to produce `sealed_hex`, then verifies it with the real
`NodePrivate.OpenFrom`, `MachinePrivate.OpenFrom`, and `DiscoShared.Open`.

### `vectors/controlbase.json`

- `protocol_name`, `protocol_version` (154 = `tailcfg.CurrentCapabilityVersion`),
  `prologue`, `max_message_size` (4096), `max_plaintext_size` (4077)
- `client_machine_*_hex`, `control_machine_*_hex`,
  `client_ephemeral_*_hex`, `control_ephemeral_*_hex`
- `handshake_init_hex` (101 bytes), `handshake_response_hex` (51 bytes),
  `handshake_hash_hex`, `client_to_server_key_hex`, `server_to_client_key_hex`
- `records`: array of `{direction, counter, plaintext_hex, record_hex}` where
  `direction` is `client_to_server` or `server_to_client`, and `record_hex` is
  `04 || u16be(len(plaintext)+16) || chacha20poly1305(counter)`.
  Counter is 12 bytes: 4 zero bytes then big-endian uint64.

The real `control/controlbase` package cannot inject ephemeral keys. The
generator has a second Noise IK implementation. It validates that
implementation against real `controlbase.Server` and real `controlbase.Client`
over `net.Pipe`, then builds this transcript with fixed ephemerals.

### `vectors/disco.json`

- `magic_hex` = `5453f09f92ac`
- `sender_disco_private_hex`, `sender_disco_public_hex`,
  `receiver_disco_private_hex`, `receiver_disco_public_hex`
- `messages`: every disco message type (with Ping/Pong variants). Each item:
  `name`, `type` (1..9), `nonce_hex`, `plaintext_hex` (inner
  `AppendMarshal` bytes), `sealed_hex`.
  Sealed wrapper = `"TS💬"` (`Magic`) `|| sender_disco_public || nonce ||
  naclbox(plaintext)` using the precomputed sender/receiver shared key.

### `vectors/stun.json`

- `txid_hex`
- `request_hex` (from `stun.Request`, with SOFTWARE and FINGERPRINT)
- `responses`: array of `{name, addr, response_hex, parsed_addr}` for IPv4
  and IPv6 XOR-MAPPED-ADDRESS cases.

### `vectors/derp.json`

- `server_node_*_hex`, `client_node_*_hex`, `peer_node_*_hex`
- `client_info_nonce_hex`, `server_info_nonce_hex`,
  `client_info_json`, `server_info_json`
- `frames`: array of `{name, direction, frame_type, frame_type_hex,
  payload_hex, frame_hex}`. `frame_hex` = 1-byte type `||` big-endian uint32
  length `||` payload.
  Included: `server_key`, `client_info`, `server_info`, `send_packet`,
  `recv_packet`, `forward_packet`, `keep_alive`, `note_preferred_true/false`,
  `ping`, `pong`, `peer_gone_disconnected`, `peer_gone_not_here`,
  `peer_present`, `watch_conns`, `close_peer`, `health_problem`, `health_ok`,
  `restarting`.

`client_info` and `server_info` use fixed nonces; `client_info` payload is
`client_pub || nonce || naclbox`. The generator validates frames with the real
`derp.ReadFrameHeader`, real `derp.Client`, and real key open functions.

### `vectors/wireguard.json`

- `construction`, `identifier`
- `cases`: `no_psk` (PSK is 32 zero bytes) and `with_psk` (fixed 32-byte PSK)

Each case:

- `psk_hex`, initiator/responder static and ephemeral private/public hex,
  `initiator_sender_index`, `responder_sender_index`
- `timestamp_unix_seconds`, `timestamp_nanoseconds`, `timestamp_hex` (12-byte
  TAI64N)
- `initiation_hex` (148 bytes), `response_hex` (92 bytes),
  `handshake_hash_hex`
- `initiator_send_key_hex`, `initiator_recv_key_hex`,
  `responder_send_key_hex`, `responder_recv_key_hex`
- `cookie_reply`: `src_bytes_hex`, `cookie_secret_hex`, `cookie_hex`,
  `xnonce_hex`, `mac1_hex`, `reply_receiver_index`, `reply_hex` (64 bytes),
  `mac2_hex`, `initiation_with_cookie_hex`
- `transports`: array of `{direction, counter, receiver_index, ip_packet_hex,
  padded_plaintext_hex, message_hex}`. Transport frame = type 4 LE `||`
  receiver LE `||` counter LE `||` ChaCha20-Poly1305 ciphertext. Nonce =
  4 zero bytes `||` little-endian counter. Plaintext is padded to a multiple
  of 16 bytes.

The generator implements Noise_IKpsk2 with fixed keys and validates it
against a real `github.com/tailscale/wireguard-go` device in both directions
(our initiation to real responder; real initiation to our responder) for both
cases. Cookie reply generation follows the WireGuard specification and is
self-checked (XChaCha20-Poly1305 open and MAC2); its MAC1 is checked implicitly
because real wireguard-go accepts the initiation.

### `vectors/ssh.json`

- `mpints`: `secret_le_hex` and Go `big.Int` SSH mpint `mpint_hex`.
- `kdf`: `secret_le_hex`, `k_mpint_hex`, `h_hex`, `session_id_hex`, `key_c_hex`,
  `key_d_hex` for RFC 4253 section 7.2 SHA-256 key derivation.
- `none_packet`: framed unencrypted packet (`payload_hex`, `pad_hex`,
  `packet_hex`).
- `chacha_packets`: `key_hex`, `seq`, `payload_hex`, `pad_hex`, `packet_hex`
  for `chacha20-poly1305@openssh.com`, including the encrypted length, body and
  Poly1305 tag split.

### `vectors/tailcfg.json`

- `register_request`, `register_response`, `map_request`, `map_response`,
  `map_response_delta`: JSON values from the real `tailcfg` structs.
- `zstd`: `map_response`, `map_response_delta`, `keep_alive`; each has
  `json_hex`, `compressed_hex`, `framed_hex`, `frame_len`. `framed_hex` =
  4-byte little-endian `frame_len` `||` zstd frame.
- `packet_filter`: `rules` (`tailcfg.FilterRule`), `local_ips`, `log_ips`, and
  `cases`; each case is `{name, src, dst, dst_port, proto, verdict}` where
  `verdict` is from real `wgengine/filter` (`Accept` or `Drop`).

## Tests

```sh
go test ./...
```

The tests build `testnet` and run it as a subprocess with a second Go
`tsnet.Server` node. They check `dial`, `udp`, `http`, `ping` (disco and
TSMP), `status`, `nodes`, the `:9` sink/source, `block-udp`, and clean exit on
SIGTERM. `TestVectorsReproducible` runs the vector generator twice and compares
the output.
