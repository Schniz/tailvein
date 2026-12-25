# interop harness

Go tools for interoperability tests of the Blood `tsnet` port.

This module uses the published `tailscale.com` module pinned to commit
`b3c6c8175794`. It does not use the temporary reference checkout.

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

`ca_pem_path` is omitted when `--derp-http` is used. The CA certificate is
valid for `127.0.0.1` (IP SAN and DNS SAN) and `localhost`.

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
| `ping <ip>` | disco ping and TSMP ping from `go-peer` | `ip`, `disco`, `tsmp` |
| `nodes` | all nodes known to control | `nodes`: array of `id`, `stable_id`, `name`, `hostname`, `addresses`, `allowed_ips`, `node_key`, `machine_key`, `disco_key`, `user`, `online`, `machine_authorized` |
| `status` | `go-peer` status | `backend_state`, `health`, `self`, `peers`; each peer has `public_key`, `hostname`, `dns_name`, `tailscale_ips`, `cur_addr`, `relay`, `addrs`, `online`, `active`, `last_handshake`, `rx_bytes`, `tx_bytes`, `in_network_map`, `in_magic_sock`, `in_engine` |
| `block-udp on\|off` | set `TS_DEBUG_ALWAYS_USE_DERP` and `TS_DEBUG_NEVER_DIRECT_UDP`, then rebind magicsock | `block_udp` |
| `quit` | close and exit cleanly | `ok` |

Each `ping` entry (`disco`, `tsmp`) has: `type`, `ok`, `error`, `ip`,
`node_ip`, `node_name`, `latency_seconds`, `endpoint`, `derp_region_id`,
`derp_region_code`, `peer_api_port`.

`block-udp on` makes new peer paths use DERP only. It rebinds magicsock and
resets endpoint states. Use it before a Blood node connects to assert the
DERP path. `status` then shows `relay: "test"` and an empty `cur_addr`.

`testnet` exits cleanly on stdin EOF and on SIGTERM/SIGINT. It removes its
temp directories.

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
