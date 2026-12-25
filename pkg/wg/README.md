# wg

Sans-I/O WireGuard (Noise_IKpsk2) device ported from Tailscale's `wireguard-go` fork
(BSD-3-Clause / MIT). No sockets, threads, clocks or sleeping. Wall clock is a parameter,
randomness comes only from `std.sys.Random` (`needs { std.sys.Random }`, manifest `caps: [.Random]`).

This package derives from `wireguard-go` (MIT); see [LICENSE](./LICENSE) for the full MIT text and
copyright notices.

## Model

- `Device` holds one static `tskey.NodePrivate`, a bounded peer table (`MAX_PEERS`), the
  IPv4/IPv6 longest-prefix allowed-IP tries, the index table, cookie checker and rate limiter.
- A peer key maps to a peer state: handshake, three-keypair rotation, cookie generator, six
  timers and a bounded staged packet queue (`MAX_STAGED_PACKETS`).
- Endpoints are not stored here. Callers map `OutDatagram.peer` to a UDP socket or DERP path.
  An `OutDatagram` for which `item.is_reply_to_source()` is true has the zero peer key: it is a
  cookie reply with no peer context and MUST be sent to the source socket address of the
  datagram that was just given to `decrypt`, not looked up by peer key.
- `decrypt` takes the datagram and its source `std.sys.SocketAddr` (needed for cookie MAC2 and
  the per-IP ratelimiter when under load) and returns decrypted IP packets tagged with the
  authenticated peer key.
- Unknown-peer handshake initiations are reported as `Event.UnknownPeerInitiation(key)` with no
  state growth. **This key is an unauthenticated claim**: anyone who knows our public key can
  place any static key there. The owner must check it against its own peer list/policy and must
  not treat it as an identity or authorization. Tailscale uses it only as a hint to add a peer
  lazily; add it with `upsert_peer` only after that check.

## Usage

```blood
let dev = wg.Device.new()?                       // needs Random, fails os.Errno
dev.set_private_key(node_private)?               // fails wg.Error
dev.upsert_peer(wg.PeerConfig {
    public_key: peer_public,
    allowed_ips: [wg.Prefix.v4(10, 0, 0, 2, 32)],
    preshared_key: .None,                        // or .Some([u8; 32])
    persistent_keepalive: 0,                     // seconds
})?
dev.set_mtu(1420)                                // optional, default 1420 (padding clamp)

let out = wg.DatagramArena.new()                 // caller-owned, reusable with .clear()
let packets = wg.PacketArena.new()
let events: Vec<wg.Event> = []

// Outbound: route by destination IP, encrypt when a session exists, else stage + handshake.
dev.encrypt(ip_packet, now_ms, wall_ms, mut out)?          // fails os.Errno
// For every out item: if item.is_reply_to_source(), send DatagramArena.view(out, item) back to
// the source socket address passed to decrypt() for that datagram (cookie reply); otherwise
// send it to the endpoint for item.peer.

// Inbound: handshake/response/cookie/transport in one entry point.
dev.decrypt(datagram, src_socket_addr, now_ms, wall_ms,
            mut packets, mut out, mut events)?             // fails os.Errno
// Send any out items the same way (responses and keepalives to item.peer; cookie replies with
// item.is_reply_to_source() back to `src_socket_addr`).
// Deliver each packet from PacketArena.view(packets, item) by `item.peer`.

// Timers: schedule the earliest deadline, call on_timer when it is due.
if dev.next_deadline() is .Some(deadline) { ... }
dev.on_timer(now_ms, wall_ms, mut out, mut events)?

// Engine shutdown: wipe the private key, all peers/PSKs/handshake state and all session keys.
dev.wipe()
```

`wall_ms` is Unix epoch milliseconds, used only for TAI64N timestamps (its masked resolution is
~16.8 ms; 16-bit buckets stay strictly increasing for handshakes more than 20 ms apart). `now_ms`
is any monotonic millisecond clock; all rekey, expiry, keepalive and retry timers use it.

Cookie replies have no peer context; their `OutDatagram.peer` is the zero `NodePublic` and
`OutDatagram.is_reply_to_source()` returns true. Under-load mode is explicit: call `Device.set_under_load(now_ms)` when the caller's handshake
backlog is high; it stays active for `UNDER_LOAD_AFTER_MS` (1 s) and makes incoming handshakes
require a valid MAC2 and pass the per-IP token bucket (20 pps, burst 5, bounded table).

## Protocol coverage

- Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s (classical only; Tailscale hybrid ML-KEM handshakes are
  rejected by size). A Go peer uses hybrid handshakes when our node advertises capability
  version >= 152 (`ipnlocal/node_backend.go` `peerUsesHybridHandshakes`), so the control layer
  must advertise at most 151 when talking to this implementation.
- MAC1/MAC2, cookie replies (XChaCha20-Poly1305 with HChaCha20), cookie refresh at 120 s.
- Per-peer TAI64N replay and 20 ms initiation flood protection.
- RFC 6479 replay window, index table, three-keypair rotation, 16-byte padding.
- All `wireguard-go/device/timers.go` timers: retransmit (jitter from `std.sys.Random`),
  keepalive, new handshake, session expiry, zero key material (3 x RejectAfterTime), persistent
  keepalive.
- REKEY_AFTER_MESSAGES/TIME, REJECT_AFTER_MESSAGES/TIME limits, keepalive on empty session.
- Constant-time MAC/key compares; session keys wiped on keypair delete, peer removal and
  `Device.wipe` (engine shutdown clears the private key, peers, PSKs, handshake state, session
  keys, index table and cookie secret).

## Deviations from Go

- No I/O, endpoints, goroutines, channels or locks; single-threaded state machine driven by
  `encrypt`, `decrypt` and `on_timer`.
- No hybrid ML-KEM handshake and no priority-message callback. Control must advertise capability
  version <= 151 so Go peers stay on classical Noise_IKpsk2 (Go switches to hybrid at >= 152).
- Session state events (`SetSessionStateFunc`) are not exposed; the 180 s session-expiry timer
  only clears the tracked expiry (keys are rejected by age, and wiped at 3 x 180 s).
- `deleteOnIdle` lazy-peer reaping is not implemented; unknown initiations are events and the
  caller owns peer lifetime.
- A low-order or zero peer public key is rejected at `upsert_peer` (`Error.BadKey`) instead of
  being stored with a zero static-static share.
- Cookie source bytes use a canonical local encoding (IP bytes + big-endian port) rather than
  Go's `netip.AddrPort` bytes; cookies are opaque to the peer, so interoperability is unaffected
  even under load.

## License

Portions derive from `tailscale/wireguard-go` (MIT, Copyright (C) 2017-2023 WireGuard LLC and
Tailscale Inc & contributors) and from the WireGuard paper. The full MIT license text is in
[LICENSE](./LICENSE); this package is distributed under that MIT license.
