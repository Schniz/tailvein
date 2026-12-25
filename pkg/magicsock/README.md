# magicsock

Sans-I/O path discovery (`Magicsock`) and the non-blocking DERP transport adapter
(`DerpManager`). Ported from Tailscale `wgengine/magicsock`, `derp/derphttp` and `netcheck`
usage.

## Part A: sans-I/O `Magicsock`

No sockets and no clock. Inputs are bytes, events and `now_ms: u64`; outputs go to one reusable
`Output` arena.

```blood
let core = Magicsock.new(Config {
    node_private, disco_private, derp_map, local_endpoints, os_has_ipv6
})?
core.set_peers(now_ms, [
    PeerInput { node_key, disco_key, home_derp: 1, endpoints: [] },
])
core.upsert_peer(now_ms, peer_input)
core.remove_peer(node_key)
core.on_derp_state(region, true)
core.re_stun(now_ms, mut out)               // or set_local_endpoints(...)
core.send(now_ms, peer_key, wg_datagram, mut out)
core.on_udp(now_ms, src_addr, bytes, mut out)
core.on_derp(now_ms, region, from_node_key, bytes, mut out)
core.on_timer(now_ms, mut out)               // call when next_deadline is reached
let dl = Magicsock.next_deadline(core, now_ms)
```

`Output` carries `udp` (`UdpPacket{to,off,len}`), `derp` (`DerpPacket{derp_region,to,off,len}`),
`recv` (`RecvPacket{from,src,derp_region,via_derp,off,len}`) and `events`
(`EndpointsChanged`, `HomeDerpChanged`, `PathChanged`, `PingResult`, `RawDerpPacket`). All
packet bytes are in `Output.bytes`; use `udp_bytes` / `derp_bytes` / `recv_bytes` /
`raw_derp_bytes`. Call `Output.clear()` between turns.

`classify_packet(bytes)` returns `Stun | Disco | WireGuard | Garbage`. Incoming `disco` packets
are only opened for known peers' disco keys; a `Ping` with a non-zero `NodeKey` must match the
disco key of that peer; `CallMeMaybe` is only accepted over DERP from the matching node key.

Other helpers:

- `Magicsock.peer_status(peer, now_ms) -> Option<PathStatus>` for status and ping.
- `Magicsock.ping_peer(now_ms, peer, mut out) -> bool`: emits one `PingResult` event on the
  first pong or when all pings time out.
- `Magicsock.send_raw_derp(derp_region, to, payload, mut out)`: tailcat extension point.
  Non-disco DERP packets starting with `meow` arrive as `Event.RawDerpPacket`.
- `Magicsock.apply_report(now_ms, report, mut out)`: test seam to inject a netcheck report.
- `Magicsock.endpoints(core)` and `Magicsock.home_derp(core)`.

Endpoint discovery runs a `netcheck.Client`: STUN probes are emitted as UDP packets, replies
are fed back by `on_udp`, and the finished report produces `EndpointsChanged` (STUN global
addresses plus `Config.local_endpoints`) and `HomeDerpChanged`. Periodic re-STUN uses 20..26 s
jitter while a peer session is active (`SESSION_ACTIVE_TIMEOUT_MS`).

Path logic follows Go `endpoint.go`: DERP until a direct pong is confirmed, discovery pings to
all candidates (rate-limited to 5 s), `CallMeMaybe` over DERP when our endpoints are fresh,
candidate endpoints learned from pings and CallMeMaybe, pong matching by TxID, `betterAddr`
preference rules, 6.5 s best-address trust, 3 s heartbeats, 1 minute full-ping interval and
send on both paths while the best address is untrusted. Unrelated peer updates keep path state;
a changed disco key clears trust and in-flight discovery but keeps the best address and
endpoint pong history until a new path is confirmed or the endpoint leaves the netmap.

Per-packet work does not depend on the total peer count: an address index (`addr_owner`, a
`std.SecureMap` with a node-key-derived SipHash key), a disco-key index (`disco_owner`), a set
of peers with timers (`timed_peers`), and `pending_cmm`/`lost_pings` sets. An idle peer costs
nothing for `next_deadline`/`on_timer`. Peers come from control and are not capped. X25519 shared
keys are computed lazily on first use for a known disco key and cached until the disco key
changes; an envelope from an unknown disco key never triggers X25519 work. `set_peers` uses a
set for removals and skips unchanged peers, so a repeated identical call keeps path state and
avoids rebuilding endpoint state.

Out of scope (not implemented): path-MTU probing, UDP path lifetime probes, peer relay
(Geneve/VNI) paths and `CallMeMaybeVia`, UDP relay allocation messages.

## Part B: `DerpManager`

One non-blocking connection per DERP region: TCP (`connect_start`) -> TLS 1.3 via `tls.io` ->
HTTP Upgrade via `derp` -> `derp.Client`. It does not own a poll loop; the engine owns one
`std.sys.Poller`.

```blood
let manager = DerpManager.new(DerpManagerConfig {
    node_private, derp_map,
    extra_roots_pem: .Some(ca_pem),      // tests: replaces system roots; normal verify still runs
    plain_http: false,                   // explicit test-only plain HTTP mode
    token_base: 0xD000_0000_0000_0000u64,
    ...                                   // app_name, idle_ms, connect timeout, backoff, queue depth
})?                                           // fails { Error }
```

The manager is structurally linear (it owns sockets/TLS state); finish with
`manager.close(now_ms, mut poll, mut derp_out)`.

`DerpManagerConfig` validation refuses `sha256-raw:` certificate pins and `InsecureForTests`
nodes with typed errors (`Error.UnsupportedCertPin`, `Error.UnsupportedInsecureForTests`)
unless `extra_roots_pem` is set, in which case normal certificate verification runs (so the
extra PEM must anchor the server certificate). A non-empty `CertName` must be a plain DNS name
(`Error.BadCertName` otherwise; `sha256-raw:` pins are allowed only with extra PEM roots and then verify normally). DERP node
fields: `host_name`, `cert_name`, `ipv4`, `ipv6` (IP literal, `"none"` to disable, or empty to
resolve `host_name`), `derp_port`, `stun_port`, `stun_test_ip`, `stun_only`,
`insecure_for_tests`.

API:

```blood
manager.set_home(now_ms, region, mut poll, mut out)          // home always connected, NotePreferred
manager.ensure_region(now_ms, region, mut poll, mut out)     // on demand
manager.send_packet(now_ms, region, dst_node, payload, mut poll, mut out) -> bool
manager.on_socket_ready(now_ms, region, PollReady{readable, writable}, mut poll, mut out)
manager.on_timer(now_ms, mut poll, mut out)
let dl = DerpManager.next_deadline(manager, now_ms)
manager.on_resolved(now_ms, host, addrs, mut poll, mut out)  // addrs: Vec<std.sys.IpAddr>
manager.close_region / close_all / close(move manager, ...)
manager.is_connected(region), manager.conn_phase(region)
manager.token_for_region(region), manager.region_for_token(token)
```

`DerpOutput.events`: `ResolveNeeded{host}`, `Connected{derp_region}`,
`Disconnected{derp_region}`, `RecvPacket{derp_region, source, off, len}` (bytes in
`DerpOutput.bytes`), `Error{derp_region, error}` and `WriteDropped{derp_region}`. The manager
never performs blocking DNS; `ResolveNeeded` asks the owner to resolve asynchronously and call
`on_resolved`.

Behaviour: reconnect backoff starts at 5 s and doubles to 60 s (reset on Connected); non-home
connections close after 60 s idle; the write queue depth is 32 with Go's drop-oldest-then-retry
policy; `NotePreferred` is sent when connected as home and on home changes; receive watchdog
uses `derp.Client.next_deadline`.

### Engine loop integration sequence

1. Open one Poller. Give each manager a distinct `token_base` if several share the Poller.
2. Register UDP sockets under your own tokens (readable interest). Manager registers its own
   DERP descriptor with `manager.token_for_region(region)` whenever a connection is dialed.
3. On each wake (`Poll.wait`), dispatch events: own tokens -> read UDP -> `core.on_udp`; tokens
   matching `manager.region_for_token(token)` -> `manager.on_socket_ready(now, region,
   PollReady{event.readable, event.writable}, mut poll, mut derp_out)`.
4. Drain outputs to quiescence: `core.Output.udp` -> sendto; `core.Output.derp` ->
   `manager.send_packet`; `DerpOutput.RecvPacket` -> `core.on_derp(region, source, bytes)`;
   `Connected`/`Disconnected` -> `core.on_derp_state(region, up/down)`; `ResolveNeeded` ->
   resolve off the engine task and call `on_resolved`; `EndpointsChanged` -> upsert peers in
   control/other side; `PathChanged`/`PingResult` -> status.
5. Compute wake = min of `core.next_deadline(now)`, `manager.next_deadline(now)`, app timers.
   `Poll.wait` with timeout `(wake-now) ms`. On wake call `core.on_timer(now)` and
   `manager.on_timer(now)` when their deadline is due.
6. Shutdown: `manager.close(now, mut poll, mut derp_out)`, deregister and close UDP sockets.

## Tests

- `magicsock_tests.blood`: betterAddr table (ported Go test), NodeKey verification, CallMeMaybe
  routing rules, disco-key change vs unrelated update (best/pong history kept, old endpoint
  removal clears best), trusted/untrusted/fallback sends, truncation and seeded fuzz of
  `on_udp`/`on_derp`, endpoint map bounds, periodic STUN jitter, raw `meow` DERP extension
  point, lazy shared-key caching, 10,000-peer set_peers/path-state tests and a 10 vs 10,000
  peer send/receive cost check asserting a loose (<5x) ratio.
- `sim_tests.blood`: deterministic two-core virtual network with stateful NAT pinholes, real
  STUN request/response handling, DERP routing: hole punching to direct, blocked UDP to DERP,
  path loss back to DERP, address change re-discovery.
- `derpconn_tests.blood`: token round-trip, typed TLS refusal errors, plain DNS CertName,
  plain-HTTP test mode, empty region error.
- Live interop program (not committed): worktree `.tmp.dontcommit/live/` uses
  `interop/cmd/testnet`: two Blood nodes over the real Go DERP server with TLS and testnet CA
  find a trusted direct path through STUN + CallMeMaybe, then with UDP blocked stay on DERP.
