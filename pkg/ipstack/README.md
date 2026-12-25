# ipstack

Userspace IPv4/IPv6 TCP, UDP and ICMP stack. It is SANS-I/O: no sockets, threads, clocks or
sleeping. Time and randomness are inputs (`now_ms: u64` and a 16-byte stack seed).

## Modules

- `wire.blood`: IPv4/IPv6/TCP/UDP/ICMP parse and build, one's-complement checksums, bounded
  IPv4/IPv6 fragment reassembly.
- `state.blood`: rings, socket state, TCP connection state, events, `OutArena`, `Config`.
- `stack.blood`: socket table (generation-checked `u64` handles), UDP, ICMP echo responder and
  errors, PMTU handling, packet dispatch, polling and timers.
- `tcp.blood`: TCP state machine (RFC 9293), RFC 6298 retransmission, NewReno fast retransmit and
  recovery, SACK, window scaling, timestamps/PAWS, delayed ACK, Nagle/no-delay, zero-window
  probes, keepalive, bounded out-of-order reassembly, bounded TIME-WAIT, RST validation with
  challenge ACK, and listener backlog/SYN bounds.

## Minimal use

```blood
let stack = ipstack.Stack.new(seed)            // or Stack.with_config(seed, move cfg)
stack.add_addr(.V4(std.sys.Ipv4Addr.parse("10.0.0.1")?))
// incoming raw IP packet from the tunnel:
stack.on_packet(now_ms, packet)
// outbound packets for the tunnel:
let arena = ipstack.OutArena.new()
let _ = stack.poll(now_ms, mut arena)           // call clear() before each poll you want isolated
for span in arena.packets {
    send(arena.buf.view_range(span.off, span.off + span.len))
}
// schedule the next wake-up:
let deadline = stack.next_deadline()
```

Handles are opaque `u64` values with a slot index and generation. Bad or stale handles fail
`ipstack.Error.BadHandle`.

## TCP

- `listen(local)` and `listen_any_port(addr)` create bounded listeners.
- `tcp_connect(now, local, remote)`, `tcp_accept(listener)`, `tcp_send`, `tcp_recv`,
  `tcp_shutdown_write`, `tcp_close`, `tcp_abort`, `tcp_set_nodelay`, `tcp_set_keepalive`,
  `tcp_state`, `tcp_eof`, `tcp_local`, `tcp_remote`.
- A TCP SYN with no matching listener emits `Event.SynNoListener { key, src, dst }`. Call
  `answer_syn(now, key, accept)` to create a SYN-RECEIVED connection (`Connected` arrives on
  handshake completion) or send a RST.

## UDP and ICMP

- `udp_bind(local)` (wildcard address allowed, port 0 picks an ephemeral port), `udp_connect`,
  `udp_send`, `udp_send_to`, `udp_recv_from`, `udp_local`, `udp_remote`, `udp_readable`.
- `icmp_echo(dst, id, seq, payload)` sends an echo request; `Event.IcmpEchoReply` reports replies.
  Incoming echo requests are answered automatically. UDP to a local closed port gets an ICMP
  port-unreachable response. Incoming ICMP unreachable and packet-too-big update PMTU and emit
  `Event.Error` or `Event.Pmtu`.

## Events and limits

Drain events with `take_events()` or read them with `events()`. Events: `AcceptReady`,
`Connected`, `Readable`, `Writable`, `Closed`, `Reset`, `Error`, `SynNoListener`,
`IcmpEchoReply`, `Pmtu`.

`Config` bounds every remote-driven resource: socket count, listeners, SYN backlog, accept
backlog, out-of-order segments/bytes, TIME-WAIT entries, pending control packets, fallback SYNs,
UDP queue depth/bytes, fragment assemblies and bytes. Idle sockets allocate no byte buffers;
send and receive rings grow geometrically up to `max_send_buf` / `max_recv_buf` (1 MiB default).

`Config.default()` uses a 1280-byte MTU, 1 MiB maximum send/receive buffers, a 1000 ms minimum
RTO (RFC 6298), 40 ms delayed ACK, 60 s TIME-WAIT and 32 out-of-order segments.
