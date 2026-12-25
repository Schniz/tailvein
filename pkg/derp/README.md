# derp

SANS-I/O port of Tailscale's DERP relay protocol: frame codec, client state machine, send token
bucket, receive watchdog and the pure HTTP Upgrade request/101 response handshake.

`derp` does no I/O. `magicsock` owns sockets and TLS.

```blood
let out = std.bytes.Bytes.new()
let c = derp.Client.new(private_key, config, now_ms, mut out)? // known server key queues ClientInfo
// send out, then feed received bytes:
let events: Vec<derp.Event> = []
c.on_bytes(chunk, now_ms, mut events, mut out)?   // out gets automatic Pong frames
for e in events { /* read byte fields with derp.Client.event_bytes(c, off, len) */ }
let deadline = derp.Client.next_deadline(c)      // schedule; call on_timer(now_ms) at deadline
```

The HTTP helpers are `derp.write_upgrade_request` and `derp.UpgradeResponseParser`. The
server-key-in-TLS-certificate (`derpkey<hex>`) meta certificate and its fast-start shortcut are an
optimisation and are not implemented; read the ServerKey greeting after the 101 response instead.
