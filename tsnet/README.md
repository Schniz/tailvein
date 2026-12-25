# tsnet

Embedded Tailscale node for Blood. Phase A implements the engine and handle layer, config,
state store and listen-address rules; the backend that connects the engine to `ipstack`,
`control` and `magicsock` is injected as a `Backend` value (Phase B wiring).

- `Server.start(config, move backend)` starts one engine thread and returns `(Server, Thread<()>)`.
- Handles: `Server`, `Listener`, `Conn`, `PacketConn`; each is linear and `share()`s into forks.
- `Config.resolve` applies Go's defaults and env order (`TS_AUTHKEY`, `TS_AUTH_KEY`,
  `TS_CONTROL_URL`, `TSNET_FORCE_LOGIN`); OAuth client secrets and workload identity federation
  fail with typed `Error.OAuthUnsupported` / `Error.IdentityFederationUnsupported`.
- `StateStore` is a service with `StateStore.Memory` and `StateStore.File` layers. The file layer
  is Go FileStore JSON (`{"key":"base64"}`), atomic temp+rename, dir 0700, file 0600; a corrupt
  file fails `Error.StoreCorrupt` and is never overwritten.
- `addr.blood` ports Go's listen address parsing, listener-key conflicts, ephemeral port range
  10002..=19999 and most-specific-first listener lookup.

See `docs/architecture.md` for the engine/handle pattern, bounds and linear-sink rules.
