# pkg/tailcat

Ported from `github.com/tailscale/tailcat` (BSD-3-Clause). See `LICENSE`.

Sans-I/O pieces of tailcat:

- `addr.blood`: `Addr`, `ConnInfo`, `PresharedKey`, CBOR wire format, `parse_addr`,
  `parse_addr_raw`, `wire_conn_info_json`, `ConnInfo.addr`, `tc_addr_for_key`,
  `disco_private_for_node`, `disco_public_for_node`.
- `meow.blood`: the Meow handshake wire codec and bounded `MeowServer` / `MeowClient` state
  machines (1 s retry, 10 s timeout, allow hook events, restart detection, dormant set-aside).
- `keys.blood`: `KeySet`, `PrivateKey`, saved-key JSON (`private_key_to_json`,
  `private_key_from_json`), `PrivateKey.new`.
- `derpmap.blood`: `decode_derp_map`, `ExpandOptions`, `ConnInfo.expand`,
  `Addr.resolve_with_map`, `pick_best_region`, `derp_map_to_netcheck`, cache freshness helpers.
- `cbor.blood` / `error.blood`: bounded CBOR subset and typed errors.

Out of scope here: I/O, sockets, clocks, HTTP DERP map fetching (the CLI edge), the tsnet
runtime, and the deprecated `ConnBlob` names (they alias `Addr` with the same wire format).
