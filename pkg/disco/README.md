# disco

Tailscale direct path discovery messages (wire compatible with `tailscale.com/disco`).

- Envelope: `looks_like_wrapper`, `source`, `seal_envelope`, `open_envelope` with
  `tskey.DiscoShared` (XSalsa20-Poly1305 NaCl box).
- Plaintext: one `Message` enum with typed payloads (`Ping`, `Pong`, `CallMeMaybe`,
  `BindUDPRelayEndpoint*`, `CallMeMaybeVia`, `AllocateUDPRelayEndpoint*`).
  `Message.parse`, `Message.append` and `Message.summary`.
- Versions and trailing bytes follow Go's forward-compatibility rules exactly.
  Remote endpoint lists are capped at `MAX_ENDPOINTS`.
