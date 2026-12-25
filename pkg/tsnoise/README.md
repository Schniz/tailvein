# tsnoise

SANS-I/O port of Tailscale's `control/controlbase`: Noise_IK_25519_ChaChaPoly_BLAKE2s with the
`Noise_IK_25519_ChaChaPoly_BLAKE2s` protocol name, the `Tailscale Control Protocol v<version>`
prologue and Tailscale's 3-byte record framing.

- Client: `ClientHandshake.start` (or `start_with_ephemeral` for vectors) builds the 101-byte
  initiation; feed response bytes to `on_response` until `ClientStep.Done` returns a `Conn`.
  A type-3 error record fails with `Error.ServerError { msg }`.
- Server: `ServerHandshake.start` / `start_with_ephemeral`; feed initiation bytes to `on_init`.
  It appends the 51-byte response to the output buffer and returns a `Conn`, or appends a type-3
  error record on a bad initiation header and fails.
- Connection: `Conn.seal` appends one or more records (max 4077 plaintext bytes each) to a
  caller buffer. `Conn.open` accepts arbitrary chunks, appends decrypted plaintext, and has a
  sticky failure after a bad record. `Conn.close` wipes keys and stops both directions.
  Nonces are 4 zero bytes followed by the 8-byte big-endian record counter.
- Early payload: `EarlyNoise.feed` splits the optional 9-byte `\xff\xff\xffTS` + length header
  and JSON payload from the following HTTP/2 bytes. JSON decoding is the caller's job.

EARLY PRE-ALPHA and UNAUDITED. Do not use in production.
