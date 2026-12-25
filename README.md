# tailvein

A port of Tailscale's Go `tsnet` library, and later `tailcat`, to the Blood programming language.

The workspace is a Blood workspace. Each protocol package is a without-I/O (SANS-I/O) state
machine. Only `tsnet` owns sockets, tasks and clocks.

> **Warning:** Blood's cryptography (`std.crypto`, `pkg/tls`, `pkg/tls.io`, `pkg/http/tls`) is
> unaudited and not for production. This port is also not for production.

## Package status

| Package | Kind | Status | Depends on |
|---|---|---|---|
| `pkg/nacl` | crypto primitives | done: HSalsa20, XSalsa20, secretbox, box, tests | std only |
| `pkg/tskey` | key types | done: machine, node, disco, challenge keys, tests | `nacl` |
| `pkg/tsnoise` | protocol | placeholder | `tskey` |
| `pkg/tailcfg` | protocol types | placeholder | `tskey` |
| `pkg/disco` | protocol | placeholder | `nacl`, `tskey` |
| `pkg/stun` | protocol | placeholder | none |
| `pkg/derp` | protocol | placeholder | `nacl`, `tskey` |
| `pkg/wg` | protocol | placeholder | `tskey` |
| `pkg/ipstack` | protocol | placeholder | none |
| `pkg/pktfilter` | protocol | placeholder | `tailcfg` |
| `pkg/netcheck` | protocol | placeholder | `stun`, `tailcfg` |
| `pkg/control` | transport adapter | placeholder | `tskey`, `tsnoise`, `tailcfg`, `http`, `tls`, `tls.io` |
| `pkg/magicsock` | transport adapter | placeholder | `tskey`, `disco`, `stun`, `derp`, `netcheck`, `tailcfg`, `wg`, `tls`, `tls.io` |
| `tsnet` | public API and engine | placeholder | all of the above, `http` |

Protocol packages do not use host capabilities, except `.Random` where key or nonce generation
needs it. Leaf packages declare `caps: []` or `caps: [.Random]`.

## Compiler version

The workspace pins the compiler in `workspace.blood`:

```blood
Workspace {
    members: ["pkg/*", "tsnet"]
    toolchain: "0.0.23"
    ...
}
```

The pin makes any `blood` command run in this folder switch to
`~/.blood/toolchains/v0.0.23`. The global default stays at 0.0.20. `blood toolchain use 0.0.23`
writes the same pin. `BLOOD_TOOLCHAIN=local` ignores the pin.

## Build and test

```sh
blood check        # whole workspace
blood lint         # whole workspace, zero findings
blood test         # whole workspace tests
blood test pkg/nacl
blood test pkg/tskey
blood map --sig 'nacl.*'
blood map --sig 'tskey.*'
```

The compiler version must be 0.0.23. Verify with `blood --version` in the repo root.

`package.lock` pins Blood's own packages (`http`, `tls`, `tls.io`, `schedule`) to the `v0.0.23`
tag. Run `blood pkg lock` after a manifest change.

## Layout

- `workspace.blood`: workspace members, the compiler pin and the workspace grants.
- `pkg/*`: one package per folder, flat package name equal to the folder name.
- `tsnet`: the top-level public package.
- `docs/architecture.md`: the design that every package follows.
- `interop/`: live interoperability tests against the Go implementation (separate workstream).

## License

BSD-3-Clause. See `LICENSE`. Ported files carry the header
`// Ported from tailscale.com/<path> (BSD-3-Clause)`.
