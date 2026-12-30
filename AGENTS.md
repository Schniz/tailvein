# AGENTS.md

Rules for everyone who changes the `tailvein` repository.

## Compiler and environment

- This project uses Blood **0.0.28**. The pin is `toolchain: "0.0.28"` in `workspace.blood`.
- Any `blood` command run in this repository reads the pin and switches to
  `~/.blood/toolchains/v0.0.28` before it loads the workspace.
- Do not change the global default. Do not run `blood update`, `blood toolchain default` or
  `blood toolchain install`.
- `export PATH="$HOME/.blood/toolchains/v0.0.28:$PATH"` is safe for your shell.
- `BLOOD_TOOLCHAIN=local` ignores the pin. Do not use it for the finish gate.
- Check the version with `blood --version` in the repository root: `blood 0.0.28`.
- `interop/` is the Go harness; when you change it, run `go vet ./... && go test ./...` there and regenerate the vectors with the documented command.
- Put temporary files under `.tmp.dontcommit/<your-topic>/`. Never write temporary files in the
  repository root or in package folders.

## Inner loop and finish gate

1. Edit.
2. `blood test pkg/<name>` (or `blood test` for the workspace).
3. When done: `blood check`, `blood lint` and `blood test` must all be clean for the whole
   workspace. `blood lint` must report zero findings.
4. `python3 interop/live_checks.py` must pass (exit 0) for any change to `tsnet`, `control`,
   `magicsock`, `derp`, `wg`, `ipstack`, `tailcfg` or `pktfilter`. It is part of the merge gate.
5. `python3 interop/tailcat_checks.py` must pass (exit 0) for any change to `tailcat`, `cmd/tailcat` or
   `tsnet`. It is part of the merge gate.

Use `blood map --sig 'pkg.*'` or `blood show --docs` when you need the real signature.

## Speed changes

- Run `python3 benchmark/run.py --history "before"` and `--history "after"` on the same machine.
- Do not merge if Blood/Blood is worse with ranges that do not overlap.
- `python3 benchmark/run.py` refreshes the root README table with the published results.
  Commit them together. Verify with `python3 benchmark/readme.py --check`. When importing
  `benchmark/results.json` from another machine, run `python3 benchmark/readme.py`.
  Never hand-edit the table.
- For a group of optimization PRs, put individual results in the PR descriptions. Benchmark the
  selected changes together and refresh the files and README once in the superseding PR.

## Design rules

- **SANS-I/O protocol packages.** `nacl`, `tskey`, `tsnoise`, `tailcfg`, `disco`, `stun`, `derp`,
  `wg`, `ipstack`, `pktfilter` and `netcheck` are state machines.
  - Inputs: bytes, events, and `now_ms: u64` (monotonic milliseconds).
  - Outputs: appended to caller-owned `std.bytes.Bytes` buffers or caller-owned event vectors.
  - Expose `next_deadline(...) -> Option<u64>` for timer scheduling.
  - No sockets, threads, clocks and no sleeping.
  - Randomness only with `needs { std.sys.Random }`.
  - Wall-clock time is a parameter, never a call.
- **I/O only at the edge.** Only `tsnet`, and the thin transport adapters in `control` and
  `magicsock`, do I/O.
  - `tsnet` has ONE engine task. That task owns all state and all sockets through
    `std.sys.Poller`.
  - Public API handles send messages to the engine through channels and use a
    `std.sys.Waker`.
- **Data path.** Outbound: `ipstack` -> `pktfilter` -> `wg` -> `magicsock` -> (UDP | DERP).
  Inbound is the reverse order.
- **Untrusted input never traps.** Parse network bytes with bounds checks and return typed
  errors. Do not index slices with unchecked lengths from the wire.
  - Use `std.SecureMap` for attacker-controlled keys.
  - Use `@overflow(wrap)` or wrapping operations where the protocol wraps (TCP sequence
    numbers, checksums).
- **Capabilities.**
  - Leaf protocol packages declare `caps: []`.
  - A protocol package that needs randomness declares `caps: [.Random]`.
  - Each workspace dependency edge declares `Dep { name: "...", caps: [...] }`.
  - Your own `caps` and the `Dep.caps` must cover what the dependency declares and passes on.
  - External deps: `http` needs `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler,
    .Stdio]`, `tls` needs `[.Fs]`, `tls.io` needs `[.Fs, .Net]`.
  - A direct dependency is approved on its `Dep` edge. Do not also write a `Grant` for it.
    `Grant` is only for transitive packages (here: `Grant { via: ["http", "schedule"], source:
    .Blood, caps: [.Clock] }`).
- **Crypto.**
  - Reuse `std.crypto.x25519`, `std.crypto.x25519_public`, `std.crypto.poly1305_mac` and
    `std.crypto.ct_eq_fixed`.
  - Private keys have no `Show`. Compare private keys with constant-time functions.
  - Open operations fail with typed errors and leave the caller's output buffer unchanged.
- **Ported files.** Every ported file starts with
  `// Ported from tailscale.com/<path> (BSD-3-Clause)`.
  The `nacl` package has no Tailscale source file. Its files name the Go `golang.org/x/crypto`
  files that they follow.
- **Visibility.** Write `pub` on every export and field others use. Write `priv` on every local
  helper and hidden field.
- **Tests.**
  - Port Go test cases.
  - Add golden vectors generated from the Go implementation under `.tmp.dontcommit/`.
  - Keep the generator and the vectors out of the repository tests as constants only.
  - Live interoperability lives in `interop/`.
- **Do not add protocol logic to placeholders.** A placeholder is a doc comment and a namespace.

## Building tools and benchmarks
- Get one case working end to end first. Show it before adding cases.
- Run new code within about 100 lines. Never write a whole script blind.
- On a hang: 5 s timeout, then inspect both sides. Name the cause before changing code. A sleep is not a fix.
- Use small inputs until the output is right. Do full runs last, on a quiet machine, never while another agent is working.
- Delete only paths you created, by exact name. Ask before pruning shared caches.
- If a helper script passes 300 lines, stop and cut scope.

## Blood notes

Gotchas found while building this workspace. Other implementors must know them.

- `toolchain: "0.0.28"` in `workspace.blood` is the pin. `blood --version` in the repository
  root prints `blood 0.0.28`. The global default stays 0.0.26.
- The 0.0.28 default store is in `~/.cache/blood`. A `.blood/` folder in the checkout is ignored
  with a warning. No store directory is created in the repository.
- Sibling workspace packages must be listed in `deps` or `test_deps`. A dot call to a missing
  sibling fails (`no trait impl providing ...`).
- `priv` and `const` are reserved words. Do not use them as parameter or variable names. There
  are no const generics.
- Fixed array types nest as `[[u8; 32]; 7]`, not `[7][u8; 32]`.
- `std.bytes.store_u32_le` and `store_u64_le` want `mut buf<u8>`. For `[u8; N]` or `[u8]`, use
  `store_u32_le_slice` and `store_u64_le_slice`.
- `std.bytes.Bytes.push_bytes` takes `[u8]`. A `str` is not `[u8]`. Use `push_str`.
- A `catch` needs commas or newlines between arms.
- `f() catch { E => v }` handles a failure directly. Inside `try { f() }`, write `f()?`, or
  `try` does not catch the failure.
- The success value of `try { ... } catch { ... }` must have the same type in every arm. To
  test one error, use `try { f()?; false } catch { E.That => true, E.Other => false }`.
- Lint rule `silent_catch` flags a catch-all arm such as `e => false`. Name every error variant
  in the catch arms. Also name every failure type in the `fails` row, for example
  `std.os.Errno { .. } => false`.
- A function that builds and returns an owned `str` from a read-borrow `str` parameter must
  clone first: `let s: str = prefix.clone()`. `let s: str = prefix` then `s.push(...)` gives
  `view_escapes`. `str` has no `.to_owned()`. Use `.clone()` or start from a literal.
- `str` has no `+`. Use `s.push(t)` on an owned local, or interpolation.
- `std.sys.Random` is a service. Key and nonce generation needs
  `needs { std.sys.Random } fails { std.os.Errno }`. Tests provide
  `{ std.sys.Random.Live }` or `{ std.sys.Random.Fixed }`. A helper that calls such a function
  needs `needs { std.sys.Random }` too, and its test must provide the layer.
- Use `@overflow(wrap)` for protocol arithmetic that wraps: Salsa20 words, `NodePublic.shard`,
  test byte patterns.
- Do not put `defer` inside loops. Zero local secret buffers explicitly with
  `std.mem.volatile_zero` or `std.crypto.Wipe.wipe_in_place`.
- `std.crypto.x25519_shared` returns `std.crypto.X25519Error.LowOrderPoint` for an all-zero
  secret. Map it to the package's own typed error. Do not trap on a low-order peer key.
- In 0.0.28, reads of `priv` fields from other packages are refused. Keep `priv` field access
  inside the same package.
- External packages in `.Blood` sources need a `namespace` line (relevant when you read them in
  the cache; not for this repo's files).
- Workspace grants are keyed by the final package name in `via`. Two grants for the same target
  package are refused (`'grants' names 'tls' twice`).
- A grant for a package that is also a direct dependency is refused: "a direct dependency's
  authority stays on its Dep edge, not a grant". Keep the approval on `Dep.caps`.
- External dep `caps` must match the lock: `http` `[.Clock, .Env, .Fs, .Net, .Process,
  .Random, .Scheduler, .Stdio]`, `tls` `[.Fs]`, `tls.io` `[.Fs, .Net]`. Run `blood pkg lock`
  after changes.
- `blood pkg add` refuses to write anything unless every `Dep.caps` and `Grant` is approved
  first. Editing the manifests directly and running `blood pkg lock` is faster.
- `blood test` exits 2 when no test matches.
- Base64 for the short key string is `std.enc.base64_str(bytes, .Standard)`.
- `tls.Tls` is a service layer. `tls.Unaudited` has per-`provide` state: provide it inside a
  dedicated thread entry (the engine and cert workers do this), not in a caller scope whose
  spawned closure needs `tls.Tls` (`worker_violation`). Helpers on that thread declare
  `needs { tls.Tls }`.

### Known regressions to avoid

- anomalyco/blood#5418: a generic function cannot return an owned result through a
  closure-taking wrapper (`view_escapes`). Do not add that pattern.
- anomalyco/blood#5313: a false `live_view` error can appear on a struct literal that combines a
  view with a slice from a `move` parameter. Split the expression.
- anomalyco/blood#5739: small `@inline` std functions can stay as calls. Do not rely on inlining
  for correctness or for zero-allocation budgets.
