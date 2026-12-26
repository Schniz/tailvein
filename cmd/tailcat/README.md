# cmd/tailcat

The Blood `tailcat` CLI. Ported from `github.com/tailscale/tailcat/cmd/tailcat`
(BSD-3-Clause). See `LICENSE`.

Phase A implements argument parsing for the core commands (`tailcat [addr] [port]`,
`serve`, `forward`, `ping`), the address/key commands that need no tunnel (`parse`, `resolve`,
`genkey`, `printpub`, `version`, `help`), and DERP map fetching through `pkg/http`. Runtime
commands that need the tsnet engine (serve/connect/forward/ping) parse their arguments and then
report that Phase B is needed. Out-of-scope features return `tailcat: not supported: <feature>`:
SSH, SFTP/file commands, exec, exit-node, SOCKS5, web browser, perf, QR codes, and DERP over
WebSocket.

Build with `blood build cmd/tailcat -o tailcat`.

## DERP map snapshot

The CLI tries `https://tailcat.dev/derpmap.json` first. tailcat.dev only speaks TLS 1.2,
while Blood TLS is TLS 1.3 only, so a failed default fetch falls back to the built-in snapshot
in `snapshot.blood` and prints one line on stderr. A custom `--derpmap-url` never falls back.

Refresh after changing tailcat.dev's map:

    curl -fsSL https://tailcat.dev/derpmap.json -o .tmp.dontcommit/snap/derpmap.json

Then replace `DERPMAP_SNAPSHOT_JSON` and `DERPMAP_SNAPSHOT_DATE` in `cmd/tailcat/snapshot.blood`.
