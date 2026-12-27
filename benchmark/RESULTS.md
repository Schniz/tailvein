# tsnet benchmark summary
- Commit: `268b5e3c17577345345920c8d92d7ff9e8e46e6b` (dirty: false); Blood: `blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`; Go: `go1.27.5`; tailscale.com: `v1.107.0-pre.0.20261225165619-b3c6c8175794`
- CPU: AMD Ryzen 7 7735HS with Radeon Graphics; cores: 8; OS: Linux-6.12.122+deb13-amd64-x86_64-with-glibc2.41
- Load average before: `2.14 1.48 0.83`; after: `2.00 1.51 1.11`
- Upload (direct MB/s): Blood/Blood 929.8 [905.5..933.8] vs Go/Go 803.2 [743.8..823.8] — Blood wins
- Download (direct MB/s): Blood/Blood 922.6 [899.5..929.2] vs Go/Go 825.0 [767.1..836.6] — Blood wins
- Idle p50 (us): Blood/Blood 99.7 [97.6..100.5] vs Go/Go 110.6 [109.4..111.5] — Blood wins
- Loaded p50 (us): Blood/Blood 460.6 [430.1..469.5] vs Go/Go 461.0 [402.6..486.8] — no clear difference
- CPU s/GB (direct up, sender+receiver): Blood/Blood 3.32 [3.31..3.45] vs Go/Go 5.15 [5.04..5.26] — Blood wins
- Idle RSS MiB (direct up, server+client): Blood/Blood 11.9 [11.8..12.0] vs Go/Go 81.5 [79.4..82.7] — Blood wins
- Peak RSS MiB (direct up, server+client): Blood/Blood 38.4 [38.4..38.4] vs Go/Go 97.9 [96.2..98.7] — Blood wins
- Binary size MiB: Blood/Blood 3.80 [3.80..3.80] vs Go/Go 22.00 [22.00..22.00] — Blood wins

## Details

- Command: `python3 benchmark/run.py`
- Date: 2026-12-27 18:53:51 UTC
- Payload: 256000000 bytes; 5 counted runs per pairing; one warm-up per pairing, not counted; pairing order rotated each round
- High load warning: no

Throughput is measured at the receiver from first to last payload byte. Every transfer verifies the payload byte-exact. MB/s is decimal (1,000,000 bytes). A winner is named only when the Go/Go and Blood/Blood min..max ranges do not overlap; otherwise "no clear difference".

## Throughput

| Workload | Pair | MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|
| tsnet up direct | go/go | 803.16 [743.84..823.80] | Blood wins |
| tsnet up direct | go/blood | 572.81 [566.08..579.85] |  |
| tsnet up direct | blood/go | 821.91 [501.29..837.79] |  |
| tsnet up direct | blood/blood | 929.82 [905.54..933.78] |  |
| tsnet down direct | go/go | 825.05 [767.13..836.58] | Blood wins |
| tsnet down direct | go/blood | 829.67 [338.26..845.88] |  |
| tsnet down direct | blood/go | 570.91 [550.19..576.78] |  |
| tsnet down direct | blood/blood | 922.64 [899.52..929.16] |  |
| tsnet up relay | go/go | 95.89 [85.26..98.77] | Blood wins |
| tsnet up relay | go/blood | 126.84 [123.36..135.52] |  |
| tsnet up relay | blood/go | 107.73 [106.04..112.20] |  |
| tsnet up relay | blood/blood | 176.10 [169.25..181.35] |  |
| tsnet down relay | go/go | 90.62 [78.71..98.24] | Blood wins |
| tsnet down relay | go/blood | 106.27 [97.80..108.54] |  |
| tsnet down relay | blood/go | 125.31 [118.41..127.61] |  |
| tsnet down relay | blood/blood | 175.43 [167.77..177.47] |  |

## Binary size

| Binary | Build flags | Stripped | Release bytes | Reported bytes | Size MiB |
|---|---|---|---|---|---|
| Go benchmark | `go build -trimpath -ldflags=-s -w` | yes (-s -w) | 23073031 | 23073031 | 22.00 |
| Blood benchmark | `blood build benchmark/blood --release` | yes (strip) | 3984208 | 3984200 | 3.80 |

## CPU seconds per GB

| Workload | Pair | Sender CPU s/GB | Receiver CPU s/GB | Go/Go vs Blood/Blood |
|---|---|---|---|---|
| tsnet up direct | go/go | 2.126 [2.090..2.188] | 3.020 [2.952..3.075] | sender: Blood wins; receiver: Blood wins |
| tsnet up direct | go/blood | 2.326 [2.293..2.353] | 4.734 [4.601..4.757] |  |
| tsnet up direct | blood/go | 2.344 [2.279..2.457] | 1.894 [1.862..1.917] |  |
| tsnet up direct | blood/blood | 1.661 [1.643..1.726] | 1.669 [1.658..1.720] |  |
| tsnet down direct | go/go | 2.125 [2.107..2.204] | 2.997 [2.963..3.115] | sender: Blood wins; receiver: Blood wins |
| tsnet down direct | go/blood | 2.352 [2.303..2.591] | 1.891 [1.869..2.144] |  |
| tsnet down direct | blood/go | 2.367 [2.350..2.443] | 4.791 [4.732..4.989] |  |
| tsnet down direct | blood/blood | 1.669 [1.653..1.731] | 1.668 [1.649..1.720] |  |
| tsnet up relay | go/go | 16.055 [15.762..16.134] | 17.680 [17.421..17.747] | sender: Blood wins; receiver: Blood wins |
| tsnet up relay | go/blood | 8.560 [8.150..8.743] | 15.703 [15.068..15.966] |  |
| tsnet up relay | blood/go | 12.562 [12.290..12.730] | 8.394 [8.327..8.439] |  |
| tsnet up relay | blood/blood | 6.335 [6.250..6.575] | 6.310 [6.118..6.400] |  |
| tsnet down relay | go/go | 15.679 [15.245..15.899] | 17.523 [17.421..17.758] | sender: Blood wins; receiver: Blood wins |
| tsnet down relay | go/blood | 12.526 [12.326..12.678] | 8.447 [8.375..8.498] |  |
| tsnet down relay | blood/go | 8.677 [8.501..8.972] | 15.743 [15.339..16.082] |  |
| tsnet down relay | blood/blood | 6.398 [6.343..6.618] | 6.280 [6.246..6.434] |  |

## Memory

| Workload | Pair | Server idle MiB | Client idle MiB | Server peak MiB | Client peak MiB | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|---|
| tsnet up direct | go/go | 40.9 [39.7..41.5] | 41.2 [39.1..41.3] | 49.4 [49.1..51.6] | 47.6 [46.0..49.0] | server: Blood wins; client: Blood wins |
| tsnet up direct | go/blood | 41.3 [38.4..41.4] | 5.9 [5.8..6.1] | 55.2 [50.8..57.3] | 19.2 [19.2..19.2] |  |
| tsnet up direct | blood/go | 5.9 [5.8..6.1] | 39.3 [37.8..41.2] | 19.2 [19.2..19.2] | 47.0 [44.2..48.6] |  |
| tsnet up direct | blood/blood | 5.9 [5.8..6.1] | 5.9 [5.9..6.1] | 19.2 [19.2..19.2] | 19.2 [19.2..19.2] |  |
| tsnet down direct | go/go | 40.6 [38.8..41.4] | 40.4 [39.7..41.3] | 48.5 [45.2..48.8] | 51.6 [49.8..52.7] | server: Blood wins; client: Blood wins |
| tsnet down direct | go/blood | 41.3 [40.4..43.4] | 5.9 [5.9..6.1] | 46.8 [46.2..47.0] | 19.2 [19.2..19.2] |  |
| tsnet down direct | blood/go | 5.9 [5.8..6.1] | 41.1 [39.6..41.3] | 19.2 [19.2..19.2] | 55.5 [53.4..55.8] |  |
| tsnet down direct | blood/blood | 6.1 [5.8..6.1] | 6.0 [5.9..6.1] | 19.2 [19.2..19.2] | 19.2 [19.2..19.2] |  |
| tsnet up relay | go/go | 37.3 [35.3..37.4] | 37.2 [35.2..37.3] | 47.2 [46.0..48.9] | 47.1 [44.5..49.2] | server: Blood wins; client: Blood wins |
| tsnet up relay | go/blood | 37.3 [35.2..39.3] | 6.0 [5.9..6.1] | 48.6 [47.2..50.8] | 19.2 [19.2..19.2] |  |
| tsnet up relay | blood/go | 6.0 [5.9..6.1] | 37.3 [35.2..39.4] | 19.2 [19.2..19.2] | 45.0 [43.1..45.4] |  |
| tsnet up relay | blood/blood | 6.0 [5.9..6.1] | 6.0 [5.9..6.0] | 19.2 [19.2..19.2] | 19.2 [19.2..19.2] |  |
| tsnet down relay | go/go | 37.4 [37.2..37.4] | 36.1 [33.9..37.3] | 47.2 [46.5..48.6] | 46.8 [44.9..48.5] | server: Blood wins; client: Blood wins |
| tsnet down relay | go/blood | 37.3 [37.0..39.4] | 6.0 [5.8..6.0] | 44.9 [44.7..45.0] | 19.2 [19.2..19.2] |  |
| tsnet down relay | blood/go | 6.0 [5.9..6.1] | 37.2 [35.2..37.3] | 19.2 [19.2..19.2] | 47.0 [46.7..51.2] |  |
| tsnet down relay | blood/blood | 6.0 [5.9..6.0] | 5.8 [5.8..6.1] | 19.2 [19.2..19.2] | 19.2 [19.2..19.2] |  |

## Delay

| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|
| delay/idle/direct | go/go | 110.6 [109.4..111.5] | 161.4 [157.5..165.0] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/direct | go/blood | 102.4 [101.7..103.3] | 166.3 [162.0..174.7] | - |  |
| delay/idle/direct | blood/go | 101.9 [101.7..102.4] | 164.5 [158.0..169.2] | - |  |
| delay/idle/direct | blood/blood | 99.7 [97.6..100.5] | 169.1 [160.4..171.7] | - |  |
| delay/loaded/direct | go/go | 461.0 [402.6..486.8] | 1234.9 [1047.4..1326.4] | 811.9 [809.5..812.0] | p50: no clear difference; p99: Blood wins; load: Blood wins |
| delay/loaded/direct | go/blood | 882.9 [767.7..1422.6] | 2633.6 [2281.6..2723.1] | 570.7 [560.9..572.8] |  |
| delay/loaded/direct | blood/go | 114.0 [108.3..149.8] | 679.6 [620.5..729.4] | 389.1 [380.6..614.1] |  |
| delay/loaded/direct | blood/blood | 460.6 [430.1..469.5] | 833.1 [687.8..861.1] | 914.6 [865.4..914.9] |  |
| delay/idle/relay | go/go | 196.2 [195.5..196.4] | 261.8 [257.6..267.9] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/relay | go/blood | 183.9 [182.9..186.3] | 253.0 [249.6..263.1] | - |  |
| delay/idle/relay | blood/go | 182.8 [182.6..184.6] | 253.4 [252.1..258.4] | - |  |
| delay/idle/relay | blood/blood | 177.7 [171.6..178.7] | 259.4 [253.1..263.5] | - |  |
| delay/loaded/relay | go/go | 403.5 [387.0..439.2] | 917.7 [872.1..1009.6] | 87.6 [84.1..89.4] | p50: Go wins; p99: Go wins; load: Blood wins |
| delay/loaded/relay | go/blood | 614.8 [591.4..629.9] | 1293.3 [1286.3..1424.6] | 117.7 [114.1..119.2] |  |
| delay/loaded/relay | blood/go | 358.4 [352.4..363.1] | 689.6 [681.3..698.9] | 101.8 [100.5..104.0] |  |
| delay/loaded/relay | blood/blood | 978.8 [955.1..1082.6] | 2155.2 [2074.8..2208.7] | 167.8 [166.7..170.0] |  |
