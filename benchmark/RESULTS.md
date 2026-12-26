# tsnet benchmark summary
- Commit: `bc4172ae0915528c8f20a2fc74512b2865e7a001` (dirty: false); Blood: `blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`; Go: `go1.27.5`; tailscale.com: `v1.107.0-pre.0.20261225165619-b3c6c8175794`
- CPU: AMD Ryzen 7 7735HS with Radeon Graphics; cores: 8; OS: Linux-6.12.122+deb13-amd64-x86_64-with-glibc2.41
- Load average before: `0.19 0.08 0.02`; after: `2.64 1.63 0.93`
- Upload (direct MB/s): Blood/Blood 782.3 [757.4..853.3] vs Go/Go 807.3 [747.3..876.2] — no clear difference
- Download (direct MB/s): Blood/Blood 845.5 [725.0..861.5] vs Go/Go 826.9 [760.2..830.9] — no clear difference
- Idle p50 (us): Blood/Blood 100.4 [99.8..101.1] vs Go/Go 113.1 [110.8..114.6] — Blood wins
- Loaded p50 (us): Blood/Blood 478.3 [458.8..587.9] vs Go/Go 402.6 [398.1..464.2] — no clear difference
- CPU s/GB (direct up, sender+receiver): Blood/Blood 3.69 [3.54..3.77] vs Go/Go 5.13 [4.93..5.19] — Blood wins
- Idle RSS MiB (direct up, server+client): Blood/Blood 12.5 [12.3..12.6] vs Go/Go 81.0 [78.9..84.3] — Blood wins
- Peak RSS MiB (direct up, server+client): Blood/Blood 41.4 [41.4..41.4] vs Go/Go 99.7 [94.9..101.9] — Blood wins
- Binary size MiB: Blood/Blood 3.98 [3.98..3.98] vs Go/Go 22.00 [22.00..22.00] — Blood wins

## Details

- Command: `python3 benchmark/run.py --out '<dir>'`
- Date: 2026-12-26 23:16:29 UTC
- Payload: 256000000 bytes; 5 counted runs per pairing; one warm-up per pairing, not counted; pairing order rotated each round
- High load warning: no

Throughput is measured at the receiver from first to last payload byte. Every transfer verifies the payload byte-exact. MB/s is decimal (1,000,000 bytes). A winner is named only when the Go/Go and Blood/Blood min..max ranges do not overlap; otherwise "no clear difference".

## Throughput

| Workload | Pair | MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|
| tsnet up direct | go/go | 807.34 [747.29..876.20] | no clear difference |
| tsnet up direct | go/blood | 571.84 [565.08..576.47] |  |
| tsnet up direct | blood/go | 784.06 [479.34..796.89] |  |
| tsnet up direct | blood/blood | 782.32 [757.42..853.30] |  |
| tsnet down direct | go/go | 826.87 [760.17..830.87] | no clear difference |
| tsnet down direct | go/blood | 754.38 [490.57..789.99] |  |
| tsnet down direct | blood/go | 567.76 [562.51..571.15] |  |
| tsnet down direct | blood/blood | 845.47 [724.96..861.47] |  |
| tsnet up relay | go/go | 91.63 [85.38..99.87] | Blood wins |
| tsnet up relay | go/blood | 126.09 [122.17..129.13] |  |
| tsnet up relay | blood/go | 110.52 [107.14..111.39] |  |
| tsnet up relay | blood/blood | 177.54 [170.14..183.94] |  |
| tsnet down relay | go/go | 99.62 [91.03..100.15] | Blood wins |
| tsnet down relay | go/blood | 109.34 [108.07..112.50] |  |
| tsnet down relay | blood/go | 127.02 [125.07..131.27] |  |
| tsnet down relay | blood/blood | 176.88 [166.27..179.26] |  |

## Binary size

| Binary | Build flags | Stripped | Release bytes | Reported bytes | Size MiB |
|---|---|---|---|---|---|
| Go benchmark | `go build -trimpath -ldflags=-s -w` | yes (-s -w) | 23073031 | 23073031 | 22.00 |
| Blood benchmark | `blood build benchmark/blood --release` | yes (strip) | 4168656 | 4168648 | 3.98 |

## CPU seconds per GB

| Workload | Pair | Sender CPU s/GB | Receiver CPU s/GB | Go/Go vs Blood/Blood |
|---|---|---|---|---|
| tsnet up direct | go/go | 2.088 [2.025..2.164] | 3.013 [2.905..3.044] | sender: Blood wins; receiver: Blood wins |
| tsnet up direct | go/blood | 2.398 [2.356..2.409] | 4.684 [4.629..4.704] |  |
| tsnet up direct | blood/go | 2.347 [2.288..2.398] | 1.970 [1.952..2.010] |  |
| tsnet up direct | blood/blood | 1.793 [1.758..1.838] | 1.901 [1.781..1.935] |  |
| tsnet down direct | go/go | 2.086 [2.045..2.177] | 2.994 [2.907..3.082] | sender: Blood wins; receiver: Blood wins |
| tsnet down direct | go/blood | 2.309 [2.274..2.413] | 1.971 [1.957..2.052] |  |
| tsnet down direct | blood/go | 2.413 [2.400..2.419] | 4.785 [4.749..4.843] |  |
| tsnet down direct | blood/blood | 1.791 [1.747..1.803] | 1.822 [1.768..1.910] |  |
| tsnet up relay | go/go | 15.711 [15.549..15.914] | 17.314 [17.302..17.561] | sender: Blood wins; receiver: Blood wins |
| tsnet up relay | go/blood | 8.679 [8.505..8.850] | 15.790 [15.490..16.136] |  |
| tsnet up relay | blood/go | 12.300 [12.176..12.526] | 8.444 [8.433..8.478] |  |
| tsnet up relay | blood/blood | 6.316 [6.170..6.526] | 6.389 [6.236..6.592] |  |
| tsnet down relay | go/go | 15.440 [15.331..15.871] | 17.302 [17.227..17.453] | sender: Blood wins; receiver: Blood wins |
| tsnet down relay | go/blood | 12.398 [12.192..12.445] | 8.382 [8.321..8.429] |  |
| tsnet down relay | blood/go | 8.639 [8.344..8.654] | 15.419 [15.056..15.678] |  |
| tsnet down relay | blood/blood | 6.330 [6.298..6.671] | 6.367 [6.300..6.618] |  |

## Memory

| Workload | Pair | Server idle MiB | Client idle MiB | Server peak MiB | Client peak MiB | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|---|
| tsnet up direct | go/go | 40.8 [37.8..43.0] | 41.1 [38.4..43.3] | 50.9 [50.8..53.8] | 48.2 [44.1..49.0] | server: Blood wins; client: Blood wins |
| tsnet up direct | go/blood | 41.3 [40.3..43.4] | 6.1 [6.0..6.3] | 54.9 [53.2..55.3] | 20.7 [20.7..20.7] |  |
| tsnet up direct | blood/go | 6.2 [6.1..6.3] | 41.3 [38.5..43.3] | 20.7 [20.7..20.7] | 47.0 [43.7..49.0] |  |
| tsnet up direct | blood/blood | 6.3 [6.0..6.3] | 6.2 [6.2..6.3] | 20.7 [20.7..20.7] | 20.7 [20.7..20.7] |  |
| tsnet down direct | go/go | 41.4 [40.8..43.2] | 41.2 [39.7..41.4] | 47.1 [46.7..49.1] | 51.4 [49.8..53.1] | server: Blood wins; client: Blood wins |
| tsnet down direct | go/blood | 41.3 [39.9..41.4] | 6.2 [6.0..6.3] | 48.8 [45.6..48.9] | 20.7 [20.7..20.7] |  |
| tsnet down direct | blood/go | 6.2 [6.0..6.3] | 40.5 [38.5..43.3] | 20.7 [20.7..20.7] | 56.5 [52.6..59.3] |  |
| tsnet down direct | blood/blood | 6.2 [6.0..6.2] | 6.2 [6.1..8.2] | 20.7 [20.7..20.7] | 20.7 [20.7..20.7] |  |
| tsnet up relay | go/go | 37.6 [35.5..39.4] | 37.1 [34.0..37.2] | 47.8 [46.5..48.7] | 47.3 [46.8..50.4] | server: Blood wins; client: Blood wins |
| tsnet up relay | go/blood | 37.3 [34.1..37.7] | 6.2 [6.2..6.2] | 49.1 [45.0..50.7] | 20.8 [20.7..20.8] |  |
| tsnet up relay | blood/go | 6.1 [6.0..6.2] | 37.1 [35.2..37.3] | 20.8 [20.7..20.8] | 43.1 [42.8..45.2] |  |
| tsnet up relay | blood/blood | 6.1 [6.0..6.3] | 6.1 [6.0..6.3] | 20.8 [20.7..20.8] | 20.8 [20.7..20.8] |  |
| tsnet down relay | go/go | 37.3 [35.4..38.8] | 37.3 [35.2..37.3] | 47.1 [44.9..48.7] | 47.2 [46.4..49.2] | server: Blood wins; client: Blood wins |
| tsnet down relay | go/blood | 37.3 [35.5..37.5] | 6.2 [6.0..6.2] | 44.7 [42.9..45.2] | 20.8 [20.8..20.8] |  |
| tsnet down relay | blood/go | 6.1 [6.0..6.3] | 37.1 [36.0..37.2] | 20.8 [20.8..20.8] | 48.9 [47.5..49.2] |  |
| tsnet down relay | blood/blood | 6.2 [6.0..6.3] | 6.2 [6.0..6.2] | 20.8 [20.8..20.8] | 20.8 [20.8..20.8] |  |

## Delay

| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|
| delay/idle/direct | go/go | 113.1 [110.8..114.6] | 161.7 [155.8..165.0] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/direct | go/blood | 102.6 [102.1..102.7] | 163.9 [161.9..171.2] | - |  |
| delay/idle/direct | blood/go | 102.3 [101.8..103.6] | 161.5 [158.9..167.8] | - |  |
| delay/idle/direct | blood/blood | 100.4 [99.8..101.1] | 167.5 [162.0..169.1] | - |  |
| delay/loaded/direct | go/go | 402.6 [398.1..464.2] | 1055.2 [1032.4..1286.3] | 818.3 [810.2..819.3] | p50: no clear difference; p99: Blood wins; load: no clear difference |
| delay/loaded/direct | go/blood | 965.5 [885.2..1045.8] | 2299.4 [2039.6..2559.3] | 558.6 [555.2..562.1] |  |
| delay/loaded/direct | blood/go | 295.7 [111.4..383.7] | 672.9 [642.7..708.4] | 585.5 [486.7..679.0] |  |
| delay/loaded/direct | blood/blood | 478.3 [458.8..587.9] | 837.7 [835.1..842.7] | 810.1 [799.5..819.1] |  |
| delay/idle/relay | go/go | 196.3 [195.1..197.6] | 262.9 [257.5..269.2] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/relay | go/blood | 183.7 [183.3..184.6] | 253.2 [252.3..261.8] | - |  |
| delay/idle/relay | blood/go | 184.2 [183.2..185.7] | 256.4 [247.5..269.5] | - |  |
| delay/idle/relay | blood/blood | 174.7 [170.3..177.1] | 259.3 [253.5..264.3] | - |  |
| delay/loaded/relay | go/go | 418.5 [382.5..428.0] | 931.4 [864.7..940.6] | 94.0 [82.8..94.0] | p50: Go wins; p99: Go wins; load: Blood wins |
| delay/loaded/relay | go/blood | 647.0 [637.0..698.8] | 1314.4 [1309.1..1587.4] | 120.8 [119.4..122.7] |  |
| delay/loaded/relay | blood/go | 355.4 [352.9..376.7] | 684.4 [681.0..729.8] | 102.9 [94.8..103.5] |  |
| delay/loaded/relay | blood/blood | 958.1 [936.2..1159.7] | 2278.1 [2134.3..2351.5] | 167.2 [164.5..170.7] |  |

## Failed runs

| Case | Pair | Error |
|---|---|---|
| delay/loaded/direct | go/blood | delay/loaded/direct/go/blood: want direct path, DERP carried 596455408 of 554510336 bytes (>5%) (via 'derp:1') |
