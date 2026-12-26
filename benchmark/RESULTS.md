# tsnet benchmark summary
- Commit: `32ee90b83754a4a6d84f7ef32053cb4ae1bf9970` (dirty: false); Blood: `blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`; Go: `go1.27.5`; tailscale.com: `v1.107.0-pre.0.20261225165619-b3c6c8175794`
- CPU: AMD Ryzen 7 7735HS with Radeon Graphics; cores: 8; OS: Linux-6.12.122+deb13-amd64-x86_64-with-glibc2.41
- Load average before: `0.14 0.03 0.01`; after: `1.98 1.45 0.87`
- Upload (direct MB/s): Blood/Blood 274.8 [201.7..280.8] vs Go/Go 810.5 [788.6..860.7] — Go wins
- Download (direct MB/s): Blood/Blood 280.9 [210.3..282.1] vs Go/Go 787.8 [768.2..855.2] — Go wins
- Idle p50 (us): Blood/Blood 102.2 [101.4..105.0] vs Go/Go 112.1 [111.9..113.1] — Blood wins
- Loaded p50 (us): Blood/Blood 708.2 [252.4..727.8] vs Go/Go 409.7 [408.5..460.2] — no clear difference
- CPU s/GB (direct up, sender+receiver): Blood/Blood 7.51 [7.40..7.78] vs Go/Go 5.08 [5.05..5.11] — Go wins
- Idle RSS MiB (direct up, server+client): Blood/Blood 12.0 [11.6..12.1] vs Go/Go 81.8 [79.6..82.7] — Blood wins
- Peak RSS MiB (direct up, server+client): Blood/Blood 39.6 [39.6..39.6] vs Go/Go 99.2 [98.8..101.5] — Blood wins
- Binary size MiB: Blood/Blood 3.80 [3.80..3.80] vs Go/Go 22.00 [22.00..22.00] — Blood wins

## Details

- Command: `python3 benchmark/run.py --out '<dir>'`
- Date: 2026-12-26 12:58:11 UTC
- Payload: 256000000 bytes; 5 counted runs per pairing; one warm-up per pairing, not counted; pairing order rotated each round
- High load warning: no

Throughput is measured at the receiver from first to last payload byte. Every transfer verifies the payload byte-exact. MB/s is decimal (1,000,000 bytes). A winner is named only when the Go/Go and Blood/Blood min..max ranges do not overlap; otherwise "no clear difference".

## Throughput

| Workload | Pair | MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|
| tsnet up direct | go/go | 810.49 [788.64..860.70] | Go wins |
| tsnet up direct | go/blood | 234.90 [226.91..235.73] |  |
| tsnet up direct | blood/go | 233.61 [197.84..284.70] |  |
| tsnet up direct | blood/blood | 274.77 [201.74..280.75] |  |
| tsnet down direct | go/go | 787.78 [768.22..855.24] | Go wins |
| tsnet down direct | go/blood | 234.07 [233.48..288.36] |  |
| tsnet down direct | blood/go | 234.66 [232.82..237.24] |  |
| tsnet down direct | blood/blood | 280.89 [210.29..282.14] |  |
| tsnet up relay | go/go | 97.99 [92.31..100.55] | Blood wins |
| tsnet up relay | go/blood | 139.12 [131.71..143.43] |  |
| tsnet up relay | blood/go | 119.40 [117.17..119.93] |  |
| tsnet up relay | blood/blood | 165.44 [147.93..168.71] |  |
| tsnet down relay | go/go | 92.94 [91.69..99.69] | Blood wins |
| tsnet down relay | go/blood | 118.42 [106.71..121.01] |  |
| tsnet down relay | blood/go | 139.89 [133.37..143.01] |  |
| tsnet down relay | blood/blood | 149.55 [141.36..153.38] |  |

## Binary size

| Binary | Build flags | Stripped | Release bytes | Reported bytes | Size MiB |
|---|---|---|---|---|---|
| Go benchmark | `go build -trimpath -ldflags=-s -w` | yes (-s -w) | 23073031 | 23073031 | 22.00 |
| Blood benchmark | `blood build benchmark/blood --release` | yes (strip) | 3989256 | 3989256 | 3.80 |

## CPU seconds per GB

| Workload | Pair | Sender CPU s/GB | Receiver CPU s/GB | Go/Go vs Blood/Blood |
|---|---|---|---|---|
| tsnet up direct | go/go | 2.072 [2.041..2.104] | 3.006 [2.981..3.041] | sender: Go wins; receiver: Go wins |
| tsnet up direct | go/blood | 4.292 [4.281..4.344] | 9.269 [9.211..9.473] |  |
| tsnet up direct | blood/go | 3.233 [3.128..3.259] | 2.860 [2.819..2.872] |  |
| tsnet up direct | blood/blood | 3.767 [3.690..3.892] | 3.740 [3.702..3.885] |  |
| tsnet down direct | go/go | 2.077 [2.015..2.119] | 2.989 [2.972..3.094] | sender: Go wins; receiver: Go wins |
| tsnet down direct | go/blood | 3.163 [3.133..3.183] | 2.850 [2.826..2.861] |  |
| tsnet down direct | blood/go | 4.298 [4.247..4.329] | 9.242 [9.178..9.317] |  |
| tsnet down direct | blood/blood | 3.691 [3.674..3.939] | 3.694 [3.677..3.916] |  |
| tsnet up relay | go/go | 15.588 [15.510..15.915] | 17.421 [17.322..17.738] | sender: Blood wins; receiver: Blood wins |
| tsnet up relay | go/blood | 7.006 [6.875..7.270] | 15.058 [14.857..15.682] |  |
| tsnet up relay | blood/go | 12.114 [12.003..12.252] | 7.053 [6.998..7.080] |  |
| tsnet up relay | blood/blood | 5.874 [5.855..6.018] | 5.259 [5.236..5.339] |  |
| tsnet down relay | go/go | 15.463 [15.391..15.525] | 17.127 [17.065..17.326] | sender: Blood wins; receiver: Blood wins |
| tsnet down relay | go/blood | 12.096 [11.901..12.279] | 6.988 [6.954..7.039] |  |
| tsnet down relay | blood/go | 6.996 [6.866..7.194] | 14.886 [14.677..15.459] |  |
| tsnet down relay | blood/blood | 5.993 [5.922..6.040] | 5.312 [5.305..5.358] |  |

## Memory

| Workload | Pair | Server idle MiB | Client idle MiB | Server peak MiB | Client peak MiB | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|---|
| tsnet up direct | go/go | 41.4 [39.4..43.4] | 40.3 [37.7..41.4] | 51.1 [50.3..55.3] | 47.7 [46.2..48.8] | server: Blood wins; client: Blood wins |
| tsnet up direct | go/blood | 41.2 [39.3..41.4] | 5.9 [5.8..6.0] | 53.1 [52.8..55.0] | 19.8 [19.8..19.8] |  |
| tsnet up direct | blood/go | 5.9 [5.9..6.0] | 41.3 [38.9..41.4] | 19.8 [19.8..19.8] | 46.2 [45.8..48.8] |  |
| tsnet up direct | blood/blood | 6.0 [5.8..6.1] | 6.0 [5.8..6.1] | 19.8 [19.8..19.8] | 19.8 [19.8..19.8] |  |
| tsnet down direct | go/go | 41.3 [40.4..41.4] | 41.3 [41.2..43.3] | 48.8 [46.2..51.1] | 53.1 [50.6..53.3] | server: Blood wins; client: Blood wins |
| tsnet down direct | go/blood | 40.5 [39.3..43.4] | 6.0 [5.8..6.1] | 46.4 [45.1..46.9] | 19.8 [19.8..19.8] |  |
| tsnet down direct | blood/go | 6.0 [5.8..6.1] | 40.7 [39.4..43.6] | 19.8 [19.8..19.8] | 53.0 [52.0..53.5] |  |
| tsnet down direct | blood/blood | 6.0 [5.8..6.0] | 5.9 [5.8..6.1] | 19.8 [19.8..19.8] | 19.8 [19.8..19.8] |  |
| tsnet up relay | go/go | 37.3 [35.3..38.7] | 37.2 [37.2..37.2] | 46.8 [46.1..48.6] | 46.8 [45.0..46.9] | server: Blood wins; client: Blood wins |
| tsnet up relay | go/blood | 37.3 [35.2..39.4] | 5.8 [5.7..6.1] | 47.1 [46.6..51.2] | 19.8 [19.8..19.8] |  |
| tsnet up relay | blood/go | 5.8 [5.8..6.0] | 37.1 [36.0..37.2] | 19.8 [19.8..19.8] | 44.7 [43.1..44.8] |  |
| tsnet up relay | blood/blood | 5.9 [5.8..6.1] | 5.9 [5.8..6.0] | 19.8 [19.8..19.8] | 19.8 [19.8..19.8] |  |
| tsnet down relay | go/go | 37.3 [37.3..39.3] | 37.1 [35.2..39.3] | 46.8 [46.3..47.1] | 47.1 [46.1..49.6] | server: Blood wins; client: Blood wins |
| tsnet down relay | go/blood | 37.2 [34.5..39.4] | 5.9 [5.7..6.0] | 45.0 [43.0..45.2] | 19.8 [19.8..19.8] |  |
| tsnet down relay | blood/go | 5.9 [5.8..6.0] | 37.2 [35.2..37.2] | 19.8 [19.8..19.8] | 48.9 [48.3..51.0] |  |
| tsnet down relay | blood/blood | 6.0 [5.8..6.1] | 5.9 [5.8..6.0] | 19.8 [19.8..19.9] | 19.8 [19.8..19.9] |  |

## Delay

| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|
| delay/idle/direct | go/go | 112.1 [111.9..113.1] | 160.9 [159.6..162.3] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/direct | go/blood | 104.8 [102.9..105.6] | 168.0 [163.0..170.1] | - |  |
| delay/idle/direct | blood/go | 104.3 [103.4..104.6] | 160.5 [157.5..167.7] | - |  |
| delay/idle/direct | blood/blood | 102.2 [101.4..105.0] | 172.8 [159.3..176.7] | - |  |
| delay/loaded/direct | go/go | 409.7 [408.5..460.2] | 1161.8 [1110.0..1270.4] | 810.1 [808.8..827.0] | p50: no clear difference; p99: Blood wins; load: Go wins |
| delay/loaded/direct | go/blood | 829.1 [827.2..831.7] | 1440.0 [1381.1..1442.2] | 228.7 [227.9..228.8] |  |
| delay/loaded/direct | blood/go | 105.5 [105.3..110.1] | 756.9 [737.2..789.5] | 178.4 [159.8..215.2] |  |
| delay/loaded/direct | blood/blood | 708.2 [252.4..727.8] | 885.2 [758.9..914.5] | 241.6 [223.9..269.4] |  |
| delay/idle/relay | go/go | 195.5 [194.8..198.0] | 258.1 [252.7..269.6] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/relay | go/blood | 187.0 [185.5..189.2] | 267.9 [250.9..269.2] | - |  |
| delay/idle/relay | blood/go | 186.7 [185.9..188.1] | 258.5 [253.5..270.6] | - |  |
| delay/idle/relay | blood/blood | 181.1 [173.4..181.4] | 260.8 [254.7..265.7] | - |  |
| delay/loaded/relay | go/go | 388.5 [386.1..408.3] | 910.3 [897.6..924.5] | 90.6 [90.1..90.8] | p50: Go wins; p99: Go wins; load: Blood wins |
| delay/loaded/relay | go/blood | 658.1 [631.4..686.9] | 1345.5 [1323.3..1453.8] | 132.5 [129.1..135.7] |  |
| delay/loaded/relay | blood/go | 346.3 [342.7..349.0] | 677.9 [658.8..679.8] | 113.3 [111.8..114.0] |  |
| delay/loaded/relay | blood/blood | 1112.6 [897.1..1126.7] | 1479.9 [1385.5..1563.6] | 168.8 [164.6..171.4] |  |
