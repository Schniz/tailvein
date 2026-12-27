# tsnet benchmark summary
- Commit: `6a893ef8b662aa10e83a291bc3028003961d5421` (dirty: false); Blood: `blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`; Go: `go1.27.5`; tailscale.com: `v1.107.0-pre.0.20261225165619-b3c6c8175794`
- CPU: AMD Ryzen 7 7735HS with Radeon Graphics; cores: 8; OS: Linux-6.12.122+deb13-amd64-x86_64-with-glibc2.41
- Load average before: `0.55 0.33 0.34`; after: `2.32 1.26 0.82`
- Upload (direct MB/s): Blood/Blood 879.5 [870.9..883.6] vs Go/Go 772.3 [728.4..814.9] — Blood wins
- Download (direct MB/s): Blood/Blood 876.8 [853.2..883.1] vs Go/Go 791.7 [740.1..828.6] — Blood wins
- Idle p50 (us): Blood/Blood 100.8 [98.9..104.6] vs Go/Go 117.0 [115.8..119.9] — Blood wins
- Loaded p50 (us): Blood/Blood 435.9 [434.6..463.4] vs Go/Go 429.8 [414.9..479.3] — no clear difference
- CPU s/GB (direct up, sender+receiver): Blood/Blood 3.51 [3.50..3.53] vs Go/Go 5.36 [5.27..5.61] — Blood wins
- Idle RSS MiB (direct up, server+client): Blood/Blood 12.3 [12.1..12.5] vs Go/Go 82.4 [80.1..83.3] — Blood wins
- Peak RSS MiB (direct up, server+client): Blood/Blood 37.4 [37.4..37.4] vs Go/Go 98.7 [94.2..101.8] — Blood wins
- Binary size MiB: Blood/Blood 3.98 [3.98..3.98] vs Go/Go 22.00 [22.00..22.00] — Blood wins

## Details

- Command: `python3 benchmark/run.py --out '<dir>' (retry DERP fallback up to 9 times per direct case)`
- Date: 2026-12-27 01:56:40 UTC
- Payload: 256000000 bytes; 5 counted runs per pairing; one warm-up per pairing, not counted; pairing order rotated each round
- High load warning: no

Throughput is measured at the receiver from first to last payload byte. Every transfer verifies the payload byte-exact. MB/s is decimal (1,000,000 bytes). A winner is named only when the Go/Go and Blood/Blood min..max ranges do not overlap; otherwise "no clear difference".

## Throughput

| Workload | Pair | MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|
| tsnet up direct | go/go | 772.29 [728.36..814.95] | Blood wins |
| tsnet up direct | go/blood | 559.43 [553.89..560.49] |  |
| tsnet up direct | blood/go | 500.56 [354.03..810.42] |  |
| tsnet up direct | blood/blood | 879.51 [870.86..883.61] |  |
| tsnet down direct | go/go | 791.68 [740.09..828.63] | Blood wins |
| tsnet down direct | go/blood | 785.63 [494.63..793.94] |  |
| tsnet down direct | blood/go | 547.54 [541.79..549.77] |  |
| tsnet down direct | blood/blood | 876.75 [853.22..883.09] |  |
| tsnet up relay | go/go | 93.79 [87.76..94.86] | Blood wins |
| tsnet up relay | go/blood | 122.68 [115.34..126.99] |  |
| tsnet up relay | blood/go | 105.27 [101.53..106.48] |  |
| tsnet up relay | blood/blood | 170.20 [156.67..178.97] |  |
| tsnet down relay | go/go | 95.40 [88.33..97.51] | Blood wins |
| tsnet down relay | go/blood | 98.93 [97.24..102.87] |  |
| tsnet down relay | blood/go | 120.79 [117.00..128.17] |  |
| tsnet down relay | blood/blood | 170.77 [165.80..172.29] |  |

## Binary size

| Binary | Build flags | Stripped | Release bytes | Reported bytes | Size MiB |
|---|---|---|---|---|---|
| Go benchmark | `go build -trimpath -ldflags=-s -w` | yes (-s -w) | 23073031 | 23073031 | 22.00 |
| Blood benchmark | `blood build benchmark/blood --release` | yes (strip) | 4168400 | 4168392 | 3.98 |

## CPU seconds per GB

| Workload | Pair | Sender CPU s/GB | Receiver CPU s/GB | Go/Go vs Blood/Blood |
|---|---|---|---|---|
| tsnet up direct | go/go | 2.203 [2.141..2.310] | 3.157 [3.114..3.296] | sender: Blood wins; receiver: Blood wins |
| tsnet up direct | go/blood | 2.440 [2.430..2.448] | 4.822 [4.803..4.855] |  |
| tsnet up direct | blood/go | 2.357 [2.317..2.480] | 1.971 [1.926..2.020] |  |
| tsnet up direct | blood/blood | 1.749 [1.737..1.752] | 1.762 [1.759..1.776] |  |
| tsnet down direct | go/go | 2.179 [2.133..2.275] | 3.131 [3.069..3.166] | sender: Blood wins; receiver: Blood wins |
| tsnet down direct | go/blood | 2.427 [2.331..2.731] | 2.003 [1.957..2.289] |  |
| tsnet down direct | blood/go | 2.487 [2.447..2.495] | 5.009 [4.989..5.084] |  |
| tsnet down direct | blood/blood | 1.739 [1.735..1.782] | 1.761 [1.752..1.803] |  |
| tsnet up relay | go/go | 15.796 [15.587..16.368] | 17.890 [17.801..18.215] | sender: Blood wins; receiver: Blood wins |
| tsnet up relay | go/blood | 8.830 [8.622..9.302] | 16.054 [15.630..16.567] |  |
| tsnet up relay | blood/go | 12.816 [12.574..13.160] | 8.547 [8.536..8.677] |  |
| tsnet up relay | blood/blood | 6.599 [6.365..7.125] | 6.554 [6.373..6.919] |  |
| tsnet down relay | go/go | 16.088 [15.926..16.454] | 17.959 [17.662..18.086] | sender: Blood wins; receiver: Blood wins |
| tsnet down relay | go/blood | 12.922 [12.828..13.151] | 8.649 [8.580..8.707] |  |
| tsnet down relay | blood/go | 8.972 [8.553..9.190] | 16.215 [15.563..16.524] |  |
| tsnet down relay | blood/blood | 6.627 [6.545..6.796] | 6.593 [6.523..6.684] |  |

## Memory

| Workload | Pair | Server idle MiB | Client idle MiB | Server peak MiB | Client peak MiB | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|---|
| tsnet up direct | go/go | 41.4 [41.0..43.4] | 41.3 [38.4..41.7] | 53.0 [50.6..53.3] | 46.7 [43.6..48.6] | server: Blood wins; client: Blood wins |
| tsnet up direct | go/blood | 40.3 [39.3..43.4] | 6.2 [6.1..6.4] | 53.3 [52.2..55.3] | 18.7 [18.7..18.7] |  |
| tsnet up direct | blood/go | 6.2 [6.1..6.3] | 41.3 [40.3..41.4] | 18.7 [18.7..18.7] | 46.9 [43.9..49.0] |  |
| tsnet up direct | blood/blood | 6.1 [6.1..6.3] | 6.2 [6.0..6.3] | 18.7 [18.7..18.7] | 18.7 [18.7..18.7] |  |
| tsnet down direct | go/go | 41.5 [41.4..43.6] | 40.4 [38.3..43.4] | 45.8 [42.9..47.1] | 50.7 [47.9..51.2] | server: Blood wins; client: Blood wins |
| tsnet down direct | go/blood | 40.0 [38.6..41.4] | 6.0 [6.0..6.1] | 46.5 [44.0..48.0] | 18.7 [18.7..18.7] |  |
| tsnet down direct | blood/go | 6.1 [6.0..6.3] | 40.1 [38.0..41.3] | 18.7 [18.7..18.7] | 57.0 [54.4..59.5] |  |
| tsnet down direct | blood/blood | 6.3 [6.0..6.3] | 6.2 [6.0..6.2] | 18.7 [18.7..18.7] | 18.7 [18.7..18.7] |  |
| tsnet up relay | go/go | 37.4 [36.6..37.5] | 37.1 [35.1..37.2] | 46.7 [46.4..47.6] | 46.9 [46.2..47.1] | server: Blood wins; client: Blood wins |
| tsnet up relay | go/blood | 37.3 [35.3..37.3] | 6.2 [6.1..6.3] | 49.1 [48.5..51.2] | 18.7 [18.7..18.7] |  |
| tsnet up relay | blood/go | 6.1 [6.0..6.3] | 37.2 [34.5..37.3] | 18.7 [18.7..18.7] | 44.7 [43.0..45.0] |  |
| tsnet up relay | blood/blood | 6.2 [6.0..6.3] | 6.2 [6.0..6.2] | 18.7 [18.7..18.7] | 18.7 [18.7..18.7] |  |
| tsnet down relay | go/go | 37.3 [36.2..39.3] | 36.4 [35.2..37.3] | 46.8 [46.4..48.8] | 48.5 [46.2..49.3] | server: Blood wins; client: Blood wins |
| tsnet down relay | go/blood | 37.3 [35.6..39.3] | 6.2 [6.0..6.2] | 44.9 [41.8..45.2] | 18.7 [18.7..18.7] |  |
| tsnet down relay | blood/go | 6.1 [6.0..8.1] | 37.2 [35.2..37.3] | 18.7 [18.7..18.7] | 48.1 [46.0..50.9] |  |
| tsnet down relay | blood/blood | 6.2 [6.0..6.3] | 6.1 [6.1..6.2] | 18.7 [18.7..18.7] | 18.7 [18.7..18.7] |  |

## Delay

| Case | Pair | p50 us median [min..max] | p99 us median [min..max] | Load MB/s median [min..max] | Go/Go vs Blood/Blood |
|---|---|---|---|---|---|
| delay/idle/direct | go/go | 117.0 [115.8..119.9] | 169.4 [165.3..178.4] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/direct | go/blood | 103.7 [102.8..104.5] | 170.0 [166.0..172.5] | - |  |
| delay/idle/direct | blood/go | 103.8 [103.2..104.0] | 166.3 [161.4..170.7] | - |  |
| delay/idle/direct | blood/blood | 100.8 [98.9..104.6] | 174.2 [168.5..178.9] | - |  |
| delay/loaded/direct | go/go | 429.8 [414.9..479.3] | 1188.9 [1068.3..1316.4] | 779.5 [770.2..784.6] | p50: no clear difference; p99: Blood wins; load: Blood wins |
| delay/loaded/direct | go/blood | 884.5 [799.3..1211.8] | 2584.5 [1883.1..2692.8] | 542.7 [541.8..550.0] |  |
| delay/loaded/direct | blood/go | 377.3 [131.8..402.1] | 696.1 [678.7..709.0] | 633.4 [508.4..700.6] |  |
| delay/loaded/direct | blood/blood | 435.9 [434.6..463.4] | 689.6 [611.4..812.7] | 827.0 [811.3..863.9] |  |
| delay/idle/relay | go/go | 206.9 [206.5..208.9] | 275.4 [269.9..496.4] | - | p50: Blood wins; p99: no clear difference |
| delay/idle/relay | go/blood | 191.0 [189.7..192.2] | 268.2 [259.6..271.7] | - |  |
| delay/idle/relay | blood/go | 191.1 [190.6..192.4] | 267.7 [262.2..273.3] | - |  |
| delay/idle/relay | blood/blood | 177.9 [177.3..178.8] | 271.3 [265.9..274.1] | - |  |
| delay/loaded/relay | go/go | 425.2 [421.1..478.5] | 947.2 [925.0..1020.7] | 93.2 [92.4..93.6] | p50: Go wins; p99: Go wins; load: Blood wins |
| delay/loaded/relay | go/blood | 641.7 [590.7..661.0] | 1386.0 [1363.3..1396.4] | 117.1 [115.3..120.2] |  |
| delay/loaded/relay | blood/go | 338.8 [337.1..355.7] | 683.4 [676.3..715.4] | 88.4 [87.5..99.0] |  |
| delay/loaded/relay | blood/blood | 1182.0 [994.2..1237.1] | 2336.5 [2155.3..2428.0] | 171.4 [165.8..171.7] |  |
