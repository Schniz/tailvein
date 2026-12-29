# TAILVEIN title video

10-second loop, 1920×1080, 60 fps, silent. Rendered with [Bloodshot](https://github.com/anomalyco/bloodshot) (macOS, Apple silicon).
Shader credits: [GLSL-NOTICES.md](GLSL-NOTICES.md).

## Reproduce

Run from this directory. `B` is a new Bloodshot checkout.

```zsh
T=$PWD
B=$HOME/bloodshot-tailvein
git clone https://github.com/anomalyco/bloodshot $B
git -C $B checkout ee284e0a95e7ba882e5f33bc2dd750c765b83df2
(cd $B && ./scripts/bloodshot setup)

mkdir -p $B/src/examples/flagship/study
cp tailvein.blood $B/src/examples/flagship/
cp study.blood $B/src/examples/flagship/study/main.blood
cp coat.blood $B/src/examples/flagship/study/
(cd $B && ./scripts/bloodshot build tailvein && ./scripts/bloodshot build study)

# Needs about 5 GB for raw frames.
mkdir -p out/hd && cp art.jpg out/ && cd out
$B/target/tailvein --stills . --at f180,f210,f240,f243 --size 1920x1080 --scale 1
for w in {0..7}; do $B/target/study $w hd & done; wait
$B/target/study TAILVEIN.mp4 finish
cd $T
```
