// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Command vectors generates deterministic golden vectors for the Blood port
// from the real Tailscale Go packages.
//
// Run from the interop directory:
//
//	go run ./cmd/vectors
//
// Output files are written to ./vectors/*.json (override with -out).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

func main() {
	outDir := flag.String("out", "vectors", "output directory")
	flag.Parse()

	gens := []struct {
		name string
		fn   func() (any, error)
	}{
		{"keys.json", genKeys},
		{"controlbase.json", genControlbase},
		{"disco.json", genDisco},
		{"stun.json", genSTUN},
		{"derp.json", genDERP},
		{"wireguard.json", genWireguard},
		{"wireguard_hybrid.json", genWireguardHybrid},
		{"tailcfg.json", genTailcfg},
		{"tka.json", genTKA},
		{"ssh.json", genSSH},
		{"udprelay.json", genUDPRelay},
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("%v", err)
	}
	names := make([]string, 0, len(gens))
	docs := make(map[string][]byte, len(gens))
	for _, g := range gens {
		v, err := g.fn()
		if err != nil {
			fatalf("%s: %v", g.name, err)
		}
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			fatalf("%s: marshal: %v", g.name, err)
		}
		b = append(b, '\n')
		docs[g.name] = b
		names = append(names, g.name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(*outDir, name)
		if err := os.WriteFile(p, docs[name], 0o644); err != nil {
			fatalf("%s: %v", p, err)
		}
		fmt.Printf("wrote %s (%d bytes)\n", p, len(docs[name]))
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "vectors: "+format+"\n", args...)
	os.Exit(1)
}

// derive32 returns a deterministic 32-byte key from a label.
func derive32(label string) [32]byte {
	return sha256.Sum256([]byte("tsnet-blood-vectors/" + label))
}

func clamp25519(k [32]byte) [32]byte {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func hexBytes(b []byte) string { return hex.EncodeToString(b) }

func hex32(b [32]byte) string { return hex.EncodeToString(b[:]) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func raw32(hexStr string) [32]byte {
	b := mustHex(hexStr)
	var out [32]byte
	if len(b) != 32 {
		panic("raw32: wrong length")
	}
	copy(out[:], b)
	return out
}
