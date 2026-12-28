// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package interop

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVectorsReproducible(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "vectors")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/vectors")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build vectors: %v\n%s", err, out)
	}
	dir1 := filepath.Join(t.TempDir(), "run1")
	dir2 := filepath.Join(t.TempDir(), "run2")
	for _, dir := range []string{dir1, dir2} {
		out, err := exec.Command(bin, "-out", dir).CombinedOutput()
		if err != nil {
			t.Fatalf("vectors -out %s: %v\n%s", dir, err, out)
		}
	}
	entries, err := os.ReadDir(dir1)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 10 {
		t.Fatalf("got %d vector files, want 10", len(entries))
	}
	for _, ent := range entries {
		name := ent.Name()
		b1, err := os.ReadFile(filepath.Join(dir1, name))
		if err != nil {
			t.Fatal(err)
		}
		b2, err := os.ReadFile(filepath.Join(dir2, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Errorf("%s differs between two generator runs", name)
		}
		committed, err := os.ReadFile(filepath.Join("vectors", name))
		if err != nil {
			t.Errorf("committed vector %s missing: %v", name, err)
			continue
		}
		if !bytes.Equal(b1, committed) {
			t.Errorf("committed vector %s differs from generator output; run go run ./cmd/vectors", name)
		}
	}
}
