/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	// The last line of a file needs no newline: files are joined with one.
	a := write(t, dir, "a.x", "const MAXN = 4;\n%pass-through\ntypedef int ids<MAXN>;")
	b := write(t, dir, "b.x", "%first line\nstruct pair { ids x; int y; };\n")
	out := filepath.Join(dir, "pair_gen.go")
	if err := run([]string{"-pkg", "pair", "-o", out, a, b}); err != nil {
		t.Fatal(err)
	}
	code, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	test, err := os.ReadFile(filepath.Join(dir, "pair_gen_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"package pair", "const MAXN = 4", "type Ids []int32", "type Pair struct"} {
		if !strings.Contains(string(code), want) {
			t.Errorf("code lacks %q", want)
		}
	}
	for _, want := range []string{"package pair", "func TestXDRCodecs", `t.Run("pair"`} {
		if !strings.Contains(string(test), want) {
			t.Errorf("test lacks %q", want)
		}
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	good := write(t, dir, "good.x", "const A = 1;")
	bad := write(t, dir, "bad.x", "const A = ;")
	undef := write(t, dir, "undef.x", "typedef t x;")
	// Code generates, but no test value exists for a union without arms.
	armless := write(t, dir, "armless.x", "union e switch (int d) { }; struct s { e x; };")
	if err := os.Mkdir(filepath.Join(dir, "taken_test.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.go")

	tests := []struct {
		name    string
		args    []string
		want    string
		written bool // whether out.go is left behind
	}{
		{"unknown flag", []string{"-bogus"}, "flag provided but not defined", false},
		{"no arguments", nil, "usage:", false},
		{"no package", []string{"-o", out, good}, "usage:", false},
		{"no output", []string{"-pkg", "p", good}, "usage:", false},
		{"no spec", []string{"-pkg", "p", "-o", out}, "usage:", false},
		{"missing spec", []string{"-pkg", "p", "-o", out, filepath.Join(dir, "missing.x")}, "missing.x", false},
		{"syntax error", []string{"-pkg", "p", "-o", out, bad}, `invalid number ";"`, false},
		{"undefined type", []string{"-pkg", "p", "-o", out, undef}, "undefined type t", false},
		{"unwritable code", []string{"-pkg", "p", "-o", filepath.Join(dir, "nodir", "out.go"), good}, "nodir", false},
		{"no test values", []string{"-pkg", "p", "-o", out, armless}, "union e has no arm", true},
		{"unwritable test", []string{"-pkg", "p", "-o", filepath.Join(dir, "taken.go"), good}, "taken_test.go", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.Remove(out); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			err := run(tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error containing %q", err, tt.want)
			}
			if _, err := os.Stat(out); errors.Is(err, fs.ErrNotExist) == tt.written {
				t.Fatalf("out.go written: %v, want %v", err == nil, tt.written)
			}
		})
	}
}

func TestMain(m *testing.M) {
	if os.Getenv("XDRGEN_TEST_MAIN") == "1" {
		os.Args = append([]string{"xdrgen"}, strings.Fields(os.Getenv("XDRGEN_TEST_ARGS"))...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestMainExitStatus(t *testing.T) {
	dir := t.TempDir()
	spec := write(t, dir, "s.x", "const A = 1;")
	tests := []struct {
		name   string
		args   string
		code   int
		stderr string
	}{
		{"success", "-pkg p -o " + filepath.Join(dir, "s.go") + " " + spec, 0, ""},
		{"failure", "-pkg p", 1, "xdrgen: usage: xdrgen -pkg name -o file spec.x...\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), "XDRGEN_TEST_MAIN=1", "XDRGEN_TEST_ARGS="+tt.args)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tt.code || stderr.String() != tt.stderr {
				t.Fatalf("exit %d, stderr %q; want %d, %q", code, stderr.String(), tt.code, tt.stderr)
			}
		})
	}
}

// TestMainInProcess runs main itself where the exit status allows it.
func TestMainInProcess(t *testing.T) {
	dir := t.TempDir()
	spec := write(t, dir, "s.x", "const A = 1;")
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })
	os.Args = []string{"xdrgen", "-pkg", "p", "-o", filepath.Join(dir, "s.go"), spec}
	main()
	if _, err := os.Stat(filepath.Join(dir, "s_test.go")); err != nil {
		t.Fatal(err)
	}
}
