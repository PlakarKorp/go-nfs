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

// Command xdrgen generates Go code from XDR/RPC language specifications.
//
//	xdrgen -pkg nfs4 -o nfs4/xdr_gen.go spec1.x spec2.x
//
// It also writes nfs4/xdr_gen_test.go, which checks every type's codec.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/PlakarKorp/go-nfs/internal/xdrgen"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "xdrgen:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("xdrgen", flag.ContinueOnError)
	pkg := fs.String("pkg", "", "Go package name")
	out := fs.String("o", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pkg == "" || *out == "" || fs.NArg() == 0 {
		return fmt.Errorf("usage: xdrgen -pkg name -o file spec.x...")
	}
	var src strings.Builder
	for _, name := range fs.Args() {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		src.Write(b)
		src.WriteString("\n")
	}
	spec, err := xdrgen.Parse(src.String())
	if err != nil {
		return err
	}
	code, err := xdrgen.Generate(spec, *pkg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, code, 0o644); err != nil {
		return err
	}
	test, err := xdrgen.GenerateTests(spec, *pkg)
	if err != nil {
		return err
	}
	return os.WriteFile(strings.TrimSuffix(*out, ".go")+"_test.go", test, 0o644)
}
