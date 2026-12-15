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

package xdrgen

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []any
	}{
		{"empty", "", nil},
		{"constants", "const A = 0x10;\nconst B = -1;\nconst C = A;\nconst D = 0xFFFFFFFFFFFFFFFF;\nconst E = 010;",
			[]any{&Const{"A", "0x10"}, &Const{"B", "-1"}, &Const{"C", "A"}, &Const{"D", "0xFFFFFFFFFFFFFFFF"}, &Const{"E", "010"}}},
		{"comments and pass-through", "%#include <a.h>\n/* one\n * two */ const A = 1; // tail\n%pass\n\tconst B = 2;\r\n/* unterminated",
			[]any{&Const{"A", "1"}, &Const{"B", "2"}}},
		{"scalar typedefs",
			"typedef int a; typedef long b; typedef unsigned int c; typedef unsigned long d; typedef unsigned e;" +
				"typedef hyper f; typedef unsigned hyper g; typedef float h; typedef double i; typedef bool j; typedef k l;",
			[]any{
				&Decl{Name: "a", Kind: KindInt}, &Decl{Name: "b", Kind: KindInt},
				&Decl{Name: "c", Kind: KindUint}, &Decl{Name: "d", Kind: KindUint}, &Decl{Name: "e", Kind: KindUint},
				&Decl{Name: "f", Kind: KindHyper}, &Decl{Name: "g", Kind: KindUhyper},
				&Decl{Name: "h", Kind: KindFloat}, &Decl{Name: "i", Kind: KindDouble}, &Decl{Name: "j", Kind: KindBool},
				&Decl{Name: "l", Kind: KindNamed, Named: "k"},
			}},
		{"array typedefs",
			"typedef opaque a[4]; typedef opaque b<>; typedef string c<N>; typedef int d[N]; typedef int e<8>; typedef int *f;" +
				"typedef enum k g; typedef struct s h; typedef union u i;",
			[]any{
				&Decl{Name: "a", Kind: KindOpaque, Array: Fixed, Size: "4"},
				&Decl{Name: "b", Kind: KindOpaque, Array: Variable},
				&Decl{Name: "c", Kind: KindString, Array: Variable, Size: "N"},
				&Decl{Name: "d", Kind: KindInt, Array: Fixed, Size: "N"},
				&Decl{Name: "e", Kind: KindInt, Array: Variable, Size: "8"},
				&Decl{Name: "f", Kind: KindInt, Array: Optional},
				&Decl{Name: "g", Kind: KindNamed, Named: "k"},
				&Decl{Name: "h", Kind: KindNamed, Named: "s"},
				&Decl{Name: "i", Kind: KindNamed, Named: "u"},
			}},
		{"enum", "enum e { A = 1, B = A };",
			[]any{&Enum{"e", []EnumValue{{"A", "1"}, {"B", "A"}}}}},
		{"struct", "struct s { int a; s *next; };",
			[]any{&Struct{"s", []Decl{{Name: "a", Kind: KindInt}, {Name: "next", Kind: KindNamed, Named: "s", Array: Optional}}}}},
		{"empty struct", "struct s { };", []any{&Struct{Name: "s"}}},
		{"union", "union u switch (unsigned int d) { case 1: case 2: int a; case 3: void; default: hyper h; };",
			[]any{&Union{
				Name: "u", Disc: Decl{Name: "d", Kind: KindUint},
				Arms:    []Arm{{[]string{"1", "2"}, Decl{Name: "a", Kind: KindInt}}, {[]string{"3"}, Decl{Kind: KindVoid}}},
				Default: &Decl{Name: "h", Kind: KindHyper},
			}}},
		{"inline definitions are hoisted",
			"struct s { enum { A = 1 } e; struct { int x; } t; union switch (bool b) { case TRUE: void; } u; };",
			[]any{
				&Enum{"s_anon1", []EnumValue{{"A", "1"}}},
				&Struct{"s_anon2", []Decl{{Name: "x", Kind: KindInt}}},
				&Union{Name: "s_anon3", Disc: Decl{Name: "b", Kind: KindBool}, Arms: []Arm{{[]string{"TRUE"}, Decl{Kind: KindVoid}}}},
				&Struct{"s", []Decl{
					{Name: "e", Kind: KindNamed, Named: "s_anon1"},
					{Name: "t", Kind: KindNamed, Named: "s_anon2"},
					{Name: "u", Kind: KindNamed, Named: "s_anon3"},
				}},
			}},
		{"program",
			"program P { version V1 { void NULL(void) = 0; res GET(int, s) = 1; } = 1; version V2 { } = 2; } = 0x20000001;",
			[]any{&Program{Name: "P", Number: "0x20000001", Versions: []Version{
				{Name: "V1", Number: "1", Procs: []Proc{
					{Name: "NULL", Number: "0", Result: Decl{Kind: KindVoid}},
					{Name: "GET", Number: "1", Result: Decl{Kind: KindNamed, Named: "res"},
						Args: []Decl{{Kind: KindInt}, {Kind: KindNamed, Named: "s"}}},
				}},
				{Name: "V2", Number: "2"},
			}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(spec.Defs, tt.want) {
				t.Fatalf("got %#v\nwant %#v", spec.Defs, tt.want)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		src  string
		want string
	}{
		{"foo", `line 1: unexpected "foo"`},
		{"\n/*\n*/ ;", `line 3: unexpected ";"`},
		{"%x\n %y", `line 2: unexpected "%"`},

		{"const 1 = 2;", `expected identifier, got "1"`},
		{"const", `expected identifier, got ""`},
		{"const A 2;", `expected "=", got "2"`},
		{"const A = ;", `invalid number ";"`},
		{"const A = 1x;", `invalid number "1x"`},
		{"const A =", "expected value, got end of input"},
		{"const A = 1", `expected ";", got ""`},

		{"typedef void;", "typedef void"},
		{"typedef int;", "expected identifier"},
		{"typedef int x", `expected ";", got ""`},
		{"typedef ;", `expected type, got ";"`},
		{"typedef", `expected type, got ""`},
		{"typedef enum 1 x;", `expected identifier, got "1"`},
		{"typedef struct { void; } x;", "void field in struct _anon1"},
		{"typedef int *x[2];", "x: optional array"},
		{"typedef int *x<>;", "x: optional array"},
		{"typedef int x[];", `invalid number "]"`},
		{"typedef int x[2;", `expected "]", got ";"`},
		{"typedef int x<;>", `invalid number ";"`},
		{"typedef int x<2;", `expected ">", got ";"`},
		{"typedef string s;", "s: string must be variable-length"},
		{"typedef string s[2];", "s: string must be variable-length"},
		{"typedef opaque o;", "o: opaque must be an array"},
		{"typedef opaque *o;", "o: opaque must be an array"},

		{"enum 1", "expected identifier"},
		{"enum e x", `expected "{", got "x"`},
		{"enum e { 1 }", "expected identifier"},
		{"enum e { A 1 }", `expected "=", got "1"`},
		{"enum e { A = }", `invalid number "}"`},
		{"enum e { A = 1; }", `expected , or } in enum e, got ";"`},
		{"enum e { A = 1 }", `expected ";", got ""`},

		{"struct 1", "expected identifier"},
		{"struct s x", `expected "{", got "x"`},
		{"struct s { int; };", "expected identifier"},
		{"struct s { void; };", "void field in struct s"},
		{"struct s { int x };", `expected ";", got "}"`},
		{"struct s { int x; }", `expected ";", got ""`},

		{"union 1", "expected identifier"},
		{"union u x", `expected "switch", got "x"`},
		{"union u switch x", `expected "(", got "x"`},
		{"union u switch (1", `expected type, got "1"`},
		{"union u switch (int d[2])", "union u: discriminant must be scalar"},
		{"union u switch (hyper d)", "union u: invalid discriminant type"},
		{"union u switch (int d x", `expected ")", got "x"`},
		{"union u switch (int d) { case 1: case 2: }", `expected type, got "}"`},
		{"union u switch (int d) x", `expected "{", got "x"`},
		{"union u switch (int d) { case : void; }", `invalid number ":"`},
		{"union u switch (int d) { case 1 void; }", `expected ":", got "void"`},
		{"union u switch (int d) { case 1: 1 }", `expected type, got "1"`},
		{"union u switch (int d) { case 1: int x }", `expected ";", got "}"`},
		{"union u switch (int d) { default: void; default: void; }", "union u: misplaced default"},
		{"union u switch (int d) { default void; }", `expected ":", got "void"`},
		{"union u switch (int d) { default: 1 }", `expected type, got "1"`},
		{"union u switch (int d) { default: int x }", `expected ";", got "}"`},
		{"union u switch (int d) { x }", `union u: unexpected "x"`},
		{"union u switch (int d) { }", `expected ";", got ""`},

		{"program 1", "expected identifier"},
		{"program P x", `expected "{", got "x"`},
		{"program P { version 1", "expected identifier"},
		{"program P { version V x", `expected "{", got "x"`},
		{"program P { version V { 1", `expected type, got "1"`},
		{"program P { version V { int 1", "expected identifier"},
		{"program P { version V { int f x", `expected "(", got "x"`},
		{"program P { version V { int f(1", `expected type, got "1"`},
		{"program P { version V { int f(int x", `procedure f: unexpected "x"`},
		{"program P { version V { int f(void) x", `expected "=", got "x"`},
		{"program P { version V { int f(void) = ;", `invalid number ";"`},
		{"program P { version V { int f(void) = 1 }", `expected ";", got "}"`},
		{"program P { version V { } x", `expected "=", got "x"`},
		{"program P { version V { } = ;", `invalid number ";"`},
		{"program P { version V { } = 1 }", `expected ";", got "}"`},
		{"program P { x", `expected "}", got "x"`},
		{"program P { } x", `expected "=", got "x"`},
		{"program P { } = ;", `invalid number ";"`},
		{"program P { } = 1", `expected ";", got ""`},
	}
	for _, tt := range tests {
		t.Run(tt.src, func(t *testing.T) {
			spec, err := Parse(tt.src)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error containing %q", err, tt.want)
			}
			if spec != nil {
				t.Fatal("a spec returned with an error")
			}
		})
	}
}
