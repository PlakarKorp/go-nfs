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

// Package xdrgen turns RFC 4506 XDR and RFC 5531 RPC language
// specifications into Go types that encode and decode themselves with
// package xdr.
package xdrgen

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Kind classifies a type specifier.
type Kind int

// Type specifier kinds.
const (
	KindInt Kind = iota
	KindUint
	KindHyper
	KindUhyper
	KindFloat
	KindDouble
	KindBool
	KindOpaque
	KindString
	KindNamed
	KindVoid
)

// ArrayKind says whether and how a declaration repeats.
type ArrayKind int

// Array kinds.
const (
	Scalar ArrayKind = iota
	Fixed
	Variable
	Optional
)

// Decl is a declaration: a field, an arm or a typedef.
type Decl struct {
	Name  string
	Kind  Kind
	Named string // for KindNamed
	Array ArrayKind
	Size  string // fixed size or variable maximum, "" for none
}

// Const is a constant definition.
type Const struct {
	Name  string
	Value string
}

// EnumValue is one value of an enum.
type EnumValue struct {
	Name  string
	Value string
}

// Enum is an enum definition.
type Enum struct {
	Name   string
	Values []EnumValue
}

// Struct is a struct definition.
type Struct struct {
	Name   string
	Fields []Decl
}

// Arm is a union arm, selected by one or more case labels.
type Arm struct {
	Labels []string
	Decl   Decl
}

// Union is a union definition.
type Union struct {
	Name    string
	Disc    Decl
	Arms    []Arm
	Default *Decl
}

// Proc is a procedure of an RPC program version.
type Proc struct {
	Name   string
	Number string
	Result Decl
	Args   []Decl
}

// Version is a version of an RPC program.
type Version struct {
	Name   string
	Number string
	Procs  []Proc
}

// Program is an RPC program definition.
type Program struct {
	Name     string
	Number   string
	Versions []Version
}

// Spec is a parsed specification, definitions in source order.
type Spec struct {
	Defs []any // *Const, *Enum, *Struct, *Union, *Decl (typedef), *Program
}

type lexer struct {
	src  string
	pos  int
	line int
}

func (l *lexer) skip() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
			// rpcgen pass-through lines.
			if l.pos < len(l.src) && l.src[l.pos] == '%' {
				for l.pos < len(l.src) && l.src[l.pos] != '\n' {
					l.pos++
				}
			}
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				l.pos = len(l.src)
				return
			}
			l.line += strings.Count(l.src[l.pos:l.pos+2+end], "\n")
			l.pos += end + 4
		case strings.HasPrefix(l.src[l.pos:], "//"):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == '%' && l.pos == 0:
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		default:
			return
		}
	}
}

func isIdent(c byte, first bool) bool {
	r := rune(c)
	if unicode.IsLetter(r) || c == '_' {
		return true
	}
	return !first && unicode.IsDigit(r)
}

// next returns the next token, "" at the end of input.
func (l *lexer) next() string {
	l.skip()
	if l.pos >= len(l.src) {
		return ""
	}
	start := l.pos
	c := l.src[l.pos]
	switch {
	case isIdent(c, true):
		for l.pos < len(l.src) && isIdent(l.src[l.pos], false) {
			l.pos++
		}
	case c >= '0' && c <= '9' || c == '-':
		l.pos++
		for l.pos < len(l.src) && (isIdent(l.src[l.pos], false)) {
			l.pos++
		}
	default:
		l.pos++
	}
	return l.src[start:l.pos]
}

func (l *lexer) peek() string {
	pos, line := l.pos, l.line
	t := l.next()
	l.pos, l.line = pos, line
	return t
}

type parser struct {
	lex  lexer
	spec *Spec
	anon int
}

func (p *parser) errorf(format string, args ...any) error {
	return fmt.Errorf("line %d: %s", p.lex.line+1, fmt.Sprintf(format, args...))
}

func (p *parser) expect(tok string) error {
	if t := p.lex.next(); t != tok {
		return p.errorf("expected %q, got %q", tok, t)
	}
	return nil
}

func (p *parser) ident() (string, error) {
	t := p.lex.next()
	if t == "" || !isIdent(t[0], true) {
		return "", p.errorf("expected identifier, got %q", t)
	}
	return t, nil
}

// value parses a constant or an identifier naming one.
func (p *parser) value() (string, error) {
	t := p.lex.next()
	if t == "" {
		return "", p.errorf("expected value, got end of input")
	}
	if isIdent(t[0], true) {
		return t, nil
	}
	if _, err := strconv.ParseInt(t, 0, 64); err != nil {
		if _, err := strconv.ParseUint(t, 0, 64); err != nil {
			return "", p.errorf("invalid number %q", t)
		}
	}
	return t, nil
}

// Parse parses an XDR/RPC language source.
func Parse(src string) (*Spec, error) {
	p := &parser{lex: lexer{src: src}, spec: &Spec{}}
	for {
		t := p.lex.next()
		var err error
		switch t {
		case "":
			return p.spec, nil
		case "const":
			err = p.parseConst()
		case "typedef":
			var d Decl
			d, err = p.parseDecl()
			if err == nil {
				if d.Kind == KindVoid {
					err = p.errorf("typedef void")
				} else {
					p.spec.Defs = append(p.spec.Defs, &d)
					err = p.expect(";")
				}
			}
		case "enum":
			var name string
			if name, err = p.ident(); err == nil {
				_, err = p.parseEnumBody(name)
				if err == nil {
					err = p.expect(";")
				}
			}
		case "struct":
			var name string
			if name, err = p.ident(); err == nil {
				_, err = p.parseStructBody(name)
				if err == nil {
					err = p.expect(";")
				}
			}
		case "union":
			var name string
			if name, err = p.ident(); err == nil {
				_, err = p.parseUnionBody(name)
				if err == nil {
					err = p.expect(";")
				}
			}
		case "program":
			err = p.parseProgram()
		default:
			err = p.errorf("unexpected %q", t)
		}
		if err != nil {
			return nil, err
		}
	}
}

func (p *parser) parseConst() error {
	name, err := p.ident()
	if err != nil {
		return err
	}
	if err := p.expect("="); err != nil {
		return err
	}
	v, err := p.value()
	if err != nil {
		return err
	}
	p.spec.Defs = append(p.spec.Defs, &Const{Name: name, Value: v})
	return p.expect(";")
}

func (p *parser) parseEnumBody(name string) (*Enum, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	e := &Enum{Name: name}
	for {
		n, err := p.ident()
		if err != nil {
			return nil, err
		}
		if err := p.expect("="); err != nil {
			return nil, err
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		e.Values = append(e.Values, EnumValue{Name: n, Value: v})
		switch t := p.lex.next(); t {
		case ",":
			continue
		case "}":
			p.spec.Defs = append(p.spec.Defs, e)
			return e, nil
		default:
			return nil, p.errorf("expected , or } in enum %s, got %q", name, t)
		}
	}
}

func (p *parser) parseStructBody(name string) (*Struct, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	s := &Struct{Name: name}
	for {
		if p.lex.peek() == "}" {
			p.lex.next()
			p.spec.Defs = append(p.spec.Defs, s)
			return s, nil
		}
		d, err := p.parseDeclIn(name)
		if err != nil {
			return nil, err
		}
		if d.Kind == KindVoid {
			return nil, p.errorf("void field in struct %s", name)
		}
		s.Fields = append(s.Fields, d)
		if err := p.expect(";"); err != nil {
			return nil, err
		}
	}
}

func (p *parser) parseUnionBody(name string) (*Union, error) {
	if err := p.expect("switch"); err != nil {
		return nil, err
	}
	if err := p.expect("("); err != nil {
		return nil, err
	}
	disc, err := p.parseDeclIn(name)
	if err != nil {
		return nil, err
	}
	if disc.Array != Scalar {
		return nil, p.errorf("union %s: discriminant must be scalar", name)
	}
	switch disc.Kind {
	case KindInt, KindUint, KindBool, KindNamed:
	default:
		return nil, p.errorf("union %s: invalid discriminant type", name)
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	u := &Union{Name: name, Disc: disc}
	var labels []string
	for {
		switch t := p.lex.next(); t {
		case "case":
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			if err := p.expect(":"); err != nil {
				return nil, err
			}
			labels = append(labels, v)
			if p.lex.peek() == "case" {
				continue
			}
			d, err := p.parseDeclIn(name)
			if err != nil {
				return nil, err
			}
			if err := p.expect(";"); err != nil {
				return nil, err
			}
			u.Arms = append(u.Arms, Arm{Labels: labels, Decl: d})
			labels = nil
		case "default":
			if len(labels) != 0 || u.Default != nil {
				return nil, p.errorf("union %s: misplaced default", name)
			}
			if err := p.expect(":"); err != nil {
				return nil, err
			}
			d, err := p.parseDeclIn(name)
			if err != nil {
				return nil, err
			}
			if err := p.expect(";"); err != nil {
				return nil, err
			}
			u.Default = &d
		case "}":
			p.spec.Defs = append(p.spec.Defs, u)
			return u, nil
		default:
			return nil, p.errorf("union %s: unexpected %q", name, t)
		}
	}
}

func (p *parser) parseDecl() (Decl, error) {
	return p.parseDeclIn("")
}

// parseTypeSpec parses a type specifier; inline enum, struct and union
// definitions are hoisted to named types derived from scope.
func (p *parser) parseTypeSpec(scope string) (Decl, error) {
	var d Decl
	t := p.lex.next()
	switch t {
	case "void":
		d.Kind = KindVoid
	case "int", "long":
		d.Kind = KindInt
	case "hyper":
		d.Kind = KindHyper
	case "float":
		d.Kind = KindFloat
	case "double":
		d.Kind = KindDouble
	case "bool":
		d.Kind = KindBool
	case "opaque":
		d.Kind = KindOpaque
	case "string":
		d.Kind = KindString
	case "unsigned":
		switch p.lex.peek() {
		case "int", "long":
			p.lex.next()
			d.Kind = KindUint
		case "hyper":
			p.lex.next()
			d.Kind = KindUhyper
		default:
			d.Kind = KindUint
		}
	case "enum", "struct", "union":
		d.Kind = KindNamed
		if p.lex.peek() != "{" && p.lex.peek() != "switch" {
			name, err := p.ident()
			if err != nil {
				return d, err
			}
			d.Named = name
			return d, nil
		}
		p.anon++
		name := fmt.Sprintf("%s_anon%d", scope, p.anon)
		var err error
		switch t {
		case "enum":
			_, err = p.parseEnumBody(name)
		case "struct":
			_, err = p.parseStructBody(name)
		default:
			_, err = p.parseUnionBody(name)
		}
		d.Named = name
		return d, err
	default:
		if t == "" || !isIdent(t[0], true) {
			return d, p.errorf("expected type, got %q", t)
		}
		d.Kind = KindNamed
		d.Named = t
	}
	return d, nil
}

func (p *parser) parseDeclIn(scope string) (Decl, error) {
	d, err := p.parseTypeSpec(scope)
	if err != nil || d.Kind == KindVoid {
		return d, err
	}
	if p.lex.peek() == "*" {
		p.lex.next()
		d.Array = Optional
	}
	if d.Name, err = p.ident(); err != nil {
		return d, err
	}
	switch p.lex.peek() {
	case "[":
		if d.Array == Optional {
			return d, p.errorf("%s: optional array", d.Name)
		}
		p.lex.next()
		d.Array = Fixed
		if d.Size, err = p.value(); err != nil {
			return d, err
		}
		err = p.expect("]")
	case "<":
		if d.Array == Optional {
			return d, p.errorf("%s: optional array", d.Name)
		}
		p.lex.next()
		d.Array = Variable
		if p.lex.peek() != ">" {
			if d.Size, err = p.value(); err != nil {
				return d, err
			}
		}
		err = p.expect(">")
	}
	if err != nil {
		return d, err
	}
	if d.Kind == KindString && d.Array != Variable {
		return d, p.errorf("%s: string must be variable-length", d.Name)
	}
	if d.Kind == KindOpaque && d.Array != Fixed && d.Array != Variable {
		return d, p.errorf("%s: opaque must be an array", d.Name)
	}
	return d, nil
}

func (p *parser) parseProgram() error {
	name, err := p.ident()
	if err != nil {
		return err
	}
	if err := p.expect("{"); err != nil {
		return err
	}
	prog := &Program{Name: name}
	for p.lex.peek() == "version" {
		p.lex.next()
		vname, err := p.ident()
		if err != nil {
			return err
		}
		if err := p.expect("{"); err != nil {
			return err
		}
		v := Version{Name: vname}
		for p.lex.peek() != "}" {
			res, err := p.parseTypeSpec(vname)
			if err != nil {
				return err
			}
			pname, err := p.ident()
			if err != nil {
				return err
			}
			if err := p.expect("("); err != nil {
				return err
			}
			proc := Proc{Name: pname, Result: res}
			for {
				arg, err := p.parseTypeSpec(pname)
				if err != nil {
					return err
				}
				if arg.Kind != KindVoid {
					proc.Args = append(proc.Args, arg)
				}
				if t := p.lex.next(); t == ")" {
					break
				} else if t != "," {
					return p.errorf("procedure %s: unexpected %q", pname, t)
				}
			}
			if err := p.expect("="); err != nil {
				return err
			}
			if proc.Number, err = p.value(); err != nil {
				return err
			}
			if err := p.expect(";"); err != nil {
				return err
			}
			v.Procs = append(v.Procs, proc)
		}
		p.lex.next()
		if err := p.expect("="); err != nil {
			return err
		}
		if v.Number, err = p.value(); err != nil {
			return err
		}
		if err := p.expect(";"); err != nil {
			return err
		}
		prog.Versions = append(prog.Versions, v)
	}
	if err := p.expect("}"); err != nil {
		return err
	}
	if err := p.expect("="); err != nil {
		return err
	}
	if prog.Number, err = p.value(); err != nil {
		return err
	}
	p.spec.Defs = append(p.spec.Defs, prog)
	return p.expect(";")
}
