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
	"context"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/PlakarKorp/go-nfs/nfs4"
)

func want(args []string, n int) error {
	if len(args) != n {
		return fmt.Errorf("want %d arguments: %w", n, errUsage)
	}
	return nil
}

func (c *conn) do(ctx context.Context, w io.Writer, cmd string, args []string) error {
	switch cmd {
	case "ls":
		if err := want(args, 1); err != nil {
			return err
		}
		es, err := c.readDir(ctx, args[0])
		if err != nil {
			return err
		}
		for _, e := range es {
			fi, err := e.Info()
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "%s %10d %s %s\n", fi.Mode(), fi.Size(), fi.ModTime().Format("2006-01-02 15:04"), e.Name())
		}
		return nil
	case "stat":
		if err := want(args, 1); err != nil {
			return err
		}
		fi, err := c.stat(ctx, args[0], false)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "name %s\nmode %s\nsize %d\nmtime %s\n", fi.Name(), fi.Mode(), fi.Size(), fi.ModTime())
		return nil
	case "cat":
		if err := want(args, 1); err != nil {
			return err
		}
		b, err := c.ReadFile(ctx, args[0])
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	case "get":
		if err := want(args, 2); err != nil {
			return err
		}
		f, err := c.openFile(ctx, args[0], os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		out, err := os.Create(args[1])
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, f); err != nil {
			_ = out.Close() // the copy error is the one reported
			return err
		}
		return out.Close()
	case "put":
		if err := want(args, 2); err != nil {
			return err
		}
		in, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer in.Close()
		f, err := c.openFile(ctx, args[1], os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, in); err != nil {
			_ = f.Close() // the copy error is the one reported
			return err
		}
		return f.Close()
	case "mkdir":
		if err := want(args, 1); err != nil {
			return err
		}
		return c.MkdirAll(ctx, args[0], 0o755)
	case "rm":
		if err := want(args, 1); err != nil {
			return err
		}
		return c.Remove(ctx, args[0])
	case "rmr":
		if err := want(args, 1); err != nil {
			return err
		}
		return c.RemoveAll(ctx, args[0])
	case "mv", "ln", "symlink":
		if err := want(args, 2); err != nil {
			return err
		}
		return map[string]func(context.Context, string, string) error{"mv": c.Rename, "ln": c.Link, "symlink": c.Symlink}[cmd](ctx, args[0], args[1])
	case "readlink":
		if err := want(args, 1); err != nil {
			return err
		}
		t, err := c.Readlink(ctx, args[0])
		if err == nil {
			fmt.Fprintln(w, t)
		}
		return err
	case "chmod":
		if err := want(args, 2); err != nil {
			return err
		}
		m, err := parseMode(args[0])
		if err != nil {
			return err
		}
		return c.Chmod(ctx, args[1], m)
	case "truncate":
		if err := want(args, 2); err != nil {
			return err
		}
		n, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("size %q: %w", args[0], errUsage)
		}
		return c.Truncate(ctx, args[1], n)
	case "df":
		total, free, files, ffree, err := c.df(ctx)
		if err == nil {
			fmt.Fprintf(w, "bytes %d free %d files %d free %d\n", total, free, files, ffree)
		}
		return err
	case "lock":
		if err := want(args, 1); err != nil {
			return err
		}
		f, err := c.openFile(ctx, args[0], os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		unlock, conflict, err := c.lock(ctx, f, 0, 0, true)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "locked, other owners blocked: %v\n", conflict)
		return unlock()
	case "xattr":
		return c.xattr(ctx, w, args)
	case "selftest":
		dir := "."
		if len(args) > 0 {
			dir = args[0]
		}
		return c.selftest(ctx, w, dir)
	}
	return fmt.Errorf("unknown command: %w", errUsage)
}

func (c *conn) xattr(ctx context.Context, w io.Writer, args []string) error {
	if c.v4 == nil {
		return fmt.Errorf("extended attributes need NFSv4.2: %w", errUsage)
	}
	if len(args) < 2 {
		return fmt.Errorf("xattr ls|get|set|rm PATH [NAME [VALUE]]: %w", errUsage)
	}
	op, path := args[0], args[1]
	switch {
	case op == "ls" && len(args) == 2:
		names, err := c.v4.ListXattrs(ctx, path)
		for _, n := range names {
			fmt.Fprintln(w, n)
		}
		return err
	case op == "get" && len(args) == 3:
		v, err := c.v4.GetXattr(ctx, path, args[2])
		if err == nil {
			fmt.Fprintf(w, "%s\n", v)
		}
		return err
	case op == "set" && len(args) == 4:
		return c.v4.SetXattr(ctx, path, args[2], []byte(args[3]), nfs4.XattrEither)
	case op == "rm" && len(args) == 3:
		return c.v4.RemoveXattr(ctx, path, args[2])
	}
	return fmt.Errorf("xattr ls|get|set|rm PATH [NAME [VALUE]]: %w", errUsage)
}
