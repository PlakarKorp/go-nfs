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

// Package locks is the byte-range lock table the lock protocols share,
// so that NLM and NFSv4 clients see each other's locks.
package locks

import (
	"cmp"
	"slices"
	"sync"
)

// Lock is a byte range held by an owner, End inclusive.
type Lock struct {
	// Owner identifies the holder and is compared with ==.
	Owner      any
	Start, End uint64
	Write      bool
}

// Range returns the lock of length bytes from off, zero length or a
// length reaching past the last byte meaning to the end of the file. It
// reports false when off+length overflows.
func Range(off, length uint64) (start, end uint64, ok bool) {
	if length == 0 || length == ^uint64(0) {
		return off, ^uint64(0), true
	}
	if off+length < off {
		return 0, 0, false
	}
	return off, off + length - 1, true
}

func (l *Lock) overlaps(o *Lock) bool {
	return l.Start <= o.End && o.Start <= l.End
}

func (l *Lock) conflicts(o *Lock) bool {
	return l.Owner != o.Owner && (l.Write || o.Write) && l.overlaps(o)
}

// Expirer is implemented by owners whose locks may be broken: a
// conflicting lock of an owner whose Expired returns true is dropped
// instead of denying. Expired is called with the table locked.
type Expirer interface {
	Expired() bool
}

// Table holds the locks of files, by a key the caller builds from the
// file's identity. The zero Table is empty and ready to use.
type Table struct {
	mu    sync.Mutex
	files map[string][]Lock
}

// conflict returns the first lock conflicting with l, dropping the
// locks of expired owners in the way. Called with t.mu held.
func (t *Table) conflict(file string, l *Lock) *Lock {
	locks := t.files[file]
	for i := 0; i < len(locks); i++ {
		if !locks[i].conflicts(l) {
			continue
		}
		if e, ok := locks[i].Owner.(Expirer); ok && e.Expired() {
			t.dropOwner(locks[i].Owner)
			return t.conflict(file, l)
		}
		c := locks[i]
		return &c
	}
	return nil
}

// Test returns a lock conflicting with l, nil if l could be taken.
func (t *Table) Test(file string, l Lock) *Lock {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conflict(file, &l)
}

// Set takes l, replacing the owner's locks on the range as POSIX does,
// and returns the conflicting lock instead when there is one.
func (t *Table) Set(file string, l Lock) *Lock {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.conflict(file, &l); c != nil {
		return c
	}
	t.unlock(file, l.Owner, l.Start, l.End)
	if t.files == nil {
		t.files = map[string][]Lock{}
	}
	locks := append(t.files[file], l)
	t.files[file] = merge(locks, l.Owner)
	return nil
}

// Unlock releases the owner's locks on a range.
func (t *Table) Unlock(file string, owner any, start, end uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.unlock(file, owner, start, end)
}

func (t *Table) unlock(file string, owner any, start, end uint64) {
	cut := Lock{Owner: owner, Start: start, End: end}
	var out []Lock
	for _, l := range t.files[file] {
		if l.Owner != owner || !l.overlaps(&cut) {
			out = append(out, l)
			continue
		}
		if l.Start < start {
			left := l
			left.End = start - 1
			out = append(out, left)
		}
		if l.End > end {
			right := l
			right.Start = end + 1
			out = append(out, right)
		}
	}
	if len(out) == 0 {
		delete(t.files, file)
		return
	}
	t.files[file] = out
}

// merge coalesces the adjacent or overlapping locks of the same owner
// and mode.
func merge(locks []Lock, owner any) []Lock {
	var mine, out []Lock
	for _, l := range locks {
		if l.Owner == owner {
			mine = append(mine, l)
		} else {
			out = append(out, l)
		}
	}
	slices.SortFunc(mine, func(a, b Lock) int { return cmp.Compare(a.Start, b.Start) })
	for _, l := range mine {
		if n := len(out); n > 0 {
			p := &out[n-1]
			if p.Owner == owner && p.Write == l.Write && (p.End == ^uint64(0) || l.Start <= p.End+1) {
				p.End = max(p.End, l.End)
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// Held reports whether owner holds a lock on file.
func (t *Table) Held(file string, owner any) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, l := range t.files[file] {
		if l.Owner == owner {
			return true
		}
	}
	return false
}

// Locks returns the locks of file.
func (t *Table) Locks(file string) []Lock {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.files[file])
}

// DropOwner releases every lock of owner.
func (t *Table) DropOwner(owner any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropOwner(owner)
}

func (t *Table) dropOwner(owner any) {
	for f, locks := range t.files {
		locks = slices.DeleteFunc(locks, func(l Lock) bool { return l.Owner == owner })
		if len(locks) == 0 {
			delete(t.files, f)
		} else {
			t.files[f] = locks
		}
	}
}

// DropOwners releases the locks of every owner match accepts.
func (t *Table) DropOwners(match func(owner any) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for f, locks := range t.files {
		locks = slices.DeleteFunc(locks, func(l Lock) bool { return match(l.Owner) })
		if len(locks) == 0 {
			delete(t.files, f)
		} else {
			t.files[f] = locks
		}
	}
}
