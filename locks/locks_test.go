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

package locks_test

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PlakarKorp/go-nfs/locks"
)

const eof = ^uint64(0)

func r(owner any, start, end uint64) locks.Lock {
	return locks.Lock{Owner: owner, Start: start, End: end}
}

func w(owner any, start, end uint64) locks.Lock {
	return locks.Lock{Owner: owner, Start: start, End: end, Write: true}
}

func sorted(ls []locks.Lock) []locks.Lock {
	ls = slices.Clone(ls)
	slices.SortFunc(ls, func(a, b locks.Lock) int {
		if c := strings.Compare(fmt.Sprint(a.Owner), fmt.Sprint(b.Owner)); c != 0 {
			return c
		}
		switch {
		case a.Start < b.Start:
			return -1
		case a.Start > b.Start:
			return 1
		}
		return 0
	})
	return ls
}

func mustSet(t *testing.T, tb *locks.Table, file string, ls ...locks.Lock) {
	t.Helper()
	for _, l := range ls {
		if c := tb.Set(file, l); c != nil {
			t.Fatalf("Set(%+v) conflicts with %+v", l, *c)
		}
	}
}

func checkLocks(t *testing.T, tb *locks.Table, file string, want []locks.Lock) {
	t.Helper()
	got := sorted(tb.Locks(file))
	if !slices.Equal(got, sorted(want)) {
		t.Fatalf("locks of %s = %+v, want %+v", file, got, sorted(want))
	}
}

func TestRange(t *testing.T) {
	tests := []struct {
		name       string
		off, len   uint64
		start, end uint64
		ok         bool
	}{
		{"zero length is to EOF", 10, 0, 10, eof, true},
		{"all ones is to EOF", 10, eof, 10, eof, true},
		{"all ones from 0", 0, eof, 0, eof, true},
		{"plain", 10, 5, 10, 14, true},
		{"one byte", 7, 1, 7, 7, true},
		{"reaches the last byte", 1, eof - 1, 1, eof - 1, true},
		{"overflows", 2, eof - 1, 0, 0, false},
		{"overflows from the end", eof, 2, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end, ok := locks.Range(tt.off, tt.len)
			if start != tt.start || end != tt.end || ok != tt.ok {
				t.Fatalf("Range(%d, %d) = %d, %d, %v, want %d, %d, %v",
					tt.off, tt.len, start, end, ok, tt.start, tt.end, tt.ok)
			}
		})
	}
}

func TestSet(t *testing.T) {
	tests := []struct {
		name     string
		held     []locks.Lock
		set      locks.Lock
		conflict *locks.Lock
		want     []locks.Lock
	}{
		{
			name: "overlapping reads of different owners coexist",
			held: []locks.Lock{r("a", 0, 99)},
			set:  r("b", 50, 149),
			want: []locks.Lock{r("a", 0, 99), r("b", 50, 149)},
		},
		{
			name:     "write conflicts with another owner's read",
			held:     []locks.Lock{r("a", 0, 99)},
			set:      w("b", 99, 199),
			conflict: &locks.Lock{Owner: "a", Start: 0, End: 99},
			want:     []locks.Lock{r("a", 0, 99)},
		},
		{
			name:     "read conflicts with another owner's write",
			held:     []locks.Lock{w("a", 10, 19)},
			set:      r("b", 0, 10),
			conflict: &locks.Lock{Owner: "a", Start: 10, End: 19, Write: true},
			want:     []locks.Lock{w("a", 10, 19)},
		},
		{
			name: "disjoint writes of different owners coexist",
			held: []locks.Lock{w("a", 0, 9)},
			set:  w("b", 10, 19),
			want: []locks.Lock{w("a", 0, 9), w("b", 10, 19)},
		},
		{
			name: "upgrade in place",
			held: []locks.Lock{r("a", 0, 99)},
			set:  w("a", 0, 99),
			want: []locks.Lock{w("a", 0, 99)},
		},
		{
			name: "downgrade in place",
			held: []locks.Lock{w("a", 0, 99)},
			set:  r("a", 0, 99),
			want: []locks.Lock{r("a", 0, 99)},
		},
		{
			name: "upgrade the middle splits",
			held: []locks.Lock{r("a", 0, 99)},
			set:  w("a", 40, 59),
			want: []locks.Lock{r("a", 0, 39), w("a", 40, 59), r("a", 60, 99)},
		},
		{
			name: "downgrade the middle splits",
			held: []locks.Lock{w("a", 0, 99)},
			set:  r("a", 40, 59),
			want: []locks.Lock{w("a", 0, 39), r("a", 40, 59), w("a", 60, 99)},
		},
		{
			name:     "upgrade refused by another reader leaves the lock",
			held:     []locks.Lock{r("a", 0, 99), r("b", 50, 59)},
			set:      w("a", 0, 99),
			conflict: &locks.Lock{Owner: "b", Start: 50, End: 59},
			want:     []locks.Lock{r("a", 0, 99), r("b", 50, 59)},
		},
		{
			name: "adjacent same type merge",
			held: []locks.Lock{r("a", 0, 9)},
			set:  r("a", 10, 19),
			want: []locks.Lock{r("a", 0, 19)},
		},
		{
			name: "adjacent same type merge from the right",
			held: []locks.Lock{w("a", 10, 19)},
			set:  w("a", 0, 9),
			want: []locks.Lock{w("a", 0, 19)},
		},
		{
			name: "overlapping same type merge",
			held: []locks.Lock{r("a", 0, 9), r("a", 20, 29)},
			set:  r("a", 5, 24),
			want: []locks.Lock{r("a", 0, 29)},
		},
		{
			name: "adjacent different types stay apart",
			held: []locks.Lock{r("a", 0, 9)},
			set:  w("a", 10, 19),
			want: []locks.Lock{r("a", 0, 9), w("a", 10, 19)},
		},
		{
			name: "a gap keeps ranges apart",
			held: []locks.Lock{r("a", 0, 9)},
			set:  r("a", 11, 19),
			want: []locks.Lock{r("a", 0, 9), r("a", 11, 19)},
		},
		{
			name: "other owners' adjacent locks do not merge",
			held: []locks.Lock{r("b", 0, 9)},
			set:  r("a", 10, 19),
			want: []locks.Lock{r("b", 0, 9), r("a", 10, 19)},
		},
		{
			name: "merge into a lock to EOF",
			held: []locks.Lock{w("a", 10, eof)},
			set:  w("a", 0, 9),
			want: []locks.Lock{w("a", 0, eof)},
		},
		{
			name: "a range inside a lock to EOF",
			held: []locks.Lock{w("a", 0, eof)},
			set:  w("a", 5, 9),
			want: []locks.Lock{w("a", 0, eof)},
		},
		{
			name:     "a lock to EOF conflicts far away",
			held:     []locks.Lock{w("a", 100, eof)},
			set:      r("b", 1<<40, 1<<40),
			conflict: &locks.Lock{Owner: "a", Start: 100, End: eof, Write: true},
			want:     []locks.Lock{w("a", 100, eof)},
		},
		{
			name: "a lock to EOF leaves the bytes before",
			held: []locks.Lock{w("a", 100, eof)},
			set:  w("b", 0, 99),
			want: []locks.Lock{w("a", 100, eof), w("b", 0, 99)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tb locks.Table
			mustSet(t, &tb, "f", tt.held...)
			c := tb.Set("f", tt.set)
			switch {
			case tt.conflict == nil && c != nil:
				t.Fatalf("Set conflicts with %+v", *c)
			case tt.conflict != nil && (c == nil || *c != *tt.conflict):
				t.Fatalf("Set conflict = %v, want %+v", c, *tt.conflict)
			}
			checkLocks(t, &tb, "f", tt.want)
		})
	}
}

func TestSetFilesAreIndependent(t *testing.T) {
	var tb locks.Table
	mustSet(t, &tb, "f", w("a", 0, eof))
	mustSet(t, &tb, "g", w("b", 0, eof))
	checkLocks(t, &tb, "f", []locks.Lock{w("a", 0, eof)})
	checkLocks(t, &tb, "g", []locks.Lock{w("b", 0, eof)})
}

func TestTest(t *testing.T) {
	var tb locks.Table
	mustSet(t, &tb, "f", w("a", 10, 19), r("b", 30, 39))
	tests := []struct {
		name string
		file string
		l    locks.Lock
		want *locks.Lock
	}{
		{"free range", "f", w("c", 20, 29), nil},
		{"own lock", "f", w("a", 0, 29), nil},
		{"read over a read", "f", r("c", 30, 39), nil},
		{"write over a write", "f", w("c", 15, 15), &locks.Lock{Owner: "a", Start: 10, End: 19, Write: true}},
		{"write over a read", "f", w("c", 35, 50), &locks.Lock{Owner: "b", Start: 30, End: 39}},
		{"other file", "g", w("c", 0, eof), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tb.Test(tt.file, tt.l)
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Fatalf("Test(%+v) = %v, want %v", tt.l, got, tt.want)
			}
		})
	}
	checkLocks(t, &tb, "f", []locks.Lock{w("a", 10, 19), r("b", 30, 39)})
}

func TestTestReturnsACopy(t *testing.T) {
	var tb locks.Table
	mustSet(t, &tb, "f", w("a", 0, 9))
	c := tb.Test("f", w("b", 0, 9))
	if c == nil {
		t.Fatal("no conflict")
	}
	c.End = 99
	checkLocks(t, &tb, "f", []locks.Lock{w("a", 0, 9)})
}

func TestUnlock(t *testing.T) {
	tests := []struct {
		name       string
		held       []locks.Lock
		owner      any
		start, end uint64
		want       []locks.Lock
	}{
		{"middle splits", []locks.Lock{w("a", 0, 99)}, "a", 40, 59, []locks.Lock{w("a", 0, 39), w("a", 60, 99)}},
		{"left edge", []locks.Lock{w("a", 0, 99)}, "a", 0, 9, []locks.Lock{w("a", 10, 99)}},
		{"right edge", []locks.Lock{w("a", 0, 99)}, "a", 90, 99, []locks.Lock{w("a", 0, 89)}},
		{"whole", []locks.Lock{w("a", 0, 99)}, "a", 0, 99, nil},
		{"wider than the lock", []locks.Lock{w("a", 10, 19)}, "a", 0, eof, nil},
		{"across locks", []locks.Lock{r("a", 0, 9), w("a", 20, 29)}, "a", 5, 24, []locks.Lock{r("a", 0, 4), w("a", 25, 29)}},
		{"to EOF", []locks.Lock{r("a", 0, eof)}, "a", 50, eof, []locks.Lock{r("a", 0, 49)}},
		{"middle of a lock to EOF", []locks.Lock{r("a", 0, eof)}, "a", 50, 59, []locks.Lock{r("a", 0, 49), r("a", 60, eof)}},
		{"another owner's lock", []locks.Lock{r("a", 0, 9), r("b", 0, 9)}, "a", 0, 9, []locks.Lock{r("b", 0, 9)}},
		{"outside any lock", []locks.Lock{r("a", 10, 19)}, "a", 20, 29, []locks.Lock{r("a", 10, 19)}},
		{"nothing held", nil, "a", 0, eof, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tb locks.Table
			mustSet(t, &tb, "f", tt.held...)
			tb.Unlock("f", tt.owner, tt.start, tt.end)
			checkLocks(t, &tb, "f", tt.want)
			if tt.want == nil && tb.Locks("f") != nil {
				t.Fatalf("Locks = %v, want nil", tb.Locks("f"))
			}
		})
	}
}

func TestUnlockedRangeIsFree(t *testing.T) {
	var tb locks.Table
	mustSet(t, &tb, "f", w("a", 0, 99))
	tb.Unlock("f", "a", 40, 59)
	mustSet(t, &tb, "f", w("b", 40, 59))
	if c := tb.Set("f", w("b", 39, 40)); c == nil || c.Owner != "a" {
		t.Fatalf("Set across the split = %v, want a's lock", c)
	}
}

func TestHeldAndLocks(t *testing.T) {
	var tb locks.Table
	if tb.Held("f", "a") || tb.Locks("f") != nil {
		t.Fatal("zero Table is not empty")
	}
	mustSet(t, &tb, "f", r("a", 0, 9))
	if !tb.Held("f", "a") {
		t.Fatal("a does not hold f")
	}
	if tb.Held("f", "b") || tb.Held("g", "a") {
		t.Fatal("Held reports a lock not taken")
	}
	ls := tb.Locks("f")
	ls[0].Write = true
	checkLocks(t, &tb, "f", []locks.Lock{r("a", 0, 9)})
	tb.Unlock("f", "a", 0, 9)
	if tb.Held("f", "a") {
		t.Fatal("a still holds f after Unlock")
	}
}

func TestDropOwner(t *testing.T) {
	var tb locks.Table
	tb.DropOwner("a")
	mustSet(t, &tb, "f", r("a", 0, 9), r("b", 0, 9), w("a", 20, 29))
	mustSet(t, &tb, "g", w("a", 0, eof))
	tb.DropOwner("a")
	checkLocks(t, &tb, "f", []locks.Lock{r("b", 0, 9)})
	checkLocks(t, &tb, "g", nil)
	mustSet(t, &tb, "g", w("c", 0, eof))
}

func TestDropOwners(t *testing.T) {
	type client struct{ id int }
	c1, c2, c3 := &client{1}, &client{2}, &client{3}
	var tb locks.Table
	mustSet(t, &tb, "f", r(c1, 0, 9), r(c2, 0, 9), r(c3, 0, 9))
	mustSet(t, &tb, "g", w(c1, 0, 9))
	tb.DropOwners(func(o any) bool { return o == c1 || o == c3 })
	checkLocks(t, &tb, "f", []locks.Lock{r(c2, 0, 9)})
	checkLocks(t, &tb, "g", nil)
	tb.DropOwners(func(any) bool { return false })
	checkLocks(t, &tb, "f", []locks.Lock{r(c2, 0, 9)})
}

type lease struct {
	name    string
	expired bool
	calls   int
}

func (l *lease) Expired() bool {
	l.calls++
	return l.expired
}

func (l *lease) String() string { return l.name }

func TestExpirer(t *testing.T) {
	t.Run("an expired owner's conflicting lock is broken", func(t *testing.T) {
		old := &lease{name: "old", expired: true}
		var tb locks.Table
		mustSet(t, &tb, "f", w(old, 0, 99))
		mustSet(t, &tb, "g", r(old, 0, 9))
		mustSet(t, &tb, "f", w("b", 50, 59))
		checkLocks(t, &tb, "f", []locks.Lock{w("b", 50, 59)})
		// Every lock of the expired owner goes, not only the conflicting one.
		checkLocks(t, &tb, "g", nil)
	})
	t.Run("a live owner's lock conflicts", func(t *testing.T) {
		live := &lease{name: "live"}
		var tb locks.Table
		mustSet(t, &tb, "f", w(live, 0, 99))
		c := tb.Set("f", w("b", 50, 59))
		if c == nil || c.Owner != live {
			t.Fatalf("Set conflict = %v, want live's lock", c)
		}
		if live.calls == 0 {
			t.Fatal("Expired not consulted")
		}
	})
	t.Run("a live lock behind an expired one still conflicts", func(t *testing.T) {
		old := &lease{name: "old", expired: true}
		var tb locks.Table
		mustSet(t, &tb, "f", r(old, 0, 9), r("c", 5, 14))
		c := tb.Set("f", w("b", 0, 99))
		if c == nil || c.Owner != "c" {
			t.Fatalf("Set conflict = %v, want c's lock", c)
		}
		checkLocks(t, &tb, "f", []locks.Lock{r("c", 5, 14)})
	})
	t.Run("an expired owner without conflict keeps its locks", func(t *testing.T) {
		old := &lease{name: "old", expired: true}
		var tb locks.Table
		mustSet(t, &tb, "f", r(old, 0, 9))
		mustSet(t, &tb, "f", r("b", 0, 9), w("b", 10, 19))
		checkLocks(t, &tb, "f", []locks.Lock{r(old, 0, 9), r("b", 0, 9), w("b", 10, 19)})
		if old.calls != 0 {
			t.Fatalf("Expired called %d times without a conflict", old.calls)
		}
	})
	t.Run("Test breaks expired locks too", func(t *testing.T) {
		old := &lease{name: "old", expired: true}
		var tb locks.Table
		mustSet(t, &tb, "f", w(old, 0, 9))
		if c := tb.Test("f", w("b", 0, 9)); c != nil {
			t.Fatalf("Test = %+v, want nil", *c)
		}
		checkLocks(t, &tb, "f", nil)
	})
}

func TestConcurrent(t *testing.T) {
	var tb locks.Table
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 100 {
				off := uint64(i * 1000)
				if c := tb.Set("f", w(i, off, off+uint64(j))); c != nil {
					t.Errorf("owner %d: conflict with %+v", i, *c)
					return
				}
				tb.Test("f", r(-1, off, off))
				tb.Held("f", i)
				tb.Locks("f")
				tb.Unlock("f", i, off, off+uint64(j))
			}
		}()
	}
	wg.Wait()
	checkLocks(t, &tb, "f", nil)
}
