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

package blockfs

import (
	"cmp"
	"slices"
	"syscall"
)

// run is n blocks of the device from start.
type run struct{ start, n uint64 }

// space is the free blocks of the device, sorted and coalesced.
type space struct {
	runs []run
	free uint64
}

// alloc takes n blocks, first fit, in as few runs as the free space
// allows; ENOSPC takes none.
func (s *space) alloc(n uint64) ([]run, error) {
	if n > s.free {
		return nil, syscall.ENOSPC
	}
	var got []run
	for i := 0; n > 0; {
		r := &s.runs[i]
		take := min(n, r.n)
		got = append(got, run{r.start, take})
		r.start += take
		r.n -= take
		n -= take
		s.free -= take
		if r.n == 0 {
			s.runs = slices.Delete(s.runs, i, i+1)
		} else {
			i++
		}
	}
	return got, nil
}

// release gives r back.
func (s *space) release(r run) {
	i, _ := slices.BinarySearchFunc(s.runs, r.start, func(x run, start uint64) int {
		return cmp.Compare(x.start, start)
	})
	s.runs = slices.Insert(s.runs, i, r)
	s.free += r.n
	// Coalesce with the neighbours.
	if i+1 < len(s.runs) && s.runs[i].start+s.runs[i].n == s.runs[i+1].start {
		s.runs[i].n += s.runs[i+1].n
		s.runs = slices.Delete(s.runs, i+1, i+2)
	}
	if i > 0 && s.runs[i-1].start+s.runs[i-1].n == s.runs[i].start {
		s.runs[i-1].n += s.runs[i].n
		s.runs = slices.Delete(s.runs, i, i+1)
	}
}

// ext maps n blocks of a file from block fblk onto the device from
// block dblk.
type ext struct {
	fblk, dblk, n uint64
	written       bool
}

func (e ext) end() uint64 { return e.fblk + e.n }

// extents are the extents of a file, sorted and disjoint.
type extents []ext

// find returns the index of the first extent ending after block b.
func (es extents) find(b uint64) int {
	i, _ := slices.BinarySearchFunc(es, b, func(e ext, b uint64) int {
		if e.end() <= b {
			return -1
		}
		return 1
	})
	return i
}

// split makes an extent boundary at block b.
func (es extents) split(b uint64) extents {
	i := es.find(b)
	if i == len(es) || es[i].fblk >= b {
		return es
	}
	e := es[i]
	head := b - e.fblk
	es[i].n = head
	return slices.Insert(es, i+1, ext{fblk: b, dblk: e.dblk + head, n: e.n - head, written: e.written})
}

// piece is a part of a range of blocks: an extent's, or a hole when e is
// nil.
type piece struct {
	fblk, n uint64
	e       *ext
}

// pieces returns the extents and holes of n blocks from block b.
func (es extents) pieces(b, n uint64) []piece {
	var ps []piece
	end := b + n
	for i := es.find(b); b < end; i++ {
		if i == len(es) || es[i].fblk >= end {
			ps = append(ps, piece{fblk: b, n: end - b})
			break
		}
		e := &es[i]
		if e.fblk > b {
			ps = append(ps, piece{fblk: b, n: e.fblk - b})
			b = e.fblk
		}
		next := min(e.end(), end)
		ps = append(ps, piece{fblk: b, n: next - b, e: e})
		b = next
	}
	return ps
}

// fill allocates the holes of n blocks from block b, unwritten.
func (es extents) fill(sp *space, b, n uint64) (extents, error) {
	var need uint64
	ps := es.pieces(b, n)
	for _, p := range ps {
		if p.e == nil {
			need += p.n
		}
	}
	if need == 0 {
		return es, nil
	}
	runs, err := sp.alloc(need)
	if err != nil {
		return es, err
	}
	for _, p := range ps {
		for f := p.fblk; p.e == nil && f < p.fblk+p.n; {
			r := &runs[0]
			take := min(r.n, p.fblk+p.n-f)
			es = slices.Insert(es, es.find(f), ext{fblk: f, dblk: r.start, n: take})
			f += take
			r.start += take
			if r.n -= take; r.n == 0 {
				runs = runs[1:]
			}
		}
	}
	return es, nil
}

// allocated reports whether n blocks from block b have storage.
func (es extents) allocated(b, n uint64) bool {
	for _, p := range es.pieces(b, n) {
		if p.e == nil {
			return false
		}
	}
	return true
}

// write marks n blocks from block b, allocated, written.
func (es extents) write(b, n uint64) extents {
	es = es.split(b).split(b + n)
	for i := es.find(b); i < len(es) && es[i].fblk < b+n; i++ {
		es[i].written = true
	}
	return es.merge()
}

// merge joins the neighbours contiguous in the file and on the device.
func (es extents) merge() extents {
	out := es[:0]
	for _, e := range es {
		if k := len(out) - 1; k >= 0 && out[k].end() == e.fblk && out[k].dblk+out[k].n == e.dblk && out[k].written == e.written {
			out[k].n += e.n
			continue
		}
		out = append(out, e)
	}
	return out
}

// truncate frees the blocks from block b on.
func (es extents) truncate(sp *space, b uint64) extents {
	es = es.split(b)
	i := es.find(b)
	for _, e := range es[i:] {
		sp.release(run{e.dblk, e.n})
	}
	return es[:i]
}

// blocks counts the blocks allocated.
func (es extents) blocks() uint64 {
	var n uint64
	for _, e := range es {
		n += e.n
	}
	return n
}
