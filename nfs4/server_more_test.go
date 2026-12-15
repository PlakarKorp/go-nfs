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

package nfs4_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

var (
	myUID = uint32(os.Getuid())
	myGID = uint32(os.Getgid())
)

// fsFault makes the calls of one faultFS method fail or wait.
type fsFault struct {
	err     error
	skip    int
	entered chan struct{}
	block   chan struct{}
}

// faultFS is a memfs whose methods fail on demand.
type faultFS struct {
	*memfs.FS
	mu    sync.Mutex
	fails map[string]*fsFault
}

func newFaultFS() *faultFS {
	return &faultFS{FS: memfs.New(myUID, myGID), fails: map[string]*fsFault{}}
}

// fail makes method op fail with err once skip calls went through.
func (f *faultFS) fail(op string, err error, skip int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails[op] = &fsFault{err: err, skip: skip}
}

// hold makes the next call of method op wait until release is closed;
// entered is closed once it waits.
func (f *faultFS) hold(op string) (entered <-chan struct{}, release chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := &fsFault{entered: make(chan struct{}), block: make(chan struct{})}
	f.fails[op] = x
	return x.entered, x.block
}

func (f *faultFS) heal() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails = map[string]*fsFault{}
}

func (f *faultFS) hit(op string) error {
	f.mu.Lock()
	x := f.fails[op]
	if x == nil {
		f.mu.Unlock()
		return nil
	}
	if x.skip > 0 {
		x.skip--
		f.mu.Unlock()
		return nil
	}
	if x.block != nil {
		delete(f.fails, op)
		f.mu.Unlock()
		close(x.entered)
		<-x.block
		return nil
	}
	f.mu.Unlock()
	return x.err
}

func (f *faultFS) GetAttr(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	if err := f.hit("GetAttr"); err != nil {
		return nil, err
	}
	return f.FS.GetAttr(ctx, h)
}

func (f *faultFS) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Lookup"); err != nil {
		return nil, nil, err
	}
	return f.FS.Lookup(ctx, dir, name)
}

func (f *faultFS) Parent(ctx context.Context, dir vfs.Handle) (vfs.Handle, error) {
	if err := f.hit("Parent"); err != nil {
		return nil, err
	}
	return f.FS.Parent(ctx, dir)
}

func (f *faultFS) Readlink(ctx context.Context, h vfs.Handle) (string, error) {
	if err := f.hit("Readlink"); err != nil {
		return "", err
	}
	return f.FS.Readlink(ctx, h)
}

func (f *faultFS) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	if err := f.hit("Read"); err != nil {
		return 0, false, err
	}
	return f.FS.Read(ctx, h, p, off)
}

func (f *faultFS) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if err := f.hit("Write"); err != nil {
		return 0, 0, err
	}
	return f.FS.Write(ctx, h, p, off, how)
}

func (f *faultFS) Commit(ctx context.Context, h vfs.Handle, off, count uint64) error {
	if err := f.hit("Commit"); err != nil {
		return err
	}
	return f.FS.Commit(ctx, h, off, count)
}

func (f *faultFS) SetAttr(ctx context.Context, h vfs.Handle, s *vfs.SetAttr, guard *time.Time) (*vfs.Attr, error) {
	if err := f.hit("SetAttr"); err != nil {
		return nil, err
	}
	return f.FS.SetAttr(ctx, h, s, guard)
}

func (f *faultFS) Create(ctx context.Context, dir vfs.Handle, name string, mode vfs.CreateMode, s *vfs.SetAttr, verf [8]byte) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Create"); err != nil {
		return nil, nil, err
	}
	return f.FS.Create(ctx, dir, name, mode, s, verf)
}

func (f *faultFS) Mkdir(ctx context.Context, dir vfs.Handle, name string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Mkdir"); err != nil {
		return nil, nil, err
	}
	return f.FS.Mkdir(ctx, dir, name, s)
}

func (f *faultFS) Link(ctx context.Context, h vfs.Handle, dir vfs.Handle, name string) error {
	if err := f.hit("Link"); err != nil {
		return err
	}
	return f.FS.Link(ctx, h, dir, name)
}

func (f *faultFS) Remove(ctx context.Context, dir vfs.Handle, name string) error {
	if err := f.hit("Remove"); err != nil {
		return err
	}
	return f.FS.Remove(ctx, dir, name)
}

func (f *faultFS) Rename(ctx context.Context, fromDir vfs.Handle, fromName string, toDir vfs.Handle, toName string) error {
	if err := f.hit("Rename"); err != nil {
		return err
	}
	return f.FS.Rename(ctx, fromDir, fromName, toDir, toName)
}

func (f *faultFS) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	if err := f.hit("ReadDir"); err != nil {
		return nil, verf, false, err
	}
	return f.FS.ReadDir(ctx, dir, cookie, verf, max)
}

func (f *faultFS) GetACL(ctx context.Context, h vfs.Handle) ([]vfs.ACE, error) {
	if err := f.hit("GetACL"); err != nil {
		return nil, err
	}
	return f.FS.GetACL(ctx, h)
}

func (f *faultFS) SetACL(ctx context.Context, h vfs.Handle, acl []vfs.ACE) error {
	if err := f.hit("SetACL"); err != nil {
		return err
	}
	return f.FS.SetACL(ctx, h, acl)
}

func (f *faultFS) GetXattr(ctx context.Context, h vfs.Handle, name string) ([]byte, error) {
	if err := f.hit("GetXattr"); err != nil {
		return nil, err
	}
	return f.FS.GetXattr(ctx, h, name)
}

func (f *faultFS) SetXattr(ctx context.Context, h vfs.Handle, name string, value []byte, create, replace bool) error {
	if err := f.hit("SetXattr"); err != nil {
		return err
	}
	return f.FS.SetXattr(ctx, h, name, value, create, replace)
}

func (f *faultFS) ListXattrs(ctx context.Context, h vfs.Handle) ([]string, error) {
	if err := f.hit("ListXattrs"); err != nil {
		return nil, err
	}
	return f.FS.ListXattrs(ctx, h)
}

func (f *faultFS) RemoveXattr(ctx context.Context, h vfs.Handle, name string) error {
	if err := f.hit("RemoveXattr"); err != nil {
		return err
	}
	return f.FS.RemoveXattr(ctx, h, name)
}

func (f *faultFS) Allocate(ctx context.Context, h vfs.Handle, off, length uint64) error {
	if err := f.hit("Allocate"); err != nil {
		return err
	}
	return f.FS.Allocate(ctx, h, off, length)
}

func (f *faultFS) Seek(ctx context.Context, h vfs.Handle, off uint64, hole bool) (uint64, error) {
	if err := f.hit("Seek"); err != nil {
		return 0, err
	}
	return f.FS.Seek(ctx, h, off, hole)
}

func (f *faultFS) Clone(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) error {
	if err := f.hit("Clone"); err != nil {
		return err
	}
	return f.FS.Clone(ctx, src, srcOff, dst, dstOff, count)
}

func (f *faultFS) Copy(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) (uint64, error) {
	if err := f.hit("Copy"); err != nil {
		return 0, err
	}
	return f.FS.Copy(ctx, src, srcOff, dst, dstOff, count)
}

// bareFS hides the optional interfaces of a file system, and the
// handles and attributes of its directory entries.
type bareFS struct{ vfs.FS }

func (b bareFS) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	ents, v, eof, err := b.FS.ReadDir(ctx, dir, cookie, verf, max)
	for i := range ents {
		ents[i].Handle, ents[i].Attr = nil, nil
	}
	return ents, v, eof, err
}

func (b bareFS) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	h, _, err := b.FS.Lookup(ctx, dir, name)
	return h, nil, err
}

// gssAuth accepts RPCSEC_GSS calls naming their principal in the
// credential body, standing for a security context.
type gssAuth struct{}

func (gssAuth) Accept(_ context.Context, call *rpc.Call, _ []byte, _ rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	return &rpc.Accepted{Info: rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Principal: string(call.Cred.Body), Service: rpc.RpcGssSvcNone}, Args: body}, nil
}

func sysCred(uid uint32) rpc.OpaqueAuth {
	b, _ := xdr.Marshal(&rpc.AuthsysParms{Machinename: "t", Uid: uid, Gid: uid})
	return rpc.OpaqueAuth{Flavor: rpc.AUTH_SYS, Body: b}
}

func gssCred(name string) rpc.OpaqueAuth {
	return rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: []byte(name)}
}

var (
	me     = sysCred(myUID)
	noAuth = rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}
)

func memExport(p string) *export.Export {
	return &export.Export{Path: p, FS: memfs.New(myUID, myGID), Squash: export.SquashNone}
}

func table(t *testing.T, exps ...*export.Export) *export.Table {
	t.Helper()
	tab := &export.Table{}
	for _, e := range exps {
		if err := tab.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return tab
}

// direct hands COMPOUNDs to a server's dispatcher, with any credential,
// context and remote address.
type direct struct {
	t      *testing.T
	s      *rpc.Server
	remote net.Addr
	xid    atomic.Uint32
}

func newDirect(t *testing.T, srv *nfs4.Server, tab *export.Table) *direct {
	t.Helper()
	srv.Exports = tab
	s := rpc.NewServer()
	s.SetAuth(rpc.RPCSEC_GSS, gssAuth{})
	srv.Register(s)
	return &direct{t: t, s: s, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}}
}

// dispatch hands an encoded COMPOUND to the server and returns the
// encoded reply.
func (d *direct) dispatch(ctx context.Context, cred rpc.OpaqueAuth, body xdr.Marshaler) ([]byte, error) {
	m := rpc.RpcMsg{Xid: d.xid.Add(1), Body: rpc.RpcMsgBody{Mtype: rpc.CALL, Cbody: &rpc.CallBody{Rpcvers: rpc.RPCVersion,
		Prog: nfs4.NFS4_PROGRAM, Vers: nfs4.NFS_V4, Proc: nfs4.NFSPROC4_COMPOUND, Cred: cred}}}
	var e xdr.Encoder
	if err := m.MarshalXDR(&e); err != nil {
		return nil, fmt.Errorf("call header: %w", err)
	}
	if err := body.MarshalXDR(&e); err != nil {
		return nil, fmt.Errorf("call body: %w", err)
	}
	return d.s.Dispatch(ctx, &rpc.Request{Msg: e.Bytes(), Network: "tcp", Remote: d.remote}), nil
}

// send dispatches an encoded COMPOUND and returns the accept status and,
// on success, the results.
func (d *direct) send(ctx context.Context, cred rpc.OpaqueAuth, body xdr.Marshaler) (rpc.AcceptStat, *nfs4.COMPOUND4res) {
	d.t.Helper()
	reply, err := d.dispatch(ctx, cred, body)
	if err != nil {
		d.t.Fatal(err)
	}
	return d.decode(reply)
}

func (d *direct) decode(reply []byte) (rpc.AcceptStat, *nfs4.COMPOUND4res) {
	d.t.Helper()
	dec := xdr.NewDecoder(reply)
	var r rpc.RpcMsg
	if err := r.UnmarshalXDR(dec); err != nil || r.Body.Rbody == nil || r.Body.Rbody.Areply == nil {
		d.t.Fatalf("reply: %v", err)
	}
	if st := r.Body.Rbody.Areply.ReplyData.Stat; st != rpc.SUCCESS {
		return st, nil
	}
	res := &nfs4.COMPOUND4res{}
	if err := res.UnmarshalXDR(dec); err != nil {
		d.t.Fatal(err)
	}
	return rpc.SUCCESS, res
}

// call runs ops as cred.
func (d *direct) call(cred rpc.OpaqueAuth, minor uint32, ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	d.t.Helper()
	st, res := d.send(context.Background(), cred, &nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs("t"), Minorversion: nfs4.Uint32T(minor), Argarray: ops})
	if st != rpc.SUCCESS {
		d.t.Fatalf("accept status %v", st)
	}
	return res
}

// marshalers encodes its elements one after the other.
type marshalers []xdr.Marshaler

func (m marshalers) MarshalXDR(e *xdr.Encoder) error {
	for _, x := range m {
		if err := x.MarshalXDR(e); err != nil {
			return err
		}
	}
	return nil
}

var defChan = nfs4.ChannelAttrs4{CaMaxrequestsize: 1 << 20, CaMaxresponsesize: 1 << 20, CaMaxresponsesizeCached: 64 << 10,
	CaMaxoperations: 16, CaMaxrequests: 4}

func exchangeID(owner string, verf byte, flags uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{
		EiaClientowner:  nfs4.ClientOwner4{CoVerifier: nfs4.Verifier4{verf}, CoOwnerid: []byte(owner)},
		EiaFlags:        nfs4.Uint32T(flags),
		EiaStateProtect: nfs4.StateProtect4A{SpaHow: nfs4.SP4_NONE}}}
}

func createSession(id nfs4.Clientid4, seq nfs4.Sequenceid4, flags uint32, fore, back nfs4.ChannelAttrs4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4args{
		CsaClientid: id, CsaSequence: seq, CsaFlags: nfs4.Uint32T(flags), CsaForeChanAttrs: fore, CsaBackChanAttrs: back,
		CsaSecParms: []nfs4.CallbackSecParms4{{CbSecflavor: nfs4.AUTH_NONE}}}}
}

func destroySession(s nfs4.Sessionid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_SESSION, OpdestroySession: &nfs4.DESTROYSESSION4args{DsaSessionid: s}}
}

func destroyClientid(id nfs4.Clientid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4args{DcaClientid: id}}
}

func bindConn(s nfs4.Sessionid4, dir nfs4.ChannelDirFromClient4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4args{BctsaSessid: s, BctsaDir: dir}}
}

func reclaimComplete(oneFS bool) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4args{RcaOneFs: oneFS}}
}

// sess is a 4.1 session of a direct server, using slot 0.
type sess struct {
	d     *direct
	cred  rpc.OpaqueAuth
	minor uint32
	id    nfs4.Sessionid4
	cl    nfs4.Clientid4
	seq   uint32
}

// session makes a client ID and a session for owner, as cred.
func (d *direct) session(cred rpc.OpaqueAuth, owner string, minor uint32, fore nfs4.ChannelAttrs4) *sess {
	d.t.Helper()
	res := d.call(cred, minor, exchangeID(owner, 1, 0))
	if res.Status != nfs4.NFS4_OK {
		d.t.Fatalf("EXCHANGE_ID: %v", res.Status)
	}
	eid := res.Resarray[0].OpexchangeId.EirResok4
	res = d.call(cred, minor, createSession(eid.EirClientid, eid.EirSequenceid, 0, fore, defChan))
	if res.Status != nfs4.NFS4_OK {
		d.t.Fatalf("CREATE_SESSION: %v", res.Status)
	}
	return &sess{d: d, cred: cred, minor: minor, id: res.Resarray[0].OpcreateSession.CsrResok4.CsrSessionid, cl: eid.EirClientid}
}

// run runs ops after SEQUENCE.
func (s *sess) run(ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	s.d.t.Helper()
	s.seq++
	return s.d.call(s.cred, s.minor, append([]nfs4.NfsArgop4{seqOp(s.id, 0, s.seq)}, ops...)...)
}

// ready completes the reclaims of a session's client.
func (s *sess) ready() *sess {
	s.d.t.Helper()
	if res := s.run(reclaimComplete(false)); res.Status != nfs4.NFS4_OK {
		s.d.t.Fatalf("RECLAIM_COMPLETE: %v", res.Status)
	}
	return s
}

// TestCompoundDecoding: malformed COMPOUND arguments.
func TestCompoundDecoding(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	tests := []struct {
		name   string
		body   words
		accept rpc.AcceptStat
		want   nfs4.Nfsstat4
		last   nfs4.NfsOpnum4
	}{
		{"no tag", words{}, rpc.GARBAGE_ARGS, 0, 0},
		{"no minor version", words{0}, rpc.GARBAGE_ARGS, 0, 0},
		{"no count", words{0, 0}, rpc.GARBAGE_ARGS, 0, 0},
		{"trailing bytes", words{0, 0, 0, 7}, rpc.GARBAGE_ARGS, 0, 0},
		// RFC 7530 15.2: a tag that is not UTF-8.
		{"bad tag", words{1, 0xff000000, 0, 0}, rpc.SUCCESS, nfs4.NFS4ERR_INVAL, 0},
		// The count promises more operations than were sent.
		{"short array", words{0, 0, 3, uint32(nfs4.OP_PUTROOTFH), uint32(nfs4.OP_ACCESS), nfs4.ACCESS4_READ}, rpc.SUCCESS, nfs4.NFS4ERR_BADXDR, nfs4.OP_ILLEGAL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, res := d.send(context.Background(), me, tc.body)
			if st != tc.accept {
				t.Fatalf("accept %v, want %v", st, tc.accept)
			}
			if res == nil {
				return
			}
			if res.Status != tc.want {
				t.Fatalf("status %v, want %v", res.Status, tc.want)
			}
			if tc.last != 0 && res.Resarray[len(res.Resarray)-1].Resop != tc.last {
				t.Fatalf("last result %v", res.Resarray[len(res.Resarray)-1].Resop)
			}
		})
	}
}

// TestUndecodableOps: an operation whose arguments do not decode ends
// the compound with a result of its own type (RFC 8881 15.2).
func TestUndecodableOps(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	s := d.session(me, "undecodable", 2, defChan)
	noArgs := map[nfs4.NfsOpnum4]bool{nfs4.OP_GETFH: true, nfs4.OP_LOOKUPP: true, nfs4.OP_PUTPUBFH: true, nfs4.OP_PUTROOTFH: true,
		nfs4.OP_READLINK: true, nfs4.OP_RESTOREFH: true, nfs4.OP_SAVEFH: true}
	for _, minor := range []uint32{0, 2} {
		last := nfs4.OP_RELEASE_LOCKOWNER
		if minor > 0 {
			last = nfs4.OP_REMOVEXATTR
		}
		for op := nfs4.OP_ACCESS; op <= last; op++ {
			body := marshalers{words{0, minor, 1}}
			if minor > 0 {
				s.seq++
				sq := seqOp(s.id, 0, s.seq)
				body = marshalers{words{0, minor, 2}, &sq}
			}
			body = append(body, words{uint32(op)})
			st, res := d.send(context.Background(), me, body)
			if st != rpc.SUCCESS {
				t.Fatalf("minor %d op %v: accept %v", minor, op, st)
			}
			r := res.Resarray[len(res.Resarray)-1]
			if r.Resop != op {
				t.Fatalf("minor %d op %v: last result %v", minor, op, r.Resop)
			}
			if !noArgs[op] && res.Status != nfs4.NFS4ERR_BADXDR {
				t.Fatalf("minor %d op %v: %v", minor, op, res.Status)
			}
		}
	}
	// Without a session, the first operation answers.
	for op := nfs4.OP_ACCESS; op <= nfs4.OP_REMOVEXATTR; op++ {
		if !noArgs[op] {
			continue
		}
		res := d.call(me, 1, nfs4.NfsArgop4{Argop: op})
		if res.Status != nfs4.NFS4ERR_OP_NOT_IN_SESSION || res.Resarray[0].Resop != op {
			t.Fatalf("op %v without a session: %v", op, res.Status)
		}
	}
}

// TestNotOnlyOp: the operations allowed without SEQUENCE must then be
// alone (RFC 8881 18.34.3, 18.35.3, 18.36.3, 18.37.3, 18.50.3).
func TestNotOnlyOp(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	s := d.session(me, "notonly", 1, defChan)
	other := d.session(me, "notonly-other", 1, defChan)
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"exchange_id", []nfs4.NfsArgop4{exchangeID("x", 1, 0), putroot()}, nfs4.NFS4ERR_NOT_ONLY_OP},
		{"create_session", []nfs4.NfsArgop4{createSession(s.cl, 9, 0, defChan, defChan), putroot()}, nfs4.NFS4ERR_NOT_ONLY_OP},
		{"destroy_session", []nfs4.NfsArgop4{destroySession(s.id), putroot()}, nfs4.NFS4ERR_NOT_ONLY_OP},
		{"destroy_clientid", []nfs4.NfsArgop4{destroyClientid(s.cl), putroot()}, nfs4.NFS4ERR_NOT_ONLY_OP},
		{"bind_conn_to_session", []nfs4.NfsArgop4{bindConn(s.id, nfs4.CDFC4_FORE), putroot()}, nfs4.NFS4ERR_NOT_ONLY_OP},
		{"not first", []nfs4.NfsArgop4{putroot(), exchangeID("x", 1, 0)}, nfs4.NFS4ERR_OP_NOT_IN_SESSION},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := d.call(me, 1, tc.ops...)
			if res.Status != tc.want || len(res.Resarray) != 1 || res.Resarray[0].Resop != tc.ops[0].Argop {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	// After SEQUENCE, destroying the compound's own session must come
	// last; another session may go anywhere.
	if res := s.run(destroySession(s.id), putroot()); res.Status != nfs4.NFS4ERR_NOT_ONLY_OP {
		t.Fatalf("DESTROY_SESSION of its own session, not last: %v", res.Status)
	}
	if res := s.run(destroySession(other.id), putroot()); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_SESSION of another session: %v", res.Status)
	}
	if res := s.run(destroySession(other.id)); res.Status != nfs4.NFS4ERR_BADSESSION {
		t.Fatalf("DESTROY_SESSION of a session gone: %v", res.Status)
	}
	if res := s.run(destroySession(s.id)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_SESSION of its own session, last: %v", res.Status)
	}
}

// TestCreateSession: RFC 8881 18.36.
func TestCreateSession(t *testing.T) {
	var c clock
	d := newDirect(t, &nfs4.Server{Lease: time.Minute, Now: c.now}, memTab())
	small := func(f func(*nfs4.ChannelAttrs4)) nfs4.ChannelAttrs4 {
		a := defChan
		f(&a)
		return a
	}
	res := d.call(me, 0, nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{
		Client: nfs4.NfsClientId4{Id: []byte("v40")}}})
	v40 := res.Resarray[0].Opsetclientid.Resok4.Clientid
	tests := []struct {
		name        string
		cred        rpc.OpaqueAuth
		before      func()
		clientid    func(nfs4.Clientid4) nfs4.Clientid4
		seq         int
		flags       uint32
		fore, back  nfs4.ChannelAttrs4
		want        nfs4.Nfsstat4
		wantFlags   uint32
		wantSession bool
	}{
		// A server without a persistent reply cache or RDMA grants
		// neither.
		{name: "persist and rdma", flags: nfs4.CREATE_SESSION4_FLAG_PERSIST | nfs4.CREATE_SESSION4_FLAG_CONN_RDMA, want: nfs4.NFS4_OK},
		{name: "undefined flag", flags: 0x8, want: nfs4.NFS4ERR_INVAL},
		{name: "fore request", fore: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxrequestsize = 127 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "fore response", fore: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxresponsesize = 127 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "fore one op", fore: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxoperations = 1 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "back request", back: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxrequestsize = 255 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "back response", back: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxresponsesize = 255 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "back one op", back: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxoperations = 1 }), want: nfs4.NFS4ERR_TOOSMALL},
		{name: "smallest", fore: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxrequestsize, a.CaMaxresponsesize, a.CaMaxoperations = 128, 128, 2 }),
			back: small(func(a *nfs4.ChannelAttrs4) { a.CaMaxrequestsize, a.CaMaxresponsesize, a.CaMaxoperations = 256, 256, 2 }), want: nfs4.NFS4_OK},
		// RFC 8881 18.36.4: neither the next sequence nor a replay.
		{name: "previous sequence", seq: -1, want: nfs4.NFS4ERR_SEQ_MISORDERED},
		{name: "another principal", cred: sysCred(4242), want: nfs4.NFS4ERR_CLID_INUSE},
		{name: "unknown client", clientid: func(nfs4.Clientid4) nfs4.Clientid4 { return 0xdead }, want: nfs4.NFS4ERR_STALE_CLIENTID},
		{name: "4.0 client", clientid: func(nfs4.Clientid4) nfs4.Clientid4 { return v40 }, want: nfs4.NFS4ERR_STALE_CLIENTID},
		// RFC 8881 18.35.4: an unconfirmed record lives for a lease.
		{name: "expired unconfirmed", before: func() { c.advance(2 * time.Minute) }, want: nfs4.NFS4ERR_STALE_CLIENTID},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := d.call(me, 1, exchangeID("cs"+itoa(i), 1, 0))
			eid := res.Resarray[0].OpexchangeId.EirResok4
			cred, id, fore, back := me, eid.EirClientid, defChan, defChan
			if tc.cred.Flavor != 0 {
				cred = tc.cred
			}
			if tc.clientid != nil {
				id = tc.clientid(id)
			}
			if tc.fore.CaMaxoperations != 0 {
				fore = tc.fore
			}
			if tc.back.CaMaxoperations != 0 {
				back = tc.back
			}
			if tc.before != nil {
				tc.before()
			}
			seq := nfs4.Sequenceid4(int(eid.EirSequenceid) + tc.seq)
			res = d.call(cred, 1, createSession(id, seq, tc.flags, fore, back))
			if res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			if tc.want != nfs4.NFS4_OK {
				return
			}
			ok := res.Resarray[0].OpcreateSession.CsrResok4
			if ok.CsrFlags != 0 || ok.CsrSequence != seq {
				t.Fatalf("flags %#x, sequence %v", ok.CsrFlags, ok.CsrSequence)
			}
		})
	}
}

// TestCreateSessionWire: what needs a connection or an encoding the
// client library refuses to produce.
func TestCreateSessionWire(t *testing.T) {
	port := serve(t, &nfs4.Server{})
	r := newRaw(t, port)
	res := r.call(1, exchangeID("wire", 1, 0))
	eid := res.Resarray[0].OpexchangeId.EirResok4
	// ca_rdma_ird<1> with two elements.
	ird := defChan
	ird.CaRdmaIrd = []nfs4.Uint32T{0xdeadbeef}
	b, err := xdr.Marshal(&nfs4.COMPOUND4args{Minorversion: 1, Argarray: []nfs4.NfsArgop4{createSession(eid.EirClientid, eid.EirSequenceid, 0, ird, defChan)}})
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte{0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef}, []byte{0, 0, 0, 2, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef}, 1)
	res = &nfs4.COMPOUND4res{}
	if err := r.c.Call(context.Background(), nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND, rawBytes(b), res); err != nil {
		t.Fatal(err)
	}
	if res.Status != nfs4.NFS4ERR_BADXDR {
		t.Fatalf("two ca_rdma_ird: %v", res.Status)
	}
	// The connection joins the backchannel when asked.
	res = r.call(1, createSession(eid.EirClientid, eid.EirSequenceid, nfs4.CREATE_SESSION4_FLAG_CONN_BACK_CHAN, defChan, defChan))
	if res.Status != nfs4.NFS4_OK || res.Resarray[0].OpcreateSession.CsrResok4.CsrFlags != nfs4.CREATE_SESSION4_FLAG_CONN_BACK_CHAN {
		t.Fatalf("CONN_BACK_CHAN: %v", res.Status)
	}
	sid := res.Resarray[0].OpcreateSession.CsrResok4.CsrSessionid
	r2 := newRaw(t, port)
	for _, tc := range []struct {
		dir  nfs4.ChannelDirFromClient4
		want nfs4.ChannelDirFromServer4
	}{{nfs4.CDFC4_FORE, nfs4.CDFS4_FORE}, {nfs4.CDFC4_BACK, nfs4.CDFS4_BACK}, {nfs4.CDFC4_BACK_OR_BOTH, nfs4.CDFS4_BOTH}} {
		res := r2.call(1, bindConn(sid, tc.dir))
		if res.Status != nfs4.NFS4_OK || res.Resarray[0].OpbindConnToSession.BctsrResok4.BctsrDir != tc.want {
			t.Fatalf("BIND_CONN_TO_SESSION %v: %v", tc.dir, res.Status)
		}
	}
	if res := r2.call(1, bindConn(sid, 9)); res.Status != nfs4.NFS4ERR_INVAL {
		t.Fatalf("BIND_CONN_TO_SESSION of an unknown direction: %v", res.Status)
	}
}

// rawBytes is an already encoded value.
type rawBytes []byte

func (b rawBytes) MarshalXDR(e *xdr.Encoder) error { return e.PutFixedOpaque(b) }

// TestMachCred: SP4_MACH_CRED binds the client ID's management to the
// principal that created it (RFC 8881 18.35.3, 2.10.8.3).
func TestMachCred(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	host, user := gssCred("host@client"), gssCred("alice")
	a := exchangeID("mach", 1, 0)
	a.OpexchangeId.EiaStateProtect = nfs4.StateProtect4A{SpaHow: nfs4.SP4_MACH_CRED, SpaMachOps: &nfs4.StateProtectOps4{
		SpoMustEnforce: nfs4.Bitmap(uint32(nfs4.OP_CREATE_SESSION), uint32(nfs4.OP_DESTROY_SESSION), uint32(nfs4.OP_DESTROY_CLIENTID),
			uint32(nfs4.OP_BIND_CONN_TO_SESSION), uint32(nfs4.OP_EXCHANGE_ID), uint32(nfs4.OP_CLOSE))}}
	res := d.call(host, 1, a)
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("EXCHANGE_ID: %v", res.Status)
	}
	eid := res.Resarray[0].OpexchangeId.EirResok4
	sp := eid.EirStateProtect
	if sp.SprHow != nfs4.SP4_MACH_CRED || sp.SprMachOps.SpoMustEnforce.Has(uint32(nfs4.OP_CLOSE)) || !sp.SprMachOps.SpoMustEnforce.Has(uint32(nfs4.OP_DESTROY_SESSION)) {
		t.Fatalf("state protection: %+v", sp)
	}
	if res := d.call(user, 1, createSession(eid.EirClientid, eid.EirSequenceid, 0, defChan, defChan)); res.Status != nfs4.NFS4ERR_ACCESS {
		t.Fatalf("CREATE_SESSION by another principal: %v", res.Status)
	}
	res = d.call(host, 1, createSession(eid.EirClientid, eid.EirSequenceid, 0, defChan, defChan))
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("CREATE_SESSION: %v", res.Status)
	}
	sid := res.Resarray[0].OpcreateSession.CsrResok4.CsrSessionid
	for _, op := range []nfs4.NfsArgop4{bindConn(sid, nfs4.CDFC4_FORE), destroySession(sid), destroyClientid(eid.EirClientid)} {
		if res := d.call(user, 1, op); res.Status != nfs4.NFS4ERR_ACCESS {
			t.Fatalf("%v by another principal: %v", op.Argop, res.Status)
		}
	}
	// A datagram has no connection to bind.
	if res := d.call(host, 1, bindConn(sid, nfs4.CDFC4_FORE)); res.Status != nfs4.NFS4ERR_INVAL {
		t.Fatalf("BIND_CONN_TO_SESSION without a connection: %v", res.Status)
	}
	if res := d.call(host, 1, destroySession(sid)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_SESSION: %v", res.Status)
	}
	if res := d.call(host, 1, destroyClientid(eid.EirClientid)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_CLIENTID: %v", res.Status)
	}
	if res := d.call(host, 1, destroyClientid(eid.EirClientid)); res.Status != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Fatalf("DESTROY_CLIENTID of a client gone: %v", res.Status)
	}
}

// TestExchangeIDCases: the cases of RFC 8881 18.35.4.
func TestExchangeIDCases(t *testing.T) {
	var c clock
	d := newDirect(t, &nfs4.Server{Lease: time.Minute, Scope: "scope", Now: c.now}, memTab())
	ex := func(cred rpc.OpaqueAuth, owner string, verf byte, flags uint32) (*nfs4.EXCHANGEID4resok, nfs4.Nfsstat4) {
		res := d.call(cred, 1, exchangeID(owner, verf, flags))
		return res.Resarray[0].OpexchangeId.EirResok4, res.Status
	}
	const upd = nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A
	other := sysCred(4242)
	d.session(me, "conf", 1, defChan)
	if _, st := ex(me, "conf", 1, 0x8); st != nfs4.NFS4ERR_INVAL {
		t.Fatalf("undefined flag: %v", st)
	}
	// RFC 7862 14.1: a flag of 4.2, undefined in 4.1.
	if _, st := ex(me, "conf", 1, nfs4.EXCHGID4_FLAG_SUPP_FENCE_OPS); st != nfs4.NFS4ERR_INVAL {
		t.Fatalf("4.2 flag in 4.1: %v", st)
	}
	if res := d.call(me, 2, exchangeID("conf42", 1, nfs4.EXCHGID4_FLAG_SUPP_FENCE_OPS)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("4.2 flag in 4.2: %v", res.Status)
	}
	if _, st := ex(me, "conf", 1, nfs4.EXCHGID4_FLAG_CONFIRMED_R); st != nfs4.NFS4ERR_INVAL {
		t.Fatalf("a result flag: %v", st)
	}
	if ok, _ := ex(me, "conf", 1, 0); string(ok.EirServerScope) != "scope" || ok.EirFlags&nfs4.EXCHGID4_FLAG_CONFIRMED_R == 0 {
		t.Fatalf("scope %q, flags %#x", ok.EirServerScope, ok.EirFlags)
	}
	tests := []struct {
		name  string
		cred  rpc.OpaqueAuth
		owner string
		verf  byte
		flags uint32
		want  nfs4.Nfsstat4
	}{
		{"update of no record", me, "none", 1, upd, nfs4.NFS4ERR_NOENT},
		{"update by another principal", other, "conf", 1, upd, nfs4.NFS4ERR_PERM},
		{"update with another verifier", me, "conf", 2, upd, nfs4.NFS4ERR_NOT_SAME},
		{"update", me, "conf", 1, upd, nfs4.NFS4_OK},
		{"in use by another principal", other, "conf", 1, 0, nfs4.NFS4ERR_CLID_INUSE},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, st := ex(tc.cred, tc.owner, tc.verf, tc.flags); st != tc.want {
				t.Fatalf("got %v, want %v", st, tc.want)
			}
		})
	}
	// Only an unconfirmed record: an update finds nothing.
	ex(me, "unconf", 1, 0)
	if _, st := ex(me, "unconf", 1, upd); st != nfs4.NFS4ERR_NOENT {
		t.Fatalf("update of an unconfirmed record: %v", st)
	}
	// A client restart: the new record replaces the old one once
	// confirmed, and the old sessions go.
	old := d.session(me, "restart", 1, defChan)
	ok, _ := ex(me, "restart", 2, 0)
	if ok.EirClientid == old.cl {
		t.Fatal("restart kept the client ID")
	}
	if res := old.run(); res.Status != nfs4.NFS4_OK {
		t.Fatalf("old session before the confirmation: %v", res.Status)
	}
	if res := d.call(me, 1, createSession(ok.EirClientid, ok.EirSequenceid, 0, defChan, defChan)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("CREATE_SESSION: %v", res.Status)
	}
	if res := old.run(); res.Status != nfs4.NFS4ERR_BADSESSION {
		t.Fatalf("old session after the confirmation: %v", res.Status)
	}
	// A record without state, or whose lease expired, is not in use.
	free := d.session(me, "free", 1, defChan)
	d.call(me, 1, destroySession(free.id))
	if ok, st := ex(other, "free", 1, 0); st != nfs4.NFS4_OK || ok.EirClientid == free.cl {
		t.Fatalf("other principal, no state: %v", st)
	}
	d.session(me, "lapsed", 1, defChan)
	c.advance(2 * time.Minute)
	if _, st := ex(other, "lapsed", 1, 0); st != nfs4.NFS4_OK {
		t.Fatalf("other principal, lease expired: %v", st)
	}
	if _, st := ex(noAuth, "anonymous", 1, 0); st != nfs4.NFS4_OK {
		t.Fatalf("AUTH_NONE: %v", st)
	}
}

// TestSequenceLimits: the channel limits of a session (RFC 8881
// 2.10.6.4, 18.46.3).
func TestSequenceLimits(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	tight := defChan
	tight.CaMaxrequestsize, tight.CaMaxresponsesize, tight.CaMaxresponsesizeCached = 512, 512, 10
	s := d.session(me, "limits", 1, tight)
	all := getattrMap(nfs4.Bitmap(nfs4.FATTR4_SUPPORTED_ATTRS, nfs4.FATTR4_TYPE, nfs4.FATTR4_FH_EXPIRE_TYPE, nfs4.FATTR4_CHANGE,
		nfs4.FATTR4_SIZE, nfs4.FATTR4_LINK_SUPPORT, nfs4.FATTR4_SYMLINK_SUPPORT, nfs4.FATTR4_NAMED_ATTR, nfs4.FATTR4_FSID,
		nfs4.FATTR4_UNIQUE_HANDLES, nfs4.FATTR4_LEASE_TIME, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FILEHANDLE))
	seqTag := func(tag string, cache bool, ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
		s.seq++
		sq := seqOp(s.id, 0, s.seq)
		sq.Opsequence.SaCachethis = cache
		st, res := d.send(context.Background(), me, &nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs(tag), Minorversion: 1,
			Argarray: append([]nfs4.NfsArgop4{sq}, ops...)})
		if st != rpc.SUCCESS {
			t.Fatalf("accept %v", st)
		}
		if res.Status != nfs4.NFS4_OK && len(res.Resarray) == 1 {
			s.seq-- // the slot was not used
		}
		return res
	}
	tests := []struct {
		name  string
		tag   string
		cache bool
		ops   []nfs4.NfsArgop4
		want  nfs4.Nfsstat4
		n     int
	}{
		{"request too big", "t", false, []nfs4.NfsArgop4{putroot(), lookup(string(make([]byte, 600)))}, nfs4.NFS4ERR_REQ_TOO_BIG, 1},
		// A 508-byte request whose reply, SEQUENCE's alone, is 516.
		{"no reply fits", string(make([]byte, 460)), false, nil, nfs4.NFS4ERR_REP_TOO_BIG, 1},
		{"no reply can be cached", "t", true, nil, nfs4.NFS4ERR_REP_TOO_BIG_TO_CACHE, 1},
		{"reply too big", "t", false, []nfs4.NfsArgop4{putroot(), all, all, all, all, all, all}, nfs4.NFS4ERR_REP_TOO_BIG, 7},
		{"lone sequence", "t", false, nil, nfs4.NFS4_OK, 1},
		{"reply too big to cache", "t", true, []nfs4.NfsArgop4{putroot()}, nfs4.NFS4ERR_REP_TOO_BIG_TO_CACHE, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := seqTag(tc.tag, tc.cache, tc.ops...)
			if res.Status != tc.want || len(res.Resarray) != tc.n {
				t.Fatalf("got %v with %d results, want %v with %d", res.Status, len(res.Resarray), tc.want, tc.n)
			}
		})
	}
}

// TestSlotReplay: a slot's retransmissions and concurrent use (RFC 8881
// 2.10.6.2).
func TestSlotReplay(t *testing.T) {
	ffs := newFaultFS()
	tab := table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone})
	d := newDirect(t, &nfs4.Server{}, tab)
	s := d.session(me, "slots", 1, defChan)
	root := s.run(putroot(), lookup("mem"), getfh()).Resarray[3].Opgetfh.Resok4.Object
	// A retransmission that is a lone SEQUENCE where the original was
	// not cached.
	s.run(putroot())
	if res := d.call(me, 1, seqOp(s.id, 0, s.seq)); res.Status != nfs4.NFS4ERR_RETRY_UNCACHED_REP {
		t.Fatalf("lone SEQUENCE retry of an uncached reply: %v", res.Status)
	}
	// A slot in use answers NFS4ERR_DELAY.
	entered, release := ffs.hold("GetAttr")
	s.seq++
	body := &nfs4.COMPOUND4args{Minorversion: 1, Argarray: []nfs4.NfsArgop4{seqOp(s.id, 0, s.seq), putfh(root), getattr(nfs4.FATTR4_SIZE)}}
	done := make(chan []byte)
	go func() {
		reply, _ := d.dispatch(context.Background(), me, body)
		done <- reply
	}()
	<-entered
	if res := d.call(me, 1, seqOp(s.id, 0, s.seq), putroot()); res.Status != nfs4.NFS4ERR_DELAY {
		t.Fatalf("slot in use: %v", res.Status)
	}
	close(release)
	if st, res := d.decode(<-done); st != rpc.SUCCESS || res.Status != nfs4.NFS4_OK {
		t.Fatalf("held compound: %v", st)
	}
}

// TestUnencodableReply: a reply that cannot be encoded leaves the slot
// usable, and its retransmission is not run again.
func TestUnencodableReply(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: longFS{memfs.New(myUID, myGID)}, Squash: export.SquashNone}))
	s := d.session(me, "long", 1, defChan).ready()
	ops := []nfs4.NfsArgop4{putroot(), lookup("mem"), create("d", nfs4.Createtype4{Type: nfs4.NF4DIR}), getfh()}
	s.seq++
	st, _ := d.send(context.Background(), me, &nfs4.COMPOUND4args{Minorversion: 1, Argarray: append([]nfs4.NfsArgop4{seqOp(s.id, 0, s.seq)}, ops...)})
	if st != rpc.SYSTEM_ERR {
		t.Fatalf("accept %v", st)
	}
	if res := d.call(me, 1, append([]nfs4.NfsArgop4{seqOp(s.id, 0, s.seq)}, ops...)...); res.Status != nfs4.NFS4ERR_RETRY_UNCACHED_REP {
		t.Fatalf("retransmission: %v", res.Status)
	}
	if res := s.run(putroot()); res.Status != nfs4.NFS4_OK {
		t.Fatalf("next request: %v", res.Status)
	}
}

// longFS returns handles longer than NFSv4 allows.
type longFS struct{ vfs.FS }

func (l longFS) Mkdir(ctx context.Context, dir vfs.Handle, name string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	h, a, err := l.FS.Mkdir(ctx, dir, name, s)
	return append(h, make([]byte, nfs4.NFS4_FHSIZE)...), a, err
}

// fhOf returns the handle of a path below the root, looked up as cred.
func (d *direct) fhOf(cred rpc.OpaqueAuth, names ...string) []byte {
	d.t.Helper()
	ops := []nfs4.NfsArgop4{putroot()}
	for _, n := range names {
		ops = append(ops, lookup(n))
	}
	res := d.call(cred, 0, append(ops, getfh())...)
	if res.Status != nfs4.NFS4_OK {
		d.t.Fatalf("lookup %v: %v", names, res.Status)
	}
	return res.Resarray[len(ops)].Opgetfh.Resok4.Object
}

// TestStatusOf: file system errors as NFS statuses.
func TestStatusOf(t *testing.T) {
	ffs := newFaultFS()
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}))
	root := d.fhOf(me, "mem")
	tests := []struct {
		err  error
		want nfs4.Nfsstat4
	}{
		{export.ErrBadHandle, nfs4.NFS4ERR_BADHANDLE},
		{export.ErrFlavor, nfs4.NFS4ERR_WRONGSEC},
		{export.ErrClient, nfs4.NFS4ERR_ACCESS},
		{export.ErrInsecure, nfs4.NFS4ERR_ACCESS},
		{vfs.ErrBadCookie, nfs4.NFS4ERR_BAD_COOKIE},
		{vfs.ErrNotSync, nfs4.NFS4ERR_NOT_SAME},
		{errors.New("unexpected"), nfs4.NFS4ERR_SERVERFAULT},
		{syscall.EPERM, nfs4.NFS4ERR_PERM},
		{syscall.ENOENT, nfs4.NFS4ERR_NOENT},
		{syscall.EIO, nfs4.NFS4ERR_IO},
		{syscall.ENXIO, nfs4.NFS4ERR_NXIO},
		{syscall.EACCES, nfs4.NFS4ERR_ACCESS},
		{syscall.EEXIST, nfs4.NFS4ERR_EXIST},
		{syscall.EXDEV, nfs4.NFS4ERR_XDEV},
		{syscall.ENOTDIR, nfs4.NFS4ERR_NOTDIR},
		{syscall.EISDIR, nfs4.NFS4ERR_ISDIR},
		{syscall.EINVAL, nfs4.NFS4ERR_INVAL},
		{syscall.EFBIG, nfs4.NFS4ERR_FBIG},
		{syscall.ENOSPC, nfs4.NFS4ERR_NOSPC},
		{syscall.EROFS, nfs4.NFS4ERR_ROFS},
		{syscall.EMLINK, nfs4.NFS4ERR_MLINK},
		{syscall.ENAMETOOLONG, nfs4.NFS4ERR_NAMETOOLONG},
		{syscall.ENOTEMPTY, nfs4.NFS4ERR_NOTEMPTY},
		{syscall.EDQUOT, nfs4.NFS4ERR_DQUOT},
		{syscall.ESTALE, nfs4.NFS4ERR_STALE},
		{syscall.EBADF, nfs4.NFS4ERR_BADHANDLE},
		{syscall.EOPNOTSUPP, nfs4.NFS4ERR_NOTSUPP},
		{syscall.ENOSYS, nfs4.NFS4ERR_NOTSUPP},
		{syscall.ELOOP, nfs4.NFS4ERR_SYMLINK},
		{syscall.EAGAIN, nfs4.NFS4ERR_DELAY},
		{syscall.ENODATA, nfs4.NFS4ERR_NOXATTR},
		{syscall.E2BIG, nfs4.NFS4ERR_XATTR2BIG},
		{syscall.ERANGE, nfs4.NFS4ERR_XATTR2BIG},
		{syscall.EDOM, nfs4.NFS4ERR_IO},
	}
	for _, tc := range tests {
		t.Run(tc.err.Error(), func(t *testing.T) {
			ffs.fail("GetAttr", fmt.Errorf("getattr: %w", tc.err), 0)
			defer ffs.heal()
			if res := d.call(me, 0, putfh(root), getattr(nfs4.FATTR4_TYPE)); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
}

// TestUnsupportedOps: optional operations the server does not offer.
func TestUnsupportedOps(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	s := d.session(me, "unsupported", 2, defChan).ready()
	tests := []struct {
		op   nfs4.NfsOpnum4
		want nfs4.Nfsstat4
	}{
		{nfs4.OP_DELEGPURGE, nfs4.NFS4ERR_NOTSUPP},
		{nfs4.OP_OPENATTR, nfs4.NFS4ERR_NOTSUPP},
		// RFC 8881 18.47.3: the client ID has no SSV protection.
		{nfs4.OP_SET_SSV, nfs4.NFS4ERR_INVAL},
		// Copies are synchronous: no offload stateid exists.
		{nfs4.OP_OFFLOAD_CANCEL, nfs4.NFS4ERR_BAD_STATEID},
		{nfs4.OP_OFFLOAD_STATUS, nfs4.NFS4ERR_BAD_STATEID},
		{nfs4.OP_WRITE_SAME, nfs4.NFS4ERR_NOTSUPP},
	}
	for _, tc := range tests {
		t.Run(tc.op.String(), func(t *testing.T) {
			if res := s.run(putroot(), nfs4.NfsArgop4{Argop: tc.op}); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	// PUTPUBFH is PUTROOTFH.
	res := d.call(me, 0, nfs4.NfsArgop4{Argop: nfs4.OP_PUTPUBFH}, getfh(), putroot(), getfh())
	if res.Status != nfs4.NFS4_OK || !bytes.Equal(res.Resarray[1].Opgetfh.Resok4.Object, res.Resarray[3].Opgetfh.Resok4.Object) {
		t.Fatalf("PUTPUBFH: %v", res.Status)
	}
}

// TestCanceledCompound: a compound whose call went away stops with
// NFS4ERR_DELAY.
func TestCanceledCompound(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, memTab())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st, res := d.send(ctx, me, &nfs4.COMPOUND4args{Argarray: []nfs4.NfsArgop4{putroot(), getfh()}})
	if st != rpc.SUCCESS || res.Status != nfs4.NFS4ERR_DELAY || len(res.Resarray) != 1 || res.Resarray[0].Resop != nfs4.OP_PUTROOTFH {
		t.Fatalf("canceled: %v %+v", st, res)
	}
}

// TestSecurityPolicy: flavor, client address and source port checks
// (RFC 8881 2.6.3.1, RFC 7530 16.31.5).
func TestSecurityPolicy(t *testing.T) {
	krb := &export.Export{Path: "/krb", FS: memfs.New(myUID, myGID), Squash: export.SquashNone,
		Flavors: []export.Flavor{export.FlavorKrb5, export.FlavorKrb5i, export.FlavorKrb5p, export.FlavorSys, export.FlavorNone}}
	gssOnly := &export.Export{Path: "/gss", FS: memfs.New(myUID, myGID), Squash: export.SquashNone, Flavors: []export.Flavor{export.FlavorKrb5}}
	far := &export.Export{Path: "/far", FS: memfs.New(myUID, myGID), Clients: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	secure := &export.Export{Path: "/secure", FS: memfs.New(myUID, myGID), Secure: true}
	d := newDirect(t, &nfs4.Server{}, table(t, krb, gssOnly, far, secure))
	alice := gssCred("alice")
	gss := d.fhOf(alice, "gss")
	if _, _, err := gssOnly.FS.Mkdir(context.Background(), gssOnly.FS.Root(), "sub", nil); err != nil {
		t.Fatal(err)
	}
	sub := d.fhOf(alice, "gss", "sub")
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
		at   int
	}{
		{"putfh then getattr", []nfs4.NfsArgop4{putfh(gss), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4ERR_WRONGSEC, 0},
		{"putfh savefh getattr", []nfs4.NfsArgop4{putfh(gss), savefh(), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4ERR_WRONGSEC, 0},
		{"restorefh then getattr", []nfs4.NfsArgop4{putfh(gss), savefh(), putroot(), restore(), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4ERR_WRONGSEC, 3},
		{"putfh alone", []nfs4.NfsArgop4{putfh(gss)}, nfs4.NFS4_OK, 0},
		{"putfh savefh", []nfs4.NfsArgop4{putfh(gss), savefh()}, nfs4.NFS4_OK, 1},
		{"two puts", []nfs4.NfsArgop4{putfh(gss), putroot(), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4_OK, 2},
		{"putfh then lookup", []nfs4.NfsArgop4{putfh(gss), lookup("sub")}, nfs4.NFS4ERR_WRONGSEC, 1},
		{"putfh then lookupp", []nfs4.NfsArgop4{putfh(sub), lookupp()}, nfs4.NFS4ERR_WRONGSEC, 1},
		{"lookup into the export", []nfs4.NfsArgop4{putroot(), lookup("gss")}, nfs4.NFS4ERR_WRONGSEC, 1},
		{"secinfo", []nfs4.NfsArgop4{putfh(gss), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4("sub")}}}, nfs4.NFS4_OK, 1},
		// Exports the address may not reach are not in the namespace.
		{"client not allowed", []nfs4.NfsArgop4{putroot(), lookup("far")}, nfs4.NFS4ERR_NOENT, 1},
		{"handle of a client not allowed", []nfs4.NfsArgop4{putfh(far.Handle(far.FS.Root())), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4ERR_ACCESS, 1},
		{"port not reserved", []nfs4.NfsArgop4{putfh(secure.Handle(secure.FS.Root())), getattr(nfs4.FATTR4_TYPE)}, nfs4.NFS4ERR_ACCESS, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := d.call(me, 0, tc.ops...)
			if res.Status != tc.want || len(res.Resarray) != tc.at+1 {
				t.Fatalf("got %v at %d, want %v at %d", res.Status, len(res.Resarray)-1, tc.want, tc.at)
			}
		})
	}
	// SECINFO lists the export's flavors, the pseudo root those of
	// every export.
	res := d.call(me, 0, putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4("krb")}})
	var got []string
	for _, f := range res.Resarray[1].Opsecinfo.Resok4 {
		s := itoa(int(f.Flavor))
		if f.FlavorInfo != nil {
			s += "/" + itoa(int(f.FlavorInfo.Service))
		}
		got = append(got, s)
	}
	if fmt.Sprint(got) != "[6/1 6/2 6/3 1 0]" {
		t.Fatalf("SECINFO: %v", got)
	}
	s := d.session(alice, "secinfo", 1, defChan)
	sn := nfs4.SECINFONONAME4args(nfs4.SECINFO_STYLE4_CURRENT_FH)
	res = s.run(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: sn})
	if res.Status != nfs4.NFS4_OK || len(res.Resarray[2].OpsecinfoNoName.Resok4) != 5 {
		t.Fatalf("SECINFO_NO_NAME of the pseudo root: %v %+v", res.Status, res.Resarray[2].OpsecinfoNoName.Resok4)
	}
}

// tree fills fs: a directory d holding x, a file f, a symlink l, a FIFO
// p, a file secret only its owner reads and a directory private only
// its owner enters.
func tree(t *testing.T, fs vfs.FS) {
	t.Helper()
	ctx := context.Background()
	root := fs.Root()
	mode := func(m uint32) *vfs.SetAttr {
		uid, gid := myUID, myGID
		return &vfs.SetAttr{Mode: &m, UID: &uid, GID: &gid}
	}
	d, _, err := fs.Mkdir(ctx, root, "d", mode(0o755))
	if err == nil {
		_, _, err = fs.Create(ctx, d, "x", vfs.Unchecked, mode(0o644), [8]byte{})
	}
	var f vfs.Handle
	if err == nil {
		f, _, err = fs.Create(ctx, root, "f", vfs.Unchecked, mode(0o644), [8]byte{})
	}
	if err == nil {
		_, _, err = fs.Write(ctx, f, []byte("0123456789abcdef"), 0, vfs.FileSync)
	}
	if err == nil {
		_, _, err = fs.Symlink(ctx, root, "l", "f", mode(0o777))
	}
	if err == nil {
		_, _, err = fs.Mknod(ctx, root, "p", vfs.TypeFIFO, 0, 0, mode(0o644))
	}
	if err == nil {
		_, _, err = fs.Create(ctx, root, "secret", vfs.Unchecked, mode(0o600), [8]byte{})
	}
	var private vfs.Handle
	if err == nil {
		private, _, err = fs.Mkdir(ctx, root, "private", mode(0o700))
	}
	if err == nil {
		_, _, err = fs.Create(ctx, private, "inside", vfs.Unchecked, mode(0o666), [8]byte{})
	}
	if err != nil {
		t.Fatal(err)
	}
}

// sticky adds a sticky directory tmp holding mine, of the tree's
// owner, and theirs, of user 4242.
func sticky(t *testing.T, fs vfs.FS) {
	t.Helper()
	ctx := context.Background()
	attr := func(m, uid uint32) *vfs.SetAttr { return &vfs.SetAttr{Mode: &m, UID: &uid, GID: &uid} }
	d, _, err := fs.Mkdir(ctx, fs.Root(), "tmp", attr(0o1777, myUID))
	if err == nil {
		_, _, err = fs.Create(ctx, d, "mine", vfs.Unchecked, attr(0o644, myUID), [8]byte{})
	}
	if err == nil {
		_, _, err = fs.Create(ctx, d, "theirs", vfs.Unchecked, attr(0o644, 4242), [8]byte{})
	}
	if err == nil {
		_, _, err = fs.Create(ctx, fs.Root(), "suid", vfs.Unchecked, attr(0o4666, myUID), [8]byte{})
	}
	if err != nil {
		t.Fatal(err)
	}
}

// opCase is a compound expected to stop with want at its last
// operation, or to succeed.
type opCase struct {
	name  string
	fail  string // a faultFS method made to fail with EIO
	skip  int    // calls to that method let through first
	cred  *rpc.OpaqueAuth
	minor uint32
	ops   []nfs4.NfsArgop4
	want  nfs4.Nfsstat4
}

// runCases runs each case on d, in a 4.1 or 4.2 session when minor
// asks for one.
func runCases(t *testing.T, d *direct, ffs *faultFS, cases []opCase) {
	t.Helper()
	sessions := map[string]*sess{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cred := me
			if tc.cred != nil {
				cred = *tc.cred
			}
			if tc.fail != "" {
				ffs.fail(tc.fail, syscall.EIO, tc.skip)
				defer ffs.heal()
			}
			var res *nfs4.COMPOUND4res
			if tc.minor == 0 {
				res = d.call(cred, 0, tc.ops...)
			} else {
				key := string(cred.Body) + itoa(int(tc.minor))
				s := sessions[key]
				if s == nil {
					s = d.session(cred, key, tc.minor, defChan).ready()
					sessions[key] = s
				}
				res = s.run(tc.ops...)
				res.Resarray = res.Resarray[1:]
			}
			if res.Status != tc.want {
				t.Fatalf("got %v at op %d, want %v", res.Status, len(res.Resarray)-1, tc.want)
			}
			if tc.want != nfs4.NFS4_OK && len(res.Resarray) != len(tc.ops) {
				t.Fatalf("%v at op %d, want it at op %d", res.Status, len(res.Resarray)-1, len(tc.ops)-1)
			}
		})
	}
}

func readSid(sid nfs4.Stateid4) nfs4.NfsArgop4 { return readOp(sid, 0, 4) }

func commitOp(off, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_COMMIT, Opcommit: &nfs4.COMMIT4args{Offset: nfs4.Offset4(off), Count: nfs4.Count4(n)}}
}

func linkOp(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LINK, Oplink: &nfs4.LINK4args{Newname: nfs4.Component4(name)}}
}

func removeOp(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_REMOVE, Opremove: &nfs4.REMOVE4args{Target: nfs4.Component4(name)}}
}

func renameOp(from, to string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_RENAME, Oprename: &nfs4.RENAME4args{Oldname: nfs4.Component4(from), Newname: nfs4.Component4(to)}}
}

// TestFileOps: the errors of the operations on files RFC 7530 16 and
// RFC 8881 18 list, file system failures included.
func TestFileOps(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	ro := memExport("/ro")
	ro.ReadOnly = true
	tree(t, ro.FS)
	far := memExport("/far")
	far.Clients = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	d := newDirect(t, &nfs4.Server{}, table(t,
		&export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone},
		&export.Export{Path: "/bare", FS: bareFS{ffs}, Squash: export.SquashNone},
		ro, memExport("/two"), far))
	sticky(t, ffs)
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	roFH := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"ro"}, names...)...)) }
	two := putfh(d.fhOf(me, "two"))
	other := sysCred(4242)
	bad := "\xff"
	sized := func(n uint64) nfs4.NfsArgop4 {
		a := nfs4.Attrs{}
		nfs4.Set(a, nfs4.FATTR4_SIZE, nfs4.Fattr4Size(n))
		return setattr(a)
	}
	typed := nfs4.Attrs{}
	nfs4.Set(typed, nfs4.FATTR4_TYPE, nfs4.Fattr4Type(nfs4.NF4REG))
	moded := nfs4.Attrs{}
	nfs4.Set(moded, nfs4.FATTR4_MODE, nfs4.Fattr4Mode(0o600))
	w := func(data []byte, off uint64, how nfs4.StableHow4) nfs4.NfsArgop4 {
		return nfs4.NfsArgop4{Argop: nfs4.OP_WRITE, Opwrite: &nfs4.WRITE4args{Stateid: anonSid, Offset: nfs4.Offset4(off), Stable: how, Data: data}}
	}
	aclAttrs := nfs4.Attrs{}
	nfs4.Set(aclAttrs, nfs4.FATTR4_ACL, nfs4.Fattr4Acl{{Type: nfs4.ACE4_ACCESS_ALLOWED_ACE_TYPE, AccessMask: nfs4.ACE4_READ_DATA, Who: nfs4.Utf8strMixed("OWNER@")}})
	aclFA, _ := aclAttrs.Encode()
	mkdirACL := func(name string) nfs4.NfsArgop4 {
		return nfs4.NfsArgop4{Argop: nfs4.OP_CREATE, Opcreate: &nfs4.CREATE4args{Objtype: nfs4.Createtype4{Type: nfs4.NF4DIR}, Objname: nfs4.Component4(name), Createattrs: aclFA}}
	}
	runCases(t, d, ffs, []opCase{
		{name: "access of an export no longer reachable", ops: []nfs4.NfsArgop4{putfh(far.Handle(far.FS.Root())), access(nfs4.ACCESS4_READ)}, want: nfs4.NFS4ERR_ACCESS},
		{name: "create with an acl", ops: []nfs4.NfsArgop4{mem(), mkdirACL("acl")}},
		{name: "create with an acl failing", fail: "SetACL", ops: []nfs4.NfsArgop4{mem(), mkdirACL("acl2")}, want: nfs4.NFS4ERR_IO},
		{name: "create with an acl failing getattr", fail: "GetAttr", skip: 1, ops: []nfs4.NfsArgop4{mem(), mkdirACL("acl3")}, want: nfs4.NFS4ERR_IO},
		{name: "remove from a sticky directory", cred: &other, ops: []nfs4.NfsArgop4{mem("tmp"), removeOp("mine")}, want: nfs4.NFS4ERR_ACCESS},
		{name: "rename over a file in a sticky directory", cred: &other, ops: []nfs4.NfsArgop4{mem("tmp"), savefh(), renameOp("theirs", "mine")}, want: nfs4.NFS4ERR_ACCESS},
		{name: "remove without attributes from lookup", ops: []nfs4.NfsArgop4{putfh(d.fhOf(me, "bare")), removeOp("f")}, want: nfs4.NFS4ERR_SERVERFAULT},
		{name: "lookup without search permission", ops: []nfs4.NfsArgop4{lookup("d")}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "lookup of an empty name", ops: []nfs4.NfsArgop4{mem(), lookup("")}, want: nfs4.NFS4ERR_INVAL},
		{name: "lookup of a bad name", ops: []nfs4.NfsArgop4{mem(), lookup(bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "lookup in a file", ops: []nfs4.NfsArgop4{mem("f"), lookup("x")}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "lookup in a symlink", ops: []nfs4.NfsArgop4{mem("l"), lookup("x")}, want: nfs4.NFS4ERR_SYMLINK},
		{name: "lookup in a symlink 4.1", minor: 1, ops: []nfs4.NfsArgop4{mem("l"), lookup("x")}, want: nfs4.NFS4ERR_SYMLINK},
		{name: "lookup in a private directory", cred: &other, ops: []nfs4.NfsArgop4{mem("private"), lookup("x")}, want: nfs4.NFS4ERR_ACCESS},
		{name: "lookup of a missing name", ops: []nfs4.NfsArgop4{mem(), lookup("missing")}, want: nfs4.NFS4ERR_NOENT},
		{name: "lookup failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem(), lookup("d")}, want: nfs4.NFS4ERR_IO},
		{name: "lookupp without a handle", ops: []nfs4.NfsArgop4{lookupp()}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "lookupp of a file", ops: []nfs4.NfsArgop4{mem("f"), lookupp()}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "lookupp failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem("d"), lookupp()}, want: nfs4.NFS4ERR_IO},
		{name: "lookupp failing parent", fail: "Parent", ops: []nfs4.NfsArgop4{mem("d"), lookupp()}, want: nfs4.NFS4ERR_IO},
		{name: "getattr without a handle", ops: []nfs4.NfsArgop4{getattr(nfs4.FATTR4_TYPE)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "getattr of a write-only attribute", ops: []nfs4.NfsArgop4{mem(), getattr(nfs4.FATTR4_TIME_ACCESS_SET)}, want: nfs4.NFS4ERR_INVAL},
		{name: "getattr failing getacl", fail: "GetACL", ops: []nfs4.NfsArgop4{mem(), getattr(nfs4.FATTR4_ACL)}, want: nfs4.NFS4ERR_IO},
		{name: "setattr without a handle", ops: []nfs4.NfsArgop4{setattr(moded)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "setattr read-only export", ops: []nfs4.NfsArgop4{roFH("f"), setattr(moded)}, want: nfs4.NFS4ERR_ROFS},
		{name: "setattr pseudo", ops: []nfs4.NfsArgop4{putroot(), setattr(moded)}, want: nfs4.NFS4ERR_ROFS},
		{name: "setattr of a read-only attribute", ops: []nfs4.NfsArgop4{mem("f"), setattr(typed)}, want: nfs4.NFS4ERR_INVAL},
		{name: "setattr failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem("f"), setattr(moded)}, want: nfs4.NFS4ERR_IO},
		{name: "setattr size of a directory", ops: []nfs4.NfsArgop4{mem("d"), sized(0)}, want: nfs4.NFS4ERR_ISDIR},
		{name: "setattr size of a FIFO 4.1", minor: 1, ops: []nfs4.NfsArgop4{mem("p"), sized(0)}, want: nfs4.NFS4ERR_WRONG_TYPE},
		{name: "setattr size with a bad stateid", ops: []nfs4.NfsArgop4{mem("f"), nfs4.NfsArgop4{Argop: nfs4.OP_SETATTR, Opsetattr: &nfs4.SETATTR4args{Stateid: bogusSid, ObjAttributes: func() nfs4.Fattr4 {
			a := nfs4.Attrs{}
			nfs4.Set(a, nfs4.FATTR4_SIZE, nfs4.Fattr4Size(1))
			f, _ := a.Encode()
			return f
		}()}}}, want: nfs4.NFS4ERR_STALE_STATEID},
		{name: "setattr failing", fail: "SetAttr", ops: []nfs4.NfsArgop4{mem("f"), setattr(moded)}, want: nfs4.NFS4ERR_IO},
		{name: "access without a handle", ops: []nfs4.NfsArgop4{access(nfs4.ACCESS4_READ)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "access of unknown bits", ops: []nfs4.NfsArgop4{mem(), access(0x8000)}, want: nfs4.NFS4ERR_INVAL},
		{name: "access of xattr bits in 4.0", ops: []nfs4.NfsArgop4{mem(), access(nfs4.ACCESS4_XAREAD)}, want: nfs4.NFS4ERR_INVAL},
		{name: "access of xattr bits in 4.2", minor: 2, ops: []nfs4.NfsArgop4{mem("f"), access(nfs4.ACCESS4_XAREAD | nfs4.ACCESS4_XAWRITE | nfs4.ACCESS4_XALIST)}},
		{name: "access failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem(), access(nfs4.ACCESS4_READ)}, want: nfs4.NFS4ERR_IO},
		{name: "access read-only directory", ops: []nfs4.NfsArgop4{roFH("d"), access(nfs4.ACCESS4_DELETE | nfs4.ACCESS4_MODIFY)}},
		{name: "readlink without a handle", ops: []nfs4.NfsArgop4{readlink()}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "readlink failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem("l"), readlink()}, want: nfs4.NFS4ERR_IO},
		{name: "readlink of a directory", ops: []nfs4.NfsArgop4{mem("d"), readlink()}, want: nfs4.NFS4ERR_INVAL},
		{name: "readlink of a directory 4.1", minor: 1, ops: []nfs4.NfsArgop4{mem("d"), readlink()}, want: nfs4.NFS4ERR_ISDIR},
		{name: "readlink of a file 4.1", minor: 1, ops: []nfs4.NfsArgop4{mem("f"), readlink()}, want: nfs4.NFS4ERR_WRONG_TYPE},
		{name: "readlink failing", fail: "Readlink", ops: []nfs4.NfsArgop4{mem("l"), readlink()}, want: nfs4.NFS4ERR_IO},
		{name: "read without a handle", ops: []nfs4.NfsArgop4{readSid(anonSid)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "read pseudo", ops: []nfs4.NfsArgop4{putroot(), readSid(anonSid)}, want: nfs4.NFS4ERR_ISDIR},
		{name: "read failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem("f"), readSid(anonSid)}, want: nfs4.NFS4ERR_IO},
		{name: "read of a directory", ops: []nfs4.NfsArgop4{mem("d"), readSid(anonSid)}, want: nfs4.NFS4ERR_ISDIR},
		{name: "read of a symlink", ops: []nfs4.NfsArgop4{mem("l"), readSid(anonSid)}, want: nfs4.NFS4ERR_SYMLINK},
		{name: "read of a FIFO", ops: []nfs4.NfsArgop4{mem("p"), readSid(anonSid)}, want: nfs4.NFS4ERR_INVAL},
		{name: "read of a FIFO 4.1", minor: 1, ops: []nfs4.NfsArgop4{mem("p"), readSid(anonSid)}, want: nfs4.NFS4ERR_WRONG_TYPE},
		{name: "read without permission", cred: &other, ops: []nfs4.NfsArgop4{mem("secret"), readSid(anonSid)}, want: nfs4.NFS4ERR_ACCESS},
		{name: "read by another user", cred: &other, ops: []nfs4.NfsArgop4{mem("f"), readSid(anonSid)}},
		{name: "read failing", fail: "Read", ops: []nfs4.NfsArgop4{mem("f"), readSid(anonSid)}, want: nfs4.NFS4ERR_IO},
		{name: "write read-only export", ops: []nfs4.NfsArgop4{roFH("f"), w([]byte("x"), 0, nfs4.FILE_SYNC4)}, want: nfs4.NFS4ERR_ROFS},
		{name: "write without permission", cred: &other, ops: []nfs4.NfsArgop4{mem("f"), w([]byte("x"), 0, nfs4.FILE_SYNC4)}, want: nfs4.NFS4ERR_ACCESS},
		{name: "write of a bad stability", ops: []nfs4.NfsArgop4{mem("f"), w([]byte("x"), 0, 7)}, want: nfs4.NFS4ERR_INVAL},
		{name: "write past the largest offset", ops: []nfs4.NfsArgop4{mem("f"), w([]byte("x"), 1<<64-1, nfs4.FILE_SYNC4)}, want: nfs4.NFS4ERR_FBIG},
		{name: "write of nothing", ops: []nfs4.NfsArgop4{mem("f"), w(nil, 0, nfs4.UNSTABLE4)}},
		{name: "write failing", fail: "Write", ops: []nfs4.NfsArgop4{mem("f"), w([]byte("x"), 0, nfs4.FILE_SYNC4)}, want: nfs4.NFS4ERR_IO},
		{name: "write without a handle", ops: []nfs4.NfsArgop4{w([]byte("x"), 0, nfs4.FILE_SYNC4)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "commit of a directory", ops: []nfs4.NfsArgop4{mem("d"), commitOp(0, 0)}, want: nfs4.NFS4ERR_ISDIR},
		{name: "commit past the largest offset", ops: []nfs4.NfsArgop4{mem("f"), commitOp(1<<64-1, 2)}, want: nfs4.NFS4ERR_INVAL},
		{name: "commit failing", fail: "Commit", ops: []nfs4.NfsArgop4{mem("f"), commitOp(0, 0)}, want: nfs4.NFS4ERR_IO},
		{name: "create of a bad name", ops: []nfs4.NfsArgop4{mem(), mkdir(bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "create without a handle", ops: []nfs4.NfsArgop4{mkdir("n")}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "create pseudo", ops: []nfs4.NfsArgop4{putroot(), mkdir("n")}, want: nfs4.NFS4ERR_ROFS},
		{name: "create read-only export", ops: []nfs4.NfsArgop4{roFH(), mkdir("n")}, want: nfs4.NFS4ERR_ROFS},
		{name: "create in a file", ops: []nfs4.NfsArgop4{mem("f"), mkdir("n")}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "create without permission", cred: &other, ops: []nfs4.NfsArgop4{mem("d"), mkdir("n")}, want: nfs4.NFS4ERR_ACCESS},
		{name: "create with a read-only attribute", ops: []nfs4.NfsArgop4{mem(), nfs4.NfsArgop4{Argop: nfs4.OP_CREATE, Opcreate: &nfs4.CREATE4args{Objtype: nfs4.Createtype4{Type: nfs4.NF4DIR}, Objname: nfs4.Component4("n"), Createattrs: func() nfs4.Fattr4 { f, _ := typed.Encode(); return f }()}}}, want: nfs4.NFS4ERR_INVAL},
		{name: "create of an empty symlink", ops: []nfs4.NfsArgop4{mem(), symlink("n", "")}, want: nfs4.NFS4ERR_INVAL},
		{name: "create of a bad symlink", ops: []nfs4.NfsArgop4{mem(), symlink("n", bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "create of a regular file", ops: []nfs4.NfsArgop4{mem(), create("n", nfs4.Createtype4{Type: nfs4.NF4REG})}, want: nfs4.NFS4ERR_BADTYPE},
		{name: "create of a block device", ops: []nfs4.NfsArgop4{mem(), create("blk", nfs4.Createtype4{Type: nfs4.NF4BLK, Devdata: &nfs4.Specdata4{Specdata1: 8, Specdata2: 1}})}},
		{name: "create of a char device", ops: []nfs4.NfsArgop4{mem(), create("chr", nfs4.Createtype4{Type: nfs4.NF4CHR, Devdata: &nfs4.Specdata4{Specdata1: 1, Specdata2: 3}})}},
		{name: "create of a socket", ops: []nfs4.NfsArgop4{mem(), create("sock", nfs4.Createtype4{Type: nfs4.NF4SOCK})}},
		{name: "create of a FIFO", ops: []nfs4.NfsArgop4{mem(), create("fifo", nfs4.Createtype4{Type: nfs4.NF4FIFO})}},
		{name: "create of an existing name", ops: []nfs4.NfsArgop4{mem(), mkdir("d")}, want: nfs4.NFS4ERR_EXIST},
		{name: "create failing", fail: "Mkdir", ops: []nfs4.NfsArgop4{mem(), mkdir("n")}, want: nfs4.NFS4ERR_IO},
		{name: "link of a bad name", ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem(), linkOp(bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "link without a saved handle", ops: []nfs4.NfsArgop4{mem(), linkOp("n")}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "link into pseudo", ops: []nfs4.NfsArgop4{mem("f"), savefh(), putroot(), linkOp("n")}, want: nfs4.NFS4ERR_ROFS},
		{name: "link across exports", ops: []nfs4.NfsArgop4{mem("f"), savefh(), two, linkOp("n")}, want: nfs4.NFS4ERR_XDEV},
		{name: "link into a file", ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem("f"), linkOp("n")}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "link of a directory", ops: []nfs4.NfsArgop4{mem("d"), savefh(), mem(), linkOp("n")}, want: nfs4.NFS4ERR_ISDIR},
		{name: "link failing getattr of the source", fail: "GetAttr", skip: 1, ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem(), linkOp("n")}, want: nfs4.NFS4ERR_IO},
		{name: "link failing", fail: "Link", ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem(), linkOp("n")}, want: nfs4.NFS4ERR_IO},
		{name: "link", ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem("d"), linkOp("hard")}},
		{name: "remove of a bad name", ops: []nfs4.NfsArgop4{mem(), removeOp(bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "remove pseudo", ops: []nfs4.NfsArgop4{putroot(), removeOp("mem")}, want: nfs4.NFS4ERR_ROFS},
		{name: "remove of a missing name", ops: []nfs4.NfsArgop4{mem(), removeOp("missing")}, want: nfs4.NFS4ERR_NOENT},
		{name: "remove of a non-empty directory", ops: []nfs4.NfsArgop4{mem(), removeOp("d")}, want: nfs4.NFS4ERR_NOTEMPTY},
		{name: "remove failing", fail: "Remove", ops: []nfs4.NfsArgop4{mem("d"), removeOp("x")}, want: nfs4.NFS4ERR_IO},
		{name: "remove of a directory", ops: []nfs4.NfsArgop4{mem(), mkdir("gone"), lookupp(), removeOp("gone")}},
		{name: "rename of a bad name", ops: []nfs4.NfsArgop4{mem(), savefh(), renameOp(bad, "n")}, want: nfs4.NFS4ERR_INVAL},
		{name: "rename to a bad name", ops: []nfs4.NfsArgop4{mem(), savefh(), renameOp("f", bad)}, want: nfs4.NFS4ERR_INVAL},
		{name: "rename without a saved handle", ops: []nfs4.NfsArgop4{mem(), renameOp("f", "n")}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "rename from pseudo", ops: []nfs4.NfsArgop4{putroot(), savefh(), mem(), renameOp("mem", "n")}, want: nfs4.NFS4ERR_ROFS},
		{name: "rename across exports", ops: []nfs4.NfsArgop4{mem(), savefh(), two, renameOp("f", "n")}, want: nfs4.NFS4ERR_XDEV},
		{name: "rename into a file", ops: []nfs4.NfsArgop4{mem(), savefh(), mem("f"), renameOp("f", "n")}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "rename from a file", ops: []nfs4.NfsArgop4{mem("f"), savefh(), mem(), renameOp("f", "n")}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "rename of a missing name", ops: []nfs4.NfsArgop4{mem(), savefh(), renameOp("missing", "n")}, want: nfs4.NFS4ERR_NOENT},
		{name: "rename failing", fail: "Rename", ops: []nfs4.NfsArgop4{mem(), savefh(), renameOp("f", "n")}, want: nfs4.NFS4ERR_IO},
		{name: "rename failing getattr of the source", fail: "GetAttr", skip: 1, ops: []nfs4.NfsArgop4{mem(), savefh(), mem("d"), renameOp("f", "n")}, want: nfs4.NFS4ERR_IO},
	})
}

func readdirOp(cookie uint64, verf nfs4.Verifier4, dircount, maxcount uint32, bits ...uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{
		Cookie: nfs4.NfsCookie4(cookie), Cookieverf: verf, Dircount: nfs4.Count4(dircount), Maxcount: nfs4.Count4(maxcount),
		AttrRequest: nfs4.Bitmap(bits...)}}
}

// entries returns the names and rdattr_error statuses of a READDIR
// reply.
func entries(t *testing.T, r nfs4.NfsResop4) (names []string, errs []nfs4.Nfsstat4, eof bool) {
	t.Helper()
	ok := r.Opreaddir.Resok4
	for e := ok.Reply.Entries; e != nil; e = e.Nextentry {
		names = append(names, string(e.Name))
		a, err := nfs4.DecodeAttrs(&e.Attrs)
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := a[nfs4.FATTR4_RDATTR_ERROR].(*nfs4.Fattr4RdattrError); ok {
			errs = append(errs, nfs4.Nfsstat4(*v))
		}
	}
	return names, errs, ok.Reply.Eof
}

// TestReaddir: READDIR of exports and of the pseudo file system (RFC
// 7530 16.24, RFC 8881 18.23).
func TestReaddir(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	far := memExport("/far")
	far.Clients = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	d := newDirect(t, &nfs4.Server{}, table(t,
		&export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone},
		&export.Export{Path: "/top/bare", FS: bareFS{ffs}, Squash: export.SquashNone},
		far))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	bare := putfh(d.fhOf(me, "top", "bare"))
	other := sysCred(4242)
	var none nfs4.Verifier4
	runCases(t, d, ffs, []opCase{
		{name: "without a handle", ops: []nfs4.NfsArgop4{readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "reserved cookie", ops: []nfs4.NfsArgop4{mem(), readdirOp(1, none, 0, 4096)}, want: nfs4.NFS4ERR_BAD_COOKIE},
		{name: "write-only attribute", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 4096, nfs4.FATTR4_TIME_MODIFY_SET)}, want: nfs4.NFS4ERR_INVAL},
		{name: "no room for the reply", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 15)}, want: nfs4.NFS4ERR_TOOSMALL},
		{name: "no room for an entry", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 24)}, want: nfs4.NFS4ERR_TOOSMALL},
		{name: "of a file", ops: []nfs4.NfsArgop4{mem("f"), readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_NOTDIR},
		{name: "failing getattr", fail: "GetAttr", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_IO},
		{name: "without permission", cred: &other, ops: []nfs4.NfsArgop4{mem("private"), readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_ACCESS},
		{name: "failing", fail: "ReadDir", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_IO},
		{name: "failing getacl", fail: "GetACL", ops: []nfs4.NfsArgop4{mem(), readdirOp(0, none, 0, 4096, nfs4.FATTR4_ACL)}, want: nfs4.NFS4ERR_IO},
		{name: "failing entry getattr", fail: "GetAttr", skip: 1, ops: []nfs4.NfsArgop4{bare, readdirOp(0, none, 0, 4096, nfs4.FATTR4_TYPE)}, want: nfs4.NFS4ERR_IO},
		{name: "of an export no longer reachable", ops: []nfs4.NfsArgop4{putfh(far.Handle(far.FS.Root())), readdirOp(0, none, 0, 4096)}, want: nfs4.NFS4ERR_ACCESS},
		{name: "pseudo cookie past the end", ops: []nfs4.NfsArgop4{putroot(), readdirOp(100, none, 0, 4096)}, want: nfs4.NFS4ERR_BAD_COOKIE},
		{name: "pseudo failing export root", fail: "GetAttr", ops: []nfs4.NfsArgop4{putroot(), readdirOp(0, none, 0, 4096, nfs4.FATTR4_TYPE)}, want: nfs4.NFS4ERR_IO},
	})
	t.Run("rdattr_error", func(t *testing.T) {
		// RFC 7530 16.24.4: an entry whose attributes fail carries
		// the error instead of failing the READDIR.
		ffs.fail("GetAttr", syscall.EIO, 2)
		defer ffs.heal()
		res := d.call(me, 0, bare, readdirOp(0, none, 0, 4096, nfs4.FATTR4_TYPE, nfs4.FATTR4_RDATTR_ERROR))
		if res.Status != nfs4.NFS4_OK {
			t.Fatal(res.Status)
		}
		if _, errs, _ := entries(t, res.Resarray[1]); len(errs) != 6 || errs[0] != nfs4.NFS4_OK || errs[5] != nfs4.NFS4ERR_IO {
			t.Fatalf("rdattr_error: %v", errs)
		}
		ffs.heal()
		ffs.fail("GetAttr", syscall.EIO, 0)
		res = d.call(me, 0, putroot(), readdirOp(0, none, 0, 4096, nfs4.FATTR4_TYPE, nfs4.FATTR4_RDATTR_ERROR))
		if _, errs, _ := entries(t, res.Resarray[1]); res.Status != nfs4.NFS4_OK || len(errs) != 2 || errs[0] != nfs4.NFS4ERR_IO {
			t.Fatalf("pseudo rdattr_error: %v %v", res.Status, errs)
		}
	})
	t.Run("entry gone", func(t *testing.T) {
		// An entry removed between the listing and its lookup is
		// left out.
		ffs.fail("Lookup", syscall.ENOENT, 5)
		defer ffs.heal()
		res := d.call(me, 0, bare, readdirOp(0, none, 0, 4096))
		if names, _, eof := entries(t, res.Resarray[1]); res.Status != nfs4.NFS4_OK || len(names) != 5 || !eof {
			t.Fatalf("got %v %v", res.Status, names)
		}
	})
	t.Run("pages", func(t *testing.T) {
		// Walk the export and the pseudo root one entry at a time:
		// a short maxcount or dircount ends a page early.
		for _, tc := range []struct {
			name      string
			at        nfs4.NfsArgop4
			want      int
			dir, maxc uint32
		}{
			{"export by maxcount", mem(), 6, 0, 52},
			{"export by dircount", mem(), 6, 1, 4096},
			{"pseudo by maxcount", putroot(), 2, 0, 52},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var all []string
				cookie, verf := uint64(0), none
				for range 20 {
					res := d.call(me, 0, tc.at, readdirOp(cookie, verf, tc.dir, tc.maxc))
					if res.Status != nfs4.NFS4_OK {
						t.Fatalf("cookie %d: %v", cookie, res.Status)
					}
					ok := res.Resarray[1].Opreaddir.Resok4
					for e := ok.Reply.Entries; e != nil; e = e.Nextentry {
						all = append(all, string(e.Name))
						cookie = uint64(e.Cookie)
					}
					verf = ok.Cookieverf
					if ok.Reply.Eof {
						break
					}
				}
				if len(all) != tc.want {
					t.Fatalf("got %v", all)
				}
			})
		}
	})
}

func allocOp(dealloc bool, sid nfs4.Stateid4, off, n uint64) nfs4.NfsArgop4 {
	if dealloc {
		return nfs4.NfsArgop4{Argop: nfs4.OP_DEALLOCATE, Opdeallocate: &nfs4.DEALLOCATE4args{DaStateid: sid, DaOffset: nfs4.Offset4(off), DaLength: nfs4.Length4(n)}}
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_ALLOCATE, Opallocate: &nfs4.ALLOCATE4args{AaStateid: sid, AaOffset: nfs4.Offset4(off), AaLength: nfs4.Length4(n)}}
}

func seekOp(off uint64, what nfs4.DataContent4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SEEK, Opseek: &nfs4.SEEK4args{SaStateid: anonSid, SaOffset: nfs4.Offset4(off), SaWhat: what}}
}

func readPlusOp(off uint64, n uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4args{RpaStateid: anonSid, RpaOffset: nfs4.Offset4(off), RpaCount: nfs4.Count4(n)}}
}

func copyOp(src, dst, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_COPY, Opcopy: &nfs4.COPY4args{CaSrcOffset: nfs4.Offset4(src), CaDstOffset: nfs4.Offset4(dst), CaCount: nfs4.Length4(n), CaSynchronous: true}}
}

func cloneOp(src, dst, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_CLONE, Opclone: &nfs4.CLONE4args{ClSrcOffset: nfs4.Offset4(src), ClDstOffset: nfs4.Offset4(dst), ClCount: nfs4.Length4(n)}}
}

func getxattrOp(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETXATTR, Opgetxattr: &nfs4.GETXATTR4args{GxaName: nfs4.Xattrkey4(name)}}
}

func setxattrOp(how nfs4.SetxattrOption4, name string, v []byte) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SETXATTR, Opsetxattr: &nfs4.SETXATTR4args{SxaOption: how, SxaKey: nfs4.Xattrkey4(name), SxaValue: v}}
}

func listxattrsOp(cookie uint64, n uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LISTXATTRS, Oplistxattrs: &nfs4.LISTXATTRS4args{LxaCookie: nfs4.NfsCookie4(cookie), LxaMaxcount: nfs4.Count4(n)}}
}

func removexattrOp(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_REMOVEXATTR, Opremovexattr: &nfs4.REMOVEXATTR4args{RxaName: nfs4.Xattrkey4(name)}}
}

// TestV42Ops: the errors of the NFSv4.2 operations (RFC 7862 15, RFC
// 8276 8.4), on a file system with and without the optional
// interfaces.
func TestV42Ops(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	d := newDirect(t, &nfs4.Server{}, table(t,
		&export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone},
		&export.Export{Path: "/bare", FS: bareFS{ffs}, Squash: export.SquashNone}))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	bare := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"bare"}, names...)...)) }
	other := sysCred(4242)
	big := make([]byte, 64<<10+1)
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	cases := []opCase{
		{name: "allocate of a directory", ops: ops(mem("d"), allocOp(false, anonSid, 0, 1)), want: nfs4.NFS4ERR_ISDIR},
		{name: "allocate without permission", cred: &other, ops: ops(mem("f"), allocOp(false, anonSid, 0, 1)), want: nfs4.NFS4ERR_ACCESS},
		{name: "allocate unsupported", ops: ops(bare("f"), allocOp(false, anonSid, 0, 1)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "allocate past the largest offset", ops: ops(mem("f"), allocOp(false, anonSid, 1<<64-1, 2)), want: nfs4.NFS4ERR_FBIG},
		{name: "allocate failing", fail: "Allocate", ops: ops(mem("f"), allocOp(false, anonSid, 0, 1)), want: nfs4.NFS4ERR_IO},
		{name: "deallocate", ops: ops(mem("f"), allocOp(true, anonSid, 32, 1))},
		{name: "seek in a directory", ops: ops(mem("d"), seekOp(0, nfs4.NFS4_CONTENT_DATA)), want: nfs4.NFS4ERR_ISDIR},
		{name: "seek of an unknown content", ops: ops(mem("f"), seekOp(0, 7)), want: nfs4.NFS4ERR_UNION_NOTSUPP},
		{name: "seek past the end", ops: ops(mem("f"), seekOp(16, nfs4.NFS4_CONTENT_DATA)), want: nfs4.NFS4ERR_NXIO},
		{name: "seek data unsupported", ops: ops(bare("f"), seekOp(1, nfs4.NFS4_CONTENT_DATA))},
		{name: "seek hole unsupported", ops: ops(bare("f"), seekOp(1, nfs4.NFS4_CONTENT_HOLE))},
		{name: "seek failing", fail: "Seek", ops: ops(mem("f"), seekOp(0, nfs4.NFS4_CONTENT_DATA)), want: nfs4.NFS4ERR_IO},
		{name: "read_plus of a directory", ops: ops(mem("d"), readPlusOp(0, 4)), want: nfs4.NFS4ERR_ISDIR},
		{name: "read_plus failing seek", fail: "Seek", ops: ops(mem("f"), readPlusOp(0, 4)), want: nfs4.NFS4ERR_IO},
		{name: "read_plus failing read", fail: "Read", ops: ops(mem("f"), readPlusOp(0, 4)), want: nfs4.NFS4ERR_IO},
		{name: "read_plus unsupported", ops: ops(bare("f"), readPlusOp(0, 4))},
		{name: "copy from another server", ops: ops(mem("f"), savefh(), mem("d", "x"), nfs4.NfsArgop4{Argop: nfs4.OP_COPY, Opcopy: &nfs4.COPY4args{CaSourceServer: []nfs4.Netloc4{{NlType: nfs4.NL4_NAME, NlName: nfs4.Utf8strCis("elsewhere")}}}}), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "copy without a saved handle", ops: ops(mem("f"), copyOp(0, 0, 1)), want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "copy into a directory", ops: ops(mem("f"), savefh(), mem("d"), copyOp(0, 0, 1)), want: nfs4.NFS4ERR_ISDIR},
		{name: "copy of a directory", ops: ops(mem("d"), savefh(), mem("f"), copyOp(0, 0, 1)), want: nfs4.NFS4ERR_ISDIR},
		{name: "copy of an unreadable file", cred: &other, ops: ops(mem("secret"), savefh(), mem("d", "x"), copyOp(0, 0, 1)), want: nfs4.NFS4ERR_ACCESS},
		{name: "copy into an unwritable file", cred: &other, ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(0, 0, 1)), want: nfs4.NFS4ERR_ACCESS},
		{name: "copy from past the end", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(17, 0, 1)), want: nfs4.NFS4ERR_INVAL},
		{name: "copy of a range past the end", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(8, 0, 9)), want: nfs4.NFS4ERR_INVAL},
		{name: "copy past the largest offset", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(0, 1<<64-1, 2)), want: nfs4.NFS4ERR_FBIG},
		{name: "copy onto an overlapping range", ops: ops(mem("f"), savefh(), mem("f"), copyOp(0, 4, 8)), want: nfs4.NFS4ERR_INVAL},
		{name: "copy failing", fail: "Copy", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(0, 0, 0)), want: nfs4.NFS4ERR_IO},
		{name: "copy to the end", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(4, 0, 0))},
		{name: "copy across file systems", ops: ops(mem("f"), savefh(), bare("d", "x"), copyOp(0, 0, 0))},
		{name: "copy across file systems failing read", fail: "Read", ops: ops(mem("f"), savefh(), bare("d", "x"), copyOp(0, 0, 0)), want: nfs4.NFS4ERR_IO},
		{name: "copy across file systems failing write", fail: "Write", ops: ops(mem("f"), savefh(), bare("d", "x"), copyOp(0, 0, 0)), want: nfs4.NFS4ERR_IO},
		{name: "copy failing commit", fail: "Commit", ops: ops(mem("f"), savefh(), mem("d", "x"), copyOp(0, 0, 0)), want: nfs4.NFS4ERR_IO},
		{name: "clone into a directory", ops: ops(mem("f"), savefh(), mem("d"), cloneOp(0, 0, 1)), want: nfs4.NFS4ERR_ISDIR},
		{name: "clone unsupported", ops: ops(bare("f"), savefh(), bare("d", "x"), cloneOp(0, 0, 1)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "clone failing", fail: "Clone", ops: ops(mem("f"), savefh(), mem("d", "x"), cloneOp(0, 0, 1)), want: nfs4.NFS4ERR_IO},
		{name: "io_advise of a directory", ops: ops(mem("d"), nfs4.NfsArgop4{Argop: nfs4.OP_IO_ADVISE, OpioAdvise: &nfs4.IOADVISE4args{}}), want: nfs4.NFS4ERR_ISDIR},
		{name: "io_advise without permission", cred: &other, ops: ops(mem("secret"), nfs4.NfsArgop4{Argop: nfs4.OP_IO_ADVISE, OpioAdvise: &nfs4.IOADVISE4args{}}), want: nfs4.NFS4ERR_ACCESS},
		{name: "getxattr unsupported", ops: ops(bare("f"), getxattrOp("user.a")), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "getxattr of an empty name", ops: ops(mem("f"), getxattrOp("")), want: nfs4.NFS4ERR_INVAL},
		{name: "getxattr without a handle", ops: ops(getxattrOp("user.a")), want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "getxattr failing getattr", fail: "GetAttr", ops: ops(mem("f"), getxattrOp("user.a")), want: nfs4.NFS4ERR_IO},
		{name: "getxattr without permission", cred: &other, ops: ops(mem("secret"), getxattrOp("user.a")), want: nfs4.NFS4ERR_ACCESS},
		{name: "getxattr failing", fail: "GetXattr", ops: ops(mem("f"), getxattrOp("user.a")), want: nfs4.NFS4ERR_IO},
		{name: "setxattr of a bad name", ops: ops(mem("f"), setxattrOp(nfs4.SETXATTR4_EITHER, "\xff", nil)), want: nfs4.NFS4ERR_INVAL},
		{name: "setxattr of an unknown option", ops: ops(mem("f"), setxattrOp(9, "user.a", nil)), want: nfs4.NFS4ERR_INVAL},
		{name: "setxattr too big", ops: ops(mem("f"), setxattrOp(nfs4.SETXATTR4_EITHER, "user.a", big)), want: nfs4.NFS4ERR_XATTR2BIG},
		{name: "setxattr without permission", cred: &other, ops: ops(mem("f"), setxattrOp(nfs4.SETXATTR4_EITHER, "user.a", nil)), want: nfs4.NFS4ERR_ACCESS},
		{name: "setxattr failing", fail: "SetXattr", ops: ops(mem("f"), setxattrOp(nfs4.SETXATTR4_EITHER, "user.a", nil)), want: nfs4.NFS4ERR_IO},
		{name: "listxattrs failing", fail: "ListXattrs", ops: ops(mem("f"), listxattrsOp(0, 4096)), want: nfs4.NFS4ERR_IO},
		{name: "listxattrs without permission", cred: &other, ops: ops(mem("secret"), listxattrsOp(0, 4096)), want: nfs4.NFS4ERR_ACCESS},
		{name: "removexattr of a bad name", ops: ops(mem("f"), removexattrOp("")), want: nfs4.NFS4ERR_INVAL},
		{name: "removexattr without permission", cred: &other, ops: ops(mem("f"), removexattrOp("user.a")), want: nfs4.NFS4ERR_ACCESS},
		{name: "removexattr failing", fail: "RemoveXattr", ops: ops(mem("f"), removexattrOp("user.a")), want: nfs4.NFS4ERR_IO},
	}
	for i := range cases {
		cases[i].minor = 2
	}
	runCases(t, d, ffs, cases)
}

// TestXattrLimits: extended attributes larger than a reply, and
// LISTXATTRS cookies and sizes (RFC 8276 8.4.2, 8.4.4).
func TestXattrLimits(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, table(t, memExport("/mem")))
	small := defChan
	small.CaMaxresponsesize = 2048
	s := d.session(me, "xattr", 2, small).ready()
	f := putfh(d.fhOf(me, "mem"))
	if res := s.run(f, setxattrOp(nfs4.SETXATTR4_CREATE, "user.big", make([]byte, 4096)), setxattrOp(nfs4.SETXATTR4_CREATE, "user.a", nil)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("SETXATTR: %v", res.Status)
	}
	tests := []struct {
		name string
		op   nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"value larger than a reply", getxattrOp("user.big"), nfs4.NFS4ERR_XATTR2BIG},
		{"cookie past the end", listxattrsOp(3, 4096), nfs4.NFS4ERR_BAD_COOKIE},
		{"no room for a name", listxattrsOp(0, 20), nfs4.NFS4ERR_TOOSMALL},
		{"one name a page", listxattrsOp(1, 28), nfs4.NFS4_OK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if res := s.run(f, tc.op); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
}

// TestShrinkingFile: a file cut short while READ_PLUS or COPY reads it
// ends the data there.
func TestShrinkingFile(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	d := newDirect(t, &nfs4.Server{}, table(t,
		&export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone},
		&export.Export{Path: "/bare", FS: bareFS{ffs}, Squash: export.SquashNone}))
	s := d.session(me, "shrink", 2, defChan).ready()
	f := d.fhOf(me, "mem", "f")
	h, _, err := ffs.FS.Lookup(context.Background(), ffs.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		got  func(*nfs4.COMPOUND4res) uint64
	}{
		{"read_plus", []nfs4.NfsArgop4{putfh(f), readPlusOp(0, 16)}, func(r *nfs4.COMPOUND4res) uint64 {
			var n uint64
			for _, c := range r.Resarray[2].OpreadPlus.RpResok4.RprContents {
				n += uint64(len(c.RpcData.DData))
			}
			return n
		}},
		{"copy", []nfs4.NfsArgop4{putfh(f), savefh(), putfh(d.fhOf(me, "bare", "d", "x")), copyOp(0, 0, 0)}, func(r *nfs4.COMPOUND4res) uint64 {
			return uint64(r.Resarray[4].Opcopy.CrResok4.CrResponse.WrCount)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ffs.FS.Write(context.Background(), h, []byte("0123456789abcdef"), 0, vfs.FileSync); err != nil {
				t.Fatal(err)
			}
			entered, release := ffs.hold("Read")
			done := make(chan *nfs4.COMPOUND4res)
			go func() { done <- s.run(tc.ops...) }()
			<-entered
			zero := uint64(0)
			if _, err := ffs.FS.SetAttr(context.Background(), h, &vfs.SetAttr{Size: &zero}, nil); err != nil {
				t.Error(err)
			}
			close(release)
			res := <-done
			if res.Status != nfs4.NFS4_OK || tc.got(res) != 0 {
				t.Fatalf("got %v, %d bytes", res.Status, tc.got(res))
			}
		})
	}
}

func pseudoHandle(p string) []byte { return append([]byte{0, 0, 0, 0}, p...) }

func secinfoNoName(style nfs4.SecinfoStyle4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: nfs4.SECINFONONAME4args(style)}
}

func secinfo(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4(name)}}
}

// TestPseudoNamespace: the pseudo file system joining the exports (RFC
// 7530 7, RFC 8881 7), with and without an export at the root.
func TestPseudoNamespace(t *testing.T) {
	far := memExport("/far")
	far.Clients = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	d := newDirect(t, &nfs4.Server{}, table(t, memExport("/a/b"), memExport("/a/c/d"), memExport("/x"), far))
	root := newDirect(t, &nfs4.Server{}, table(t, memExport("/")))
	hidden := newDirect(t, &nfs4.Server{}, table(t, far))
	cases := []struct {
		name string
		d    *direct
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"pseudo handle", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/a/c")), lookup("d"), lookupp(), lookupp(), lookupp(), getfh()}, nfs4.NFS4_OK},
		{"pseudo handle of the root", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/")), lookup("a"), lookup("c")}, nfs4.NFS4_OK},
		{"pseudo handle of an export", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/a/b"))}, nfs4.NFS4ERR_STALE},
		{"pseudo handle inside an export", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/a/b/z"))}, nfs4.NFS4ERR_STALE},
		{"pseudo handle of nothing", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/nope"))}, nfs4.NFS4ERR_STALE},
		{"pseudo handle of a hidden export", d, []nfs4.NfsArgop4{putfh(pseudoHandle("/far"))}, nfs4.NFS4ERR_STALE},
		{"short handle", d, []nfs4.NfsArgop4{putfh([]byte{0})}, nfs4.NFS4ERR_BADHANDLE},
		{"handle of no export", d, []nfs4.NfsArgop4{putfh([]byte{9, 9, 9, 9, 1})}, nfs4.NFS4ERR_STALE},
		{"pseudo handle under a root export", root, []nfs4.NfsArgop4{putfh(pseudoHandle("/z"))}, nfs4.NFS4ERR_STALE},
		{"lookupp of the root", d, []nfs4.NfsArgop4{putroot(), lookupp()}, nfs4.NFS4ERR_NOENT},
		{"lookupp of a root export", root, []nfs4.NfsArgop4{putroot(), lookupp()}, nfs4.NFS4ERR_NOENT},
		{"lookup missing in pseudo", d, []nfs4.NfsArgop4{putroot(), lookup("a"), lookup("z")}, nfs4.NFS4ERR_NOENT},
		{"secinfo without a handle", d, []nfs4.NfsArgop4{secinfo("a")}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"secinfo of a bad name", d, []nfs4.NfsArgop4{putroot(), secinfo("")}, nfs4.NFS4ERR_INVAL},
		{"secinfo of a missing name", d, []nfs4.NfsArgop4{putroot(), secinfo("z")}, nfs4.NFS4ERR_NOENT},
		{"secinfo_no_name without a handle", d, []nfs4.NfsArgop4{secinfoNoName(nfs4.SECINFO_STYLE4_CURRENT_FH)}, nfs4.NFS4ERR_NOFILEHANDLE},
		// RFC 8881 18.45.3: no parent is NFS4ERR_NOENT.
		{"secinfo_no_name of the root's parent", d, []nfs4.NfsArgop4{putroot(), secinfoNoName(nfs4.SECINFO_STYLE4_PARENT)}, nfs4.NFS4ERR_NOENT},
		{"secinfo_no_name of an export's parent", d, []nfs4.NfsArgop4{putroot(), lookup("x"), secinfoNoName(nfs4.SECINFO_STYLE4_PARENT)}, nfs4.NFS4_OK},
		{"secinfo_no_name of an unknown style", d, []nfs4.NfsArgop4{putroot(), secinfoNoName(7)}, nfs4.NFS4ERR_INVAL},
		{"secinfo_no_name with nothing exported", hidden, []nfs4.NfsArgop4{putroot(), secinfoNoName(nfs4.SECINFO_STYLE4_CURRENT_FH)}, nfs4.NFS4_OK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.d.session(me, tc.name, 1, defChan)
			res := s.run(tc.ops...)
			if res.Status != tc.want || tc.want != nfs4.NFS4_OK && len(res.Resarray) != len(tc.ops)+1 {
				t.Fatalf("got %v at op %d, want %v", res.Status, len(res.Resarray)-2, tc.want)
			}
		})
	}
	// SECINFO consumes the current handle in 4.1 (RFC 8881 2.6.3.1.1.8)
	// but not in 4.0.
	if res := d.call(me, 0, putroot(), secinfo("x"), getfh()); res.Status != nfs4.NFS4_OK {
		t.Fatalf("4.0 SECINFO then GETFH: %v", res.Status)
	}
	s := hidden.session(me, "flavors", 1, defChan)
	res := s.run(putroot(), secinfoNoName(nfs4.SECINFO_STYLE4_CURRENT_FH))
	if got := res.Resarray[2].OpsecinfoNoName.Resok4; len(got) != 1 || got[0].Flavor != nfs4.Uint32T(rpc.AUTH_SYS) {
		t.Fatalf("flavors of an empty namespace: %+v", got)
	}
}

// TestWriteClearsSetID: a write by another user drops the set-user-ID
// bit, as a local write would.
func TestWriteClearsSetID(t *testing.T) {
	e := memExport("/mem")
	sticky(t, e.FS)
	d := newDirect(t, &nfs4.Server{}, table(t, e))
	suid := putfh(d.fhOf(me, "mem", "suid"))
	if res := d.call(sysCred(4242), 0, suid, writeOp(anonSid, 0, []byte("x"))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("WRITE: %v", res.Status)
	}
	res := d.call(me, 0, suid, getattr(nfs4.FATTR4_MODE))
	if m := *attrsOf(t, res.Resarray[1])[nfs4.FATTR4_MODE].(*nfs4.Fattr4Mode); m != 0o666 {
		t.Fatalf("mode %o", m)
	}
}

// TestReadPlusHoles: READ_PLUS describes holes rather than sending
// their zeros (RFC 7862 15.10).
func TestReadPlusHoles(t *testing.T) {
	ffs := newFaultFS()
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}))
	ctx := context.Background()
	h, _, err := ffs.Create(ctx, ffs.Root(), "sparse", vfs.Unchecked, nil, [8]byte{})
	if err == nil {
		_, _, err = ffs.Write(ctx, h, []byte("ab"), 0, vfs.FileSync)
	}
	size := uint64(1 << 20)
	if err == nil {
		_, err = ffs.SetAttr(ctx, h, &vfs.SetAttr{Size: &size}, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	s := d.session(me, "holes", 2, defChan).ready()
	f := putfh(d.fhOf(me, "mem", "sparse"))
	res := s.run(f, readPlusOp(0, 8192))
	if res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	var kinds []nfs4.DataContent4
	for _, c := range res.Resarray[2].OpreadPlus.RpResok4.RprContents {
		kinds = append(kinds, c.RpcContent)
	}
	if fmt.Sprint(kinds) != fmt.Sprint([]nfs4.DataContent4{nfs4.NFS4_CONTENT_DATA, nfs4.NFS4_CONTENT_HOLE}) {
		t.Fatalf("contents %v", kinds)
	}
	ffs.fail("Seek", syscall.EIO, 1)
	defer ffs.heal()
	if res := s.run(f, readPlusOp(4096, 8192)); res.Status != nfs4.NFS4ERR_IO {
		t.Fatalf("failing seek for data: %v", res.Status)
	}
}

// openOp opens name for owner; a nil how opens without creating.
func openOp(cl nfs4.Clientid4, seq uint32, owner string, claim nfs4.OpenClaim4, access, deny uint32, how *nfs4.Createhow4) nfs4.NfsArgop4 {
	a := &nfs4.OPEN4args{
		Seqid: nfs4.Seqid4(seq), ShareAccess: nfs4.Uint32T(access), ShareDeny: nfs4.Uint32T(deny),
		Owner: nfs4.OpenOwner4{Clientid: cl, Owner: []byte(owner)}, Claim: claim,
	}
	if how != nil {
		a.Openhow = nfs4.Openflag4{Opentype: nfs4.OPEN4_CREATE, How: how}
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_OPEN, Opopen: a}
}

func claimNull(name string) nfs4.OpenClaim4 {
	return nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(name)}
}

// open41 opens in a session, whose client ID stands for the owner's.
func open41(name string, access, deny uint32, how *nfs4.Createhow4) nfs4.NfsArgop4 {
	return openOp(0, 0, "o", claimNull(name), access, deny, how)
}

func createWith(mode nfs4.Createmode4, a nfs4.Attrs) *nfs4.Createhow4 {
	f, _ := a.Encode()
	switch mode {
	case nfs4.EXCLUSIVE4:
		return &nfs4.Createhow4{Mode: mode, Createverf: nfs4.Verifier4{1}}
	case nfs4.EXCLUSIVE4_1:
		return &nfs4.Createhow4{Mode: mode, ChCreateboth: &nfs4.Creatverfattr{CvaVerf: nfs4.Verifier4{1}, CvaAttrs: f}}
	}
	return &nfs4.Createhow4{Mode: mode, Createattrs: &f}
}

func attrs(n uint32, v any) nfs4.Attrs {
	a := nfs4.Attrs{}
	a[n] = v
	return a
}

// TestOpenErrors: the errors of OPEN (RFC 7530 16.16, RFC 8881 18.16).
func TestOpenErrors(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	ro := memExport("/ro")
	ro.ReadOnly = true
	tree(t, ro.FS)
	far := memExport("/far")
	far.Clients = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}, ro, far))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	roFH := putfh(d.fhOf(me, "ro"))
	farFH := putfh(far.Handle(far.FS.Root()))
	other := sysCred(4242)
	claim := func(c nfs4.OpenClaimType4) nfs4.OpenClaim4 {
		return nfs4.OpenClaim4{Claim: c, DelegateCurInfo: &nfs4.OpenClaimDelegateCur4{}, FileDelegatePrev: nfs4.Component4("f")}
	}
	byFH := func(access uint32) nfs4.NfsArgop4 {
		return openOp(0, 0, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}, access, 0, nil)
	}
	size := nfs4.Fattr4Size(0)
	mode := nfs4.Fattr4Mode(0o600)
	typ := nfs4.Fattr4Type(nfs4.NF4REG)
	mtime := nfs4.Fattr4TimeModifySet{SetIt: nfs4.SET_TO_SERVER_TIME4}
	aclAttrs := attrs(nfs4.FATTR4_ACL, &nfs4.Fattr4Acl{{Type: nfs4.ACE4_ACCESS_ALLOWED_ACE_TYPE, AccessMask: nfs4.ACE4_READ_DATA, Who: nfs4.Utf8strMixed("OWNER@")}})
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	cases := []opCase{
		{name: "no access", ops: ops(mem(), open41("f", 0, 0, nil)), want: nfs4.NFS4ERR_INVAL},
		{name: "unknown deny", ops: ops(mem(), open41("f", rd, 5, nil)), want: nfs4.NFS4ERR_INVAL},
		{name: "claim delegate_cur", ops: ops(mem(), openOp(0, 0, "o", claim(nfs4.CLAIM_DELEGATE_CUR), rd, 0, nil)), want: nfs4.NFS4ERR_BAD_STATEID},
		{name: "claim deleg_cur_fh", ops: ops(mem("f"), openOp(0, 0, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_DELEG_CUR_FH, OcDelegateStateid: &nfs4.Stateid4{}}, rd, 0, nil)), want: nfs4.NFS4ERR_BAD_STATEID},
		{name: "claim delegate_prev", ops: ops(mem(), openOp(0, 0, "o", claim(nfs4.CLAIM_DELEGATE_PREV), rd, 0, nil)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "claim deleg_prev_fh", ops: ops(mem("f"), openOp(0, 0, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_DELEG_PREV_FH}, rd, 0, nil)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "without a handle", ops: ops(open41("f", rd, 0, nil)), want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "bad name", ops: ops(mem(), open41("", rd, 0, nil)), want: nfs4.NFS4ERR_INVAL},
		{name: "create in pseudo", ops: ops(putroot(), open41("n", rd, 0, unchecked())), want: nfs4.NFS4ERR_ROFS},
		{name: "export root in pseudo", ops: ops(putroot(), open41("mem", rd, 0, nil)), want: nfs4.NFS4ERR_ISDIR},
		{name: "missing in pseudo", ops: ops(putroot(), open41("z", rd, 0, nil)), want: nfs4.NFS4ERR_NOENT},
		{name: "by handle in pseudo", ops: ops(putroot(), byFH(rd)), want: nfs4.NFS4ERR_ISDIR},
		{name: "in an export no longer reachable", ops: ops(farFH, open41("f", rd, 0, nil)), want: nfs4.NFS4ERR_ACCESS},
		{name: "by handle no longer reachable", ops: ops(farFH, byFH(rd)), want: nfs4.NFS4ERR_ACCESS},
		{name: "failing getattr", fail: "GetAttr", ops: ops(mem(), open41("f", rd, 0, nil)), want: nfs4.NFS4ERR_IO},
		{name: "failing getattr of the file", fail: "GetAttr", skip: 2, ops: ops(mem(), open41("f", rd, 0, nil)), want: nfs4.NFS4ERR_IO},
		{name: "in a file", ops: ops(mem("f"), open41("x", rd, 0, nil)), want: nfs4.NFS4ERR_NOTDIR},
		{name: "without search permission", cred: &other, ops: ops(mem("private"), open41("x", rd, 0, nil)), want: nfs4.NFS4ERR_ACCESS},
		{name: "create without search permission", cred: &other, ops: ops(mem("private"), open41("x", rd, 0, unchecked())), want: nfs4.NFS4ERR_ACCESS},
		{name: "unchecked create of an existing file without search permission", cred: &other, ops: ops(mem("private"), open41("inside", rd, 0, unchecked())), want: nfs4.NFS4ERR_ACCESS},
		{name: "create without write permission", cred: &other, ops: ops(mem("d"), open41("n", rd, 0, unchecked())), want: nfs4.NFS4ERR_ACCESS},
		{name: "missing", ops: ops(mem(), open41("z", rd, 0, nil)), want: nfs4.NFS4ERR_NOENT},
		{name: "for writing in a read-only export", ops: ops(roFH, open41("f", wr, 0, nil)), want: nfs4.NFS4ERR_ROFS},
		{name: "create in a read-only export", ops: ops(roFH, open41("n", wr, 0, unchecked())), want: nfs4.NFS4ERR_ROFS},
		{name: "for reading without permission", cred: &other, ops: ops(mem("secret"), byFH(rd)), want: nfs4.NFS4ERR_ACCESS},
		{name: "for writing without permission", cred: &other, ops: ops(mem("f"), byFH(wr)), want: nfs4.NFS4ERR_ACCESS},
		{name: "unchecked truncation failing", fail: "SetAttr", ops: ops(mem(), open41("f", wr, 0, createWith(nfs4.UNCHECKED4, attrs(nfs4.FATTR4_SIZE, &size)))), want: nfs4.NFS4ERR_IO},
		{name: "create with a read-only attribute", ops: ops(mem(), open41("n", rd, 0, createWith(nfs4.UNCHECKED4, attrs(nfs4.FATTR4_TYPE, &typ)))), want: nfs4.NFS4ERR_INVAL},
		{name: "exclusive4_1 with a read-only attribute", ops: ops(mem(), open41("n", rd, 0, createWith(nfs4.EXCLUSIVE4_1, attrs(nfs4.FATTR4_TYPE, &typ)))), want: nfs4.NFS4ERR_INVAL},
		// RFC 8881 18.16.3: the verifier may sit in time_modify.
		{name: "exclusive4_1 with a modification time", ops: ops(mem(), open41("n", rd, 0, createWith(nfs4.EXCLUSIVE4_1, attrs(nfs4.FATTR4_TIME_MODIFY_SET, &mtime)))), want: nfs4.NFS4ERR_INVAL},
		{name: "exclusive4_1 with a mode", ops: ops(mem(), open41("x41", rd, 0, createWith(nfs4.EXCLUSIVE4_1, attrs(nfs4.FATTR4_MODE, &mode))))},
		{name: "create failing lookup", fail: "Lookup", ops: ops(mem(), open41("n", rd, 0, unchecked())), want: nfs4.NFS4ERR_IO},
		{name: "create with an acl", ops: ops(mem(), open41("acl", rd, 0, createWith(nfs4.UNCHECKED4, aclAttrs)))},
		{name: "create with an acl failing", fail: "SetACL", ops: ops(mem(), open41("acl2", rd, 0, createWith(nfs4.UNCHECKED4, aclAttrs))), want: nfs4.NFS4ERR_IO},
		{name: "create with an acl failing getattr", fail: "GetAttr", skip: 1, ops: ops(mem(), open41("acl3", rd, 0, createWith(nfs4.UNCHECKED4, aclAttrs))), want: nfs4.NFS4ERR_IO},
	}
	for i := range cases {
		cases[i].minor = 1
	}
	runCases(t, d, ffs, cases)
}

func setclientid(name string, verf byte) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{
		Client: nfs4.NfsClientId4{Verifier: nfs4.Verifier4{verf}, Id: []byte(name)}}}
}

func confirm(id nfs4.Clientid4, v nfs4.Verifier4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &nfs4.SETCLIENTIDCONFIRM4args{Clientid: id, SetclientidConfirm: v}}
}

func renew(id nfs4.Clientid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: id}}
}

// setclientid40 runs SETCLIENTID, failing the test on an error.
func (d *direct) setclientid40(cred rpc.OpaqueAuth, name string, verf byte) (nfs4.Clientid4, nfs4.Verifier4) {
	d.t.Helper()
	res := d.call(cred, 0, setclientid(name, verf))
	if res.Status != nfs4.NFS4_OK {
		d.t.Fatalf("SETCLIENTID %s: %v", name, res.Status)
	}
	ok := res.Resarray[0].Opsetclientid.Resok4
	return ok.Clientid, ok.SetclientidConfirm
}

// client40 makes a confirmed 4.0 client ID.
func (d *direct) client40(cred rpc.OpaqueAuth, name string, verf byte) nfs4.Clientid4 {
	d.t.Helper()
	id, v := d.setclientid40(cred, name, verf)
	if res := d.call(cred, 0, confirm(id, v)); res.Status != nfs4.NFS4_OK {
		d.t.Fatalf("SETCLIENTID_CONFIRM %s: %v", name, res.Status)
	}
	return id
}

// open40 opens name in dir as owner with seqid seq, and returns the
// stateid and file handle.
func (d *direct) open40(dir []byte, id nfs4.Clientid4, owner string, seq uint32, name string, access, deny uint32) (nfs4.Stateid4, []byte, nfs4.Nfsstat4) {
	d.t.Helper()
	res := d.call(me, 0, putfh(dir), openOp(id, seq, owner, claimNull(name), access, deny, nil), getfh())
	if res.Status != nfs4.NFS4_OK {
		return nfs4.Stateid4{}, nil, res.Status
	}
	return res.Resarray[1].Opopen.Resok4.Stateid, res.Resarray[2].Opgetfh.Resok4.Object, nfs4.NFS4_OK
}

func openConfirm(sid nfs4.Stateid4, seq uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4args{OpenStateid: sid, Seqid: nfs4.Seqid4(seq)}}
}

func closeSid(sid nfs4.Stateid4, seq uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{Seqid: nfs4.Seqid4(seq), OpenStateid: sid}}
}

func downgrade(sid nfs4.Stateid4, seq, access, deny uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_DOWNGRADE, OpopenDowngrade: &nfs4.OPENDOWNGRADE4args{OpenStateid: sid, Seqid: nfs4.Seqid4(seq), ShareAccess: nfs4.Uint32T(access), ShareDeny: nfs4.Uint32T(deny)}}
}

// TestSetclientid: the client ID cases of RFC 7530 16.33.5 and
// 16.34.5.
func TestSetclientid(t *testing.T) {
	var clk clock
	e := memExport("/mem")
	tree(t, e.FS)
	d := newDirect(t, &nfs4.Server{Now: clk.now, Lease: time.Minute}, table(t, e))
	alice, bob := gssCred("alice"), gssCred("bob")
	check := func(t *testing.T, res *nfs4.COMPOUND4res, want nfs4.Nfsstat4) {
		t.Helper()
		if res.Status != want {
			t.Fatalf("got %v, want %v", res.Status, want)
		}
	}
	t.Run("confirm", func(t *testing.T) {
		id, v := d.setclientid40(alice, "confirm", 1)
		check(t, d.call(alice, 0, renew(id)), nfs4.NFS4ERR_STALE_CLIENTID)
		check(t, d.call(bob, 0, confirm(id, v)), nfs4.NFS4ERR_CLID_INUSE)
		check(t, d.call(alice, 0, confirm(id, nfs4.Verifier4{9})), nfs4.NFS4ERR_STALE_CLIENTID)
		check(t, d.call(alice, 0, confirm(id+1000, v)), nfs4.NFS4ERR_STALE_CLIENTID)
		check(t, d.call(alice, 0, confirm(id, v)), nfs4.NFS4_OK)
		s := d.session(alice, "a 4.1 client", 1, defChan)
		check(t, d.call(alice, 0, confirm(s.cl, v)), nfs4.NFS4ERR_STALE_CLIENTID)
	})
	t.Run("unconfirmed replaced", func(t *testing.T) {
		first, v := d.setclientid40(alice, "replaced", 1)
		d.setclientid40(alice, "replaced", 2)
		check(t, d.call(alice, 0, confirm(first, v)), nfs4.NFS4ERR_STALE_CLIENTID)
	})
	t.Run("in use", func(t *testing.T) {
		id := d.client40(alice, "inuse", 1)
		if _, _, st := d.open40(d.fhOf(me, "mem"), id, "o", 0, "f", rd, 0); st != nfs4.NFS4_OK {
			t.Fatal(st)
		}
		check(t, d.call(bob, 0, setclientid("inuse", 1)), nfs4.NFS4ERR_CLID_INUSE)
	})
	t.Run("callback update", func(t *testing.T) {
		id := d.client40(alice, "update", 1)
		up, v := d.setclientid40(alice, "update", 1)
		if up != id {
			t.Fatalf("an update changed the client ID: %v, %v", up, id)
		}
		check(t, d.call(bob, 0, confirm(id, v)), nfs4.NFS4ERR_CLID_INUSE)
		check(t, d.call(alice, 0, confirm(id, v)), nfs4.NFS4_OK)
		check(t, d.call(alice, 0, renew(id)), nfs4.NFS4_OK)
	})
	t.Run("update of an expired client", func(t *testing.T) {
		id := d.client40(alice, "lapsed", 1)
		_, v := d.setclientid40(alice, "lapsed", 1)
		clk.advance(2 * time.Minute)
		d.setclientid40(alice, "sweeper", 1)
		check(t, d.call(alice, 0, confirm(id, v)), nfs4.NFS4ERR_STALE_CLIENTID)
	})
	t.Run("reboot", func(t *testing.T) {
		old := d.client40(alice, "reboot", 1)
		dir := d.fhOf(me, "mem")
		sid, fh, st := d.open40(dir, old, "o", 0, "f", rd, 0)
		if st != nfs4.NFS4_OK {
			t.Fatal(st)
		}
		check(t, d.call(me, 0, putfh(fh), openConfirm(sid, 1)), nfs4.NFS4_OK)
		sid.Seqid++
		check(t, d.call(me, 0, putfh(fh), closeSid(sid, 2)), nfs4.NFS4_OK)
		d.client40(alice, "reboot", 2)
		// RFC 7530 9.6.3.2: the state of a client's previous
		// incarnation is gone.
		check(t, d.call(alice, 0, renew(old)), nfs4.NFS4ERR_EXPIRED)
		check(t, d.call(me, 0, putfh(fh), readSid(sid)), nfs4.NFS4ERR_EXPIRED)
	})
}

func lockNew(t nfs4.NfsLockType4, open nfs4.Stateid4, openSeq uint32, cl nfs4.Clientid4, owner string, off, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCK, Oplock: &nfs4.LOCK4args{Locktype: t, Offset: nfs4.Offset4(off), Length: nfs4.Length4(n),
		Locker: nfs4.Locker4{NewLockOwner: true, OpenOwner: &nfs4.OpenToLockOwner4{OpenSeqid: nfs4.Seqid4(openSeq), OpenStateid: open,
			LockOwner: nfs4.LockOwner4{Clientid: cl, Owner: []byte(owner)}}}}}
}

func lockHeld(t nfs4.NfsLockType4, sid nfs4.Stateid4, seq uint32, off, n uint64) nfs4.NfsArgop4 {
	op := lockExisting(sid, seq, false, off, n)
	op.Oplock.Locktype = t
	return op
}

func locktOp(t nfs4.NfsLockType4, cl nfs4.Clientid4, owner string, off, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCKT, Oplockt: &nfs4.LOCKT4args{Locktype: t, Offset: nfs4.Offset4(off), Length: nfs4.Length4(n),
		Owner: nfs4.LockOwner4{Clientid: cl, Owner: []byte(owner)}}}
}

func lockuOp(t nfs4.NfsLockType4, sid nfs4.Stateid4, seq uint32, off, n uint64) nfs4.NfsArgop4 {
	op := locku(sid, seq, off, n)
	op.Oplocku.Locktype = t
	return op
}

// TestState40: NFSv4.0 stateids and seqids (RFC 7530 9.1.3, 9.1.7,
// 16.10, 16.18).
func TestState40(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}))
	id := d.client40(me, "state40", 1)
	dir := d.fhOf(me, "mem")
	x := d.fhOf(me, "mem", "d", "x")
	sid, f, st := d.open40(dir, id, "o", 0, "f", both, 0)
	if st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	confirmed := sid
	confirmed.Seqid++
	later := confirmed
	later.Seqid += 5
	steps := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"io before the open is confirmed", []nfs4.NfsArgop4{putfh(f), readSid(sid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"open_confirm without a handle", []nfs4.NfsArgop4{openConfirm(sid, 1)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"open_confirm of another file", []nfs4.NfsArgop4{putfh(x), openConfirm(sid, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"open_confirm", []nfs4.NfsArgop4{putfh(f), openConfirm(sid, 1)}, nfs4.NFS4_OK},
		// RFC 7530 9.1.9: a retransmission gets the cached reply.
		{"open_confirm again", []nfs4.NfsArgop4{putfh(f), openConfirm(sid, 1)}, nfs4.NFS4_OK},
		{"open_confirm of a confirmed owner", []nfs4.NfsArgop4{putfh(f), openConfirm(confirmed, 2)}, nfs4.NFS4ERR_BAD_STATEID},
		{"old stateid", []nfs4.NfsArgop4{putfh(f), readSid(sid)}, nfs4.NFS4ERR_OLD_STATEID},
		{"future stateid", []nfs4.NfsArgop4{putfh(f), readSid(later)}, nfs4.NFS4ERR_BAD_STATEID},
		{"stateid of another file", []nfs4.NfsArgop4{putfh(x), readSid(confirmed)}, nfs4.NFS4ERR_BAD_STATEID},
		{"stateid of another boot", []nfs4.NfsArgop4{putfh(f), readSid(bogusSid)}, nfs4.NFS4ERR_STALE_STATEID},
		{"close of a special stateid", []nfs4.NfsArgop4{putfh(f), closeSid(anonSid, 3)}, nfs4.NFS4ERR_BAD_STATEID},
		{"open with a delegation want", []nfs4.NfsArgop4{putfh(dir), openOp(id, 2, "o", claimNull("f"), rd|nfs4.OPEN4_SHARE_ACCESS_WANT_NO_DELEG, 0, nil)}, nfs4.NFS4ERR_INVAL},
		{"open by handle", []nfs4.NfsArgop4{putfh(f), openOp(id, 3, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}, rd, 0, nil)}, nfs4.NFS4ERR_INVAL},
		{"open exclusive4_1", []nfs4.NfsArgop4{putfh(dir), openOp(id, 4, "o", claimNull("n"), rd, 0, createWith(nfs4.EXCLUSIVE4_1, nfs4.Attrs{}))}, nfs4.NFS4ERR_INVAL},
		{"retransmission of another operation", []nfs4.NfsArgop4{putfh(f), closeSid(confirmed, 4)}, nfs4.NFS4ERR_BAD_SEQID},
		{"lock of an unknown type", []nfs4.NfsArgop4{putfh(f), lockNew(9, confirmed, 6, id, "l", 0, 1)}, nfs4.NFS4ERR_INVAL},
		{"lock for another client", []nfs4.NfsArgop4{putfh(f), lockNew(nfs4.WRITE_LT, confirmed, 6, id+1, "l", 0, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"lock with a bad open stateid", []nfs4.NfsArgop4{putfh(f), lockNew(nfs4.WRITE_LT, later, 6, id, "l", 0, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"lock", []nfs4.NfsArgop4{putfh(f), lockNew(nfs4.WRITE_LT, confirmed, 5, id, "l", 0, 1)}, nfs4.NFS4_OK},
		// RFC 7530 16.10.5: a lock owner already known goes through
		// its lock stateid.
		{"lock of a known lock owner", []nfs4.NfsArgop4{putfh(f), lockNew(nfs4.WRITE_LT, confirmed, 6, id, "l", 4, 1)}, nfs4.NFS4ERR_BAD_SEQID},
	}
	for _, s := range steps {
		if res := d.call(me, 0, s.ops...); res.Status != s.want {
			t.Fatalf("%s: got %v, want %v", s.name, res.Status, s.want)
		}
	}
	res := d.call(me, 0, putfh(f), lockNew(nfs4.READ_LT, confirmed, 6, id, "l2", 8, 1<<64-1))
	if res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	lsid := *res.Resarray[1].Oplock.Resok4
	lock := lsid.LockStateid
	steps = []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"lock without a handle", []nfs4.NfsArgop4{lockHeld(nfs4.WRITE_LT, lock, 0, 0, 1)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"lock with an open stateid", []nfs4.NfsArgop4{putfh(f), lockHeld(nfs4.WRITE_LT, confirmed, 0, 0, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"lock of another file", []nfs4.NfsArgop4{putfh(x), lockHeld(nfs4.WRITE_LT, lock, 0, 0, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"lock with a stale stateid", []nfs4.NfsArgop4{putfh(f), lockHeld(nfs4.WRITE_LT, bogusSid, 0, 0, 1)}, nfs4.NFS4ERR_STALE_STATEID},
		{"lockt of an unknown type", []nfs4.NfsArgop4{putfh(f), locktOp(9, id, "t", 0, 1)}, nfs4.NFS4ERR_INVAL},
		{"lockt of an empty range", []nfs4.NfsArgop4{putfh(f), locktOp(nfs4.READ_LT, id, "t", 0, 0)}, nfs4.NFS4ERR_INVAL},
		{"lockt without a handle", []nfs4.NfsArgop4{locktOp(nfs4.READ_LT, id, "t", 0, 1)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"lockt failing getattr", []nfs4.NfsArgop4{putfh(f), locktOp(nfs4.READ_LT, id, "t", 0, 1)}, nfs4.NFS4ERR_IO},
		{"lockt of a directory", []nfs4.NfsArgop4{putfh(dir), locktOp(nfs4.READ_LT, id, "t", 0, 1)}, nfs4.NFS4ERR_ISDIR},
		{"lockt of a stale client", []nfs4.NfsArgop4{putfh(f), locktOp(nfs4.READ_LT, 77, "t", 0, 1)}, nfs4.NFS4ERR_STALE_CLIENTID},
		{"lockt of a conflict to the end of file", []nfs4.NfsArgop4{putfh(f), locktOp(nfs4.WRITE_LT, id, "t", 8, 1)}, nfs4.NFS4ERR_DENIED},
		{"release_lockowner of a stale client", []nfs4.NfsArgop4{nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{LockOwner: nfs4.LockOwner4{Clientid: 77, Owner: []byte("l")}}}}, nfs4.NFS4ERR_STALE_CLIENTID},
		{"locku of an unknown type", []nfs4.NfsArgop4{putfh(f), lockuOp(9, lock, 0, 8, 1)}, nfs4.NFS4ERR_INVAL},
		{"locku without a handle", []nfs4.NfsArgop4{lockuOp(nfs4.READ_LT, lock, 0, 8, 1)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"locku with a stale stateid", []nfs4.NfsArgop4{putfh(f), lockuOp(nfs4.READ_LT, bogusSid, 0, 8, 1)}, nfs4.NFS4ERR_STALE_STATEID},
		{"locku with an open stateid", []nfs4.NfsArgop4{putfh(f), lockuOp(nfs4.READ_LT, confirmed, 0, 8, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"locku of another file", []nfs4.NfsArgop4{putfh(x), lockuOp(nfs4.READ_LT, lock, 0, 8, 1)}, nfs4.NFS4ERR_BAD_STATEID},
		{"open_downgrade with a lock stateid", []nfs4.NfsArgop4{putfh(f), downgrade(lock, 9, rd, 0)}, nfs4.NFS4ERR_BAD_STATEID},
	}
	for _, s := range steps {
		if s.name == "lockt failing getattr" {
			ffs.fail("GetAttr", syscall.EIO, 0)
		}
		res := d.call(me, 0, s.ops...)
		ffs.heal()
		if res.Status != s.want {
			t.Fatalf("%s: got %v, want %v", s.name, res.Status, s.want)
		}
	}
	// RFC 7530 9.1.9: a retransmission gets the reply cached for its
	// seqid, though the stateid it carries was since replaced.
	lock2 := lock
	lock2.Seqid++
	reopened, _, st := d.open40(dir, id, "o", 7, "f", rd, 0)
	if st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	if again, _, st := d.open40(dir, id, "o", 7, "f", rd, 0); st != nfs4.NFS4_OK || again != reopened {
		t.Fatalf("retransmitted OPEN: %v %v, want %v", st, again, reopened)
	}
	for _, s := range []struct {
		name string
		op   nfs4.NfsArgop4
	}{
		{"lock", lockHeld(nfs4.READ_LT, lock, 1, 16, 1)},
		{"lock again", lockHeld(nfs4.READ_LT, lock, 1, 16, 1)},
		{"locku", lockuOp(nfs4.READ_LT, lock2, 2, 16, 1)},
		{"locku again", lockuOp(nfs4.READ_LT, lock2, 2, 16, 1)},
		{"open_downgrade", downgrade(reopened, 8, rd, 0)},
		{"open_downgrade again", downgrade(reopened, 8, rd, 0)},
	} {
		if res := d.call(me, 0, putfh(f), s.op); res.Status != nfs4.NFS4_OK {
			t.Fatalf("%s: %v", s.name, res.Status)
		}
	}
}

func testStateid(sids ...nfs4.Stateid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4args{TsStateids: sids}}
}

func delegreturn(sid nfs4.Stateid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_DELEGRETURN, Opdelegreturn: &nfs4.DELEGRETURN4args{DelegStateid: sid}}
}

// TestState41: grace, stateids of other clients, and the revocation of
// an expired client's state on conflict (RFC 8881 8.3, 8.4.2, 8.6.3).
func TestState41(t *testing.T) {
	var clk clock
	ffs := newFaultFS()
	tree(t, ffs)
	d := newDirect(t, &nfs4.Server{Now: clk.now, Lease: 10 * time.Minute, Grace: time.Minute}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}))
	f := putfh(d.fhOf(me, "mem", "f"))
	secret := putfh(d.fhOf(me, "mem", "secret"))
	byFH := func(access uint32) nfs4.NfsArgop4 {
		return openOp(0, 0, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}, access, 0, nil)
	}
	must := func(t *testing.T, res *nfs4.COMPOUND4res, want nfs4.Nfsstat4) *nfs4.COMPOUND4res {
		t.Helper()
		if res.Status != want {
			t.Fatalf("got %v, want %v", res.Status, want)
		}
		return res
	}
	a := d.session(me, "a", 1, defChan)
	b := d.session(me, "b", 1, defChan)
	must(t, a.run(f, locktOp(nfs4.READ_LT, 0, "t", 0, 1)), nfs4.NFS4ERR_GRACE)
	must(t, a.run(reclaimComplete(true)), nfs4.NFS4_OK)
	prev := openOp(0, 0, "o", nfs4.OpenClaim4{Claim: nfs4.CLAIM_PREVIOUS}, both, 0, nil)
	psid := must(t, a.run(f, prev), nfs4.NFS4_OK).Resarray[2].Opopen.Resok4.Stateid
	must(t, a.run(f, lockNew(nfs4.WRITE_LT, psid, 0, 0, "g", 0, 1)), nfs4.NFS4ERR_GRACE)
	clk.advance(2 * time.Minute)
	a.ready()
	b.ready()
	sid := must(t, a.run(f, byFH(both)), nfs4.NFS4_OK).Resarray[2].Opopen.Resok4.Stateid
	reclaim := lockNew(nfs4.WRITE_LT, sid, 0, 0, "l", 0, 1)
	reclaim.Oplock.Reclaim = true
	must(t, a.run(f, reclaim), nfs4.NFS4ERR_NO_GRACE)
	must(t, a.run(f, lockNew(nfs4.WRITE_LT, sid, 0, 0, "l", 0, 1)), nfs4.NFS4_OK)
	// RFC 8881 18.10.3: in 4.1 open_to_lock_owner of a known lock
	// owner uses its lock state.
	must(t, a.run(f, lockNew(nfs4.WRITE_LT, sid, 0, 0, "l", 2, 1)), nfs4.NFS4_OK)

	lsid := must(t, a.run(f, lockNew(nfs4.WRITE_LT, sid, 0, 0, "l", 4, 1)), nfs4.NFS4_OK).Resarray[2].Oplock.Resok4.LockStateid
	must(t, a.run(f, readSid(lsid)), nfs4.NFS4_OK)
	must(t, a.run(f, closeSid(nfs4.Stateid4{Seqid: 1}, 0)), nfs4.NFS4ERR_BAD_STATEID)
	must(t, b.run(f, readSid(sid)), nfs4.NFS4ERR_BAD_STATEID)
	codes := must(t, b.run(testStateid(anonSid, sid)), nfs4.NFS4_OK).Resarray[1].OptestStateid.TsrResok4.TsrStatusCodes
	if fmt.Sprint(codes) != fmt.Sprint([]nfs4.Nfsstat4{nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_BAD_STATEID}) {
		t.Fatalf("TEST_STATEID: %v", codes)
	}
	must(t, a.run(delegreturn(sid)), nfs4.NFS4ERR_NOFILEHANDLE)
	must(t, a.run(f, delegreturn(sid)), nfs4.NFS4ERR_BAD_STATEID)

	// A 4.0 client locking too, and a 4.1 client whose open outlives
	// its session.
	c := d.client40(me, "c", 1)
	csid, cfh, st := d.open40(d.fhOf(me, "mem"), c, "o", 0, "secret", both, 0)
	if st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	must(t, d.call(me, 0, putfh(cfh), openConfirm(csid, 1)), nfs4.NFS4_OK)
	csid.Seqid++
	must(t, d.call(me, 0, putfh(cfh), lockNew(nfs4.WRITE_LT, csid, 2, c, "l", 0, 1)), nfs4.NFS4_OK)
	e := d.session(me, "e", 1, defChan).ready()
	must(t, e.run(f, byFH(rd)), nfs4.NFS4_OK)
	must(t, d.call(me, 1, destroySession(e.id)), nfs4.NFS4_OK)
	must(t, d.call(me, 1, destroyClientid(e.cl)), nfs4.NFS4ERR_CLIENTID_BUSY)

	// b alone renews its lease past the others'.
	for range 3 {
		clk.advance(4 * time.Minute)
		must(t, b.run(), nfs4.NFS4_OK)
	}
	// RFC 8881 18.50.3: the state of an expired client is no reason
	// to keep it.
	must(t, d.call(me, 1, destroyClientid(e.cl)), nfs4.NFS4_OK)
	bsid := must(t, b.run(f, byFH(both)), nfs4.NFS4_OK).Resarray[2].Opopen.Resok4.Stateid
	must(t, b.run(f, lockNew(nfs4.WRITE_LT, bsid, 0, 0, "l", 0, 1)), nfs4.NFS4_OK)
	bsid2 := must(t, b.run(secret, byFH(both)), nfs4.NFS4_OK).Resarray[2].Opopen.Resok4.Stateid
	must(t, b.run(secret, lockNew(nfs4.WRITE_LT, bsid2, 0, 0, "l2", 0, 1)), nfs4.NFS4_OK)

	res := must(t, a.run(), nfs4.NFS4_OK)
	if res.Resarray[0].Opsequence.SrResok4.SrStatusFlags&nfs4.SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED == 0 {
		t.Fatal("SEQUENCE does not report the revocation")
	}
	must(t, a.run(f, readSid(sid)), nfs4.NFS4ERR_EXPIRED)
	must(t, d.call(me, 0, renew(c)), nfs4.NFS4ERR_EXPIRED)
}

// TestSetattrVerify: the attribute errors of SETATTR, VERIFY and
// NVERIFY (RFC 7530 16.32, 16.35, 16.15; RFC 8881 5.6).
func TestSetattrVerify(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	sticky(t, ffs)
	d := newDirect(t, &nfs4.Server{}, table(t,
		&export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone},
		&export.Export{Path: "/bare", FS: bareFS{ffs}, Squash: export.SquashNone}))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	bare := putfh(d.fhOf(me, "bare", "f"))
	other := sysCred(4242)
	acl := attrs(nfs4.FATTR4_ACL, &nfs4.Fattr4Acl{{Type: nfs4.ACE4_ACCESS_ALLOWED_ACE_TYPE, AccessMask: nfs4.ACE4_READ_DATA, Who: nfs4.Utf8strMixed("OWNER@")}})
	mode := func(m uint32) nfs4.Attrs { v := nfs4.Fattr4Mode(m); return attrs(nfs4.FATTR4_MODE, &v) }
	masked := func(v, m uint32) nfs4.Attrs {
		x := nfs4.Fattr4ModeSetMasked{MmValueToSet: nfs4.Mode4(v), MmMaskBits: nfs4.Mode4(m)}
		return attrs(nfs4.FATTR4_MODE_SET_MASKED, &x)
	}
	owner := func(n uint32, v string) nfs4.Attrs { x := nfs4.Fattr4Owner(v); return attrs(n, &x) }
	group := func(v string) nfs4.Attrs { x := nfs4.Fattr4OwnerGroup(v); return attrs(nfs4.FATTR4_OWNER_GROUP, &x) }
	badTime := &nfs4.Nfstime4{Nseconds: 1e9}
	atime := nfs4.Fattr4TimeAccessSet{SetIt: nfs4.SET_TO_CLIENT_TIME4, Time: badTime}
	mtime := nfs4.Fattr4TimeModifySet{SetIt: nfs4.SET_TO_CLIENT_TIME4, Time: badTime}
	both := masked(0o644, 0)
	both[nfs4.FATTR4_MODE] = mode(0o600)[nfs4.FATTR4_MODE]
	truncated := nfs4.NfsArgop4{Argop: nfs4.OP_SETATTR, Opsetattr: &nfs4.SETATTR4args{ObjAttributes: nfs4.Fattr4{Attrmask: nfs4.Bitmap(nfs4.FATTR4_SIZE)}}}
	truncatedVerify := nfs4.NfsArgop4{Argop: nfs4.OP_VERIFY, Opverify: &nfs4.VERIFY4args{ObjAttributes: nfs4.Fattr4{Attrmask: nfs4.Bitmap(nfs4.FATTR4_SIZE)}}}
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	runCases(t, d, ffs, []opCase{
		{name: "unsupported attribute", ops: ops(bare, setattr(acl)), want: nfs4.NFS4ERR_ATTRNOTSUPP},
		{name: "truncated values", ops: ops(mem("f"), truncated), want: nfs4.NFS4ERR_BADXDR},
		{name: "mode out of range", ops: ops(mem("f"), setattr(mode(0o10000))), want: nfs4.NFS4ERR_INVAL},
		{name: "mode and mode_set_masked", minor: 1, ops: ops(mem("f"), setattr(both)), want: nfs4.NFS4ERR_INVAL},
		{name: "mode_set_masked out of range", minor: 1, ops: ops(mem("f"), setattr(masked(0o10000, 0))), want: nfs4.NFS4ERR_INVAL},
		{name: "empty owner", ops: ops(mem("f"), setattr(owner(nfs4.FATTR4_OWNER, ""))), want: nfs4.NFS4ERR_INVAL},
		{name: "empty group", ops: ops(mem("f"), setattr(group(""))), want: nfs4.NFS4ERR_INVAL},
		{name: "unknown group", ops: ops(mem("f"), setattr(group("staff@nowhere"))), want: nfs4.NFS4ERR_BADOWNER},
		{name: "access time with bad nanoseconds", ops: ops(mem("f"), setattr(attrs(nfs4.FATTR4_TIME_ACCESS_SET, &atime))), want: nfs4.NFS4ERR_INVAL},
		{name: "modification time with bad nanoseconds", ops: ops(mem("f"), setattr(attrs(nfs4.FATTR4_TIME_MODIFY_SET, &mtime))), want: nfs4.NFS4ERR_INVAL},
		{name: "mode by another user", cred: &other, ops: ops(mem("f"), setattr(mode(0o600))), want: nfs4.NFS4ERR_PERM},
		{name: "acl by another user", cred: &other, ops: ops(mem("f"), setattr(acl)), want: nfs4.NFS4ERR_PERM},
		{name: "verify without a handle", ops: ops(verify(mode(0o644), false)), want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "verify failing getattr", fail: "GetAttr", ops: ops(mem("f"), verify(mode(0o644), false)), want: nfs4.NFS4ERR_IO},
		{name: "verify of an unsupported attribute", ops: ops(bare, verify(acl, false)), want: nfs4.NFS4ERR_ATTRNOTSUPP},
		{name: "verify failing getacl", fail: "GetACL", ops: ops(mem("f"), verify(acl, false)), want: nfs4.NFS4ERR_IO},
		{name: "verify of truncated values", ops: ops(mem("f"), truncatedVerify), want: nfs4.NFS4ERR_BADXDR},
	})
	// A change of group by a non-root owner drops the set-user-ID bit;
	// sysCred puts the caller in group myUID.
	if res := d.call(me, 0, mem("suid"), setattr(group(itoa(int(myUID))))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("SETATTR owner_group: %v", res.Status)
	}
	want := nfs4.Fattr4Mode(0o666)
	if myUID == 0 {
		want = 0o4666
	}
	res := d.call(me, 0, mem("suid"), getattr(nfs4.FATTR4_MODE))
	if m := *attrsOf(t, res.Resarray[1])[nfs4.FATTR4_MODE].(*nfs4.Fattr4Mode); m != want {
		t.Fatalf("mode %o, want %o", m, want)
	}
}

// TestNestedExports: LOOKUP crosses from an export into one mounted
// inside it, and LOOKUPP comes back into the outer export.
func TestNestedExports(t *testing.T) {
	qr := memExport("/q/r")
	gss := &export.Export{Path: "/g", FS: memfs.New(myUID, myGID), Squash: export.SquashNone, Flavors: []export.Flavor{export.FlavorKrb5}}
	d := newDirect(t, &nfs4.Server{}, table(t, memExport("/"), memExport("/a/b"), memExport("/c"), qr, gss))
	s := d.session(me, "nested", 1, defChan)
	fsid := func(r nfs4.NfsResop4) nfs4.Fattr4Fsid {
		v, _ := nfs4.Get[nfs4.Fattr4Fsid](attrsOf(t, r), nfs4.FATTR4_FSID)
		return v
	}
	res := s.run(putroot(), mkdir("a"), getfh(), getattr(nfs4.FATTR4_FSID))
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("mkdir a: %v", res.Status)
	}
	a, outer := res.Resarray[3].Opgetfh.Resok4.Object, fsid(res.Resarray[4])
	res = s.run(putroot(), lookup("a"), lookup("b"), getattr(nfs4.FATTR4_FSID), lookupp(), getfh())
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("crossing: %v", res.Status)
	}
	if fsid(res.Resarray[4]) == outer {
		t.Fatal("LOOKUP stayed in the outer export")
	}
	if string(res.Resarray[6].Opgetfh.Resok4.Object) != string(a) {
		t.Fatal("LOOKUPP of the nested export is not a")
	}
	root := s.run(putroot(), getfh()).Resarray[2].Opgetfh.Resok4.Object
	res = s.run(putroot(), lookup("c"), lookupp(), getfh())
	if res.Status != nfs4.NFS4_OK || string(res.Resarray[4].Opgetfh.Resok4.Object) != string(root) {
		t.Fatalf("LOOKUPP of /c: %v", res.Status)
	}
	if res := s.run(putroot(), lookup("g")); res.Status != nfs4.NFS4ERR_WRONGSEC {
		t.Fatalf("crossing into a Kerberos export with AUTH_SYS: %v", res.Status)
	}
	// Nothing in the outer export leads to /q/r, nor back from it.
	if res := s.run(putroot(), lookup("q")); res.Status != nfs4.NFS4ERR_NOENT {
		t.Fatalf("lookup q: %v", res.Status)
	}
	if res := s.run(putfh(qr.Handle(qr.FS.Root())), lookupp()); res.Status != nfs4.NFS4ERR_NOENT {
		t.Fatalf("lookupp of /q/r: %v", res.Status)
	}
	if res := s.run(putroot(), mkdir("b"), lookup("b")); res.Status != nfs4.NFS4ERR_NOENT {
		t.Fatalf("a b in another directory: %v", res.Status)
	}
}

// TestPseudoChildren: a pseudo directory lists the exports below it
// only.
func TestPseudoChildren(t *testing.T) {
	d := newDirect(t, &nfs4.Server{}, table(t, memExport("/a/b"), memExport("/a/c/d"), memExport("/x")))
	s := d.session(me, "children", 1, defChan)
	res := s.run(putroot(), lookup("a"), nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{Dircount: 4096, Maxcount: 8192}})
	if res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	var names []string
	for e := res.Resarray[3].Opreaddir.Resok4.Reply.Entries; e != nil; e = e.Nextentry {
		names = append(names, string(e.Name))
	}
	if fmt.Sprint(names) != "[b c]" {
		t.Fatalf("entries of /a: %v", names)
	}
}
