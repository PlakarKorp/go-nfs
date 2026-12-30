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

package nfs4

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
)

// Error is a failed operation.
type Error struct {
	Op     NfsOpnum4
	Status Nfsstat4
}

func (e *Error) Error() string { return fmt.Sprintf("nfs4 %s: %s", e.Op, e.Status) }

// Is maps statuses onto errnos and the io/fs errors.
func (e *Error) Is(target error) bool {
	errno := e.Status.Errno()
	if errno == 0 {
		return false
	}
	if target == errno {
		return true
	}
	switch target {
	case fs.ErrNotExist:
		return errno == syscall.ENOENT
	case fs.ErrExist:
		return errno == syscall.EEXIST || errno == syscall.ENOTEMPTY
	case fs.ErrPermission:
		return errno == syscall.EACCES || errno == syscall.EPERM
	}
	return false
}

// Errno returns the errno of a status, 0 for statuses without one.
func (s Nfsstat4) Errno() syscall.Errno {
	switch s {
	case NFS4ERR_PERM:
		return syscall.EPERM
	case NFS4ERR_NOENT:
		return syscall.ENOENT
	case NFS4ERR_IO:
		return syscall.EIO
	case NFS4ERR_NXIO:
		return syscall.ENXIO
	case NFS4ERR_ACCESS, NFS4ERR_WRONGSEC:
		return syscall.EACCES
	case NFS4ERR_EXIST:
		return syscall.EEXIST
	case NFS4ERR_XDEV:
		return syscall.EXDEV
	case NFS4ERR_NOTDIR:
		return syscall.ENOTDIR
	case NFS4ERR_ISDIR:
		return syscall.EISDIR
	case NFS4ERR_INVAL, NFS4ERR_BADNAME, NFS4ERR_BADCHAR, NFS4ERR_BADTYPE, NFS4ERR_WRONG_TYPE:
		return syscall.EINVAL
	case NFS4ERR_FBIG:
		return syscall.EFBIG
	case NFS4ERR_NOSPC:
		return syscall.ENOSPC
	case NFS4ERR_ROFS:
		return syscall.EROFS
	case NFS4ERR_MLINK:
		return syscall.EMLINK
	case NFS4ERR_NAMETOOLONG:
		return syscall.ENAMETOOLONG
	case NFS4ERR_NOTEMPTY:
		return syscall.ENOTEMPTY
	case NFS4ERR_DQUOT:
		return syscall.EDQUOT
	case NFS4ERR_STALE, NFS4ERR_FHEXPIRED:
		return syscall.ESTALE
	case NFS4ERR_NOTSUPP, NFS4ERR_ATTRNOTSUPP:
		return syscall.EOPNOTSUPP
	case NFS4ERR_SYMLINK:
		return syscall.ELOOP
	case NFS4ERR_DENIED, NFS4ERR_LOCKED, NFS4ERR_SHARE_DENIED:
		return syscall.EAGAIN
	case NFS4ERR_NOXATTR:
		return syscall.ENODATA
	case NFS4ERR_XATTR2BIG:
		return syscall.E2BIG
	case NFS4ERR_DELAY, NFS4ERR_GRACE:
		return syscall.EAGAIN
	case NFS4ERR_OPENMODE:
		return syscall.EBADF
	}
	return 0
}

// StatusOf returns the status of an error from this package, NFS4_OK
// if it is not one.
func StatusOf(err error) Nfsstat4 {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return NFS4_OK
}

// Options configure a client.
type Options struct {
	// Minor is the highest minor version to use, 2 when zero. Use
	// MinorV40 for 4.0 only. The client falls back to lower ones the
	// server does not serve.
	Minor uint32
	// Port is the server's port, 2049 if 0.
	Port int
	// Auth authenticates calls, AUTH_SYS as the current user if nil.
	Auth rpc.ClientAuth
	// ReservedPort binds to a port below 1024, see rpc.DialOptions.
	ReservedPort bool
	// Reconnect is the number of reconnections a call may make, 3 if 0.
	Reconnect int
	// Concurrency is the number of READ or WRITE operations a large
	// transfer keeps in flight, 8 if 0.
	Concurrency int
	// ReadSize and WriteSize cap the size of one READ or WRITE.
	ReadSize, WriteSize uint32
	// Unstable writes with UNSTABLE and commits on Sync and Close.
	Unstable bool
	// ClientID names this client to the server, a random name if empty.
	// Servers recognise a restarted client by its unchanged name.
	ClientID string
	// Conn tunes the RPC connection. Its Handler, when nil, serves the
	// server's callbacks.
	Conn rpc.ConnOptions
	// TLS protects the connection with RPC-with-TLS, see
	// rpc.DialOptions.
	TLS *tls.Config
	// IDMap maps the ids of Chown and Lchown to owner strings, and the
	// owners of attributes back to ids; numeric ids if nil. Servers
	// refuse numeric owners from RPCSEC_GSS callers.
	IDMap IDMapper
	// DirDelegations asks NFSv4.1 servers for directory delegations
	// (RFC 8881 10.9) and keeps the directories delegated in memory:
	// LOOKUPs and READDIRs of them are answered without a call until the
	// server recalls the delegation or tells of a change. The attributes
	// of a delegated directory's entries are those of the READDIR that
	// read them.
	DirDelegations bool
	// NoLayouts keeps the I/O on the server even when it offers pNFS
	// layouts (RFC 8881 12).
	NoLayouts bool
	// Layouts are the layout types to use, by preference, among those
	// a file system offers: LAYOUT4_FLEX_FILES (RFC 8435) then
	// LAYOUT4_NFSV4_1_FILES (RFC 8881 13) when empty.
	Layouts []Layouttype4

	// pnfs are the EXCHANGE_ID pNFS role flags to ask for.
	pnfs uint32
}

// MinorV40 is the Minor of Options for NFSv4.0.
const MinorV40 = ^uint32(0)

// DefaultAuth returns AUTH_SYS credentials of the current process.
func DefaultAuth() *rpc.AuthSys {
	host, _ := os.Hostname() // at most 255 bytes, as AUTH_SYS wants
	a := &rpc.AuthSys{MachineName: host, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Stamp: uint32(time.Now().Unix())}
	if gids, err := os.Getgroups(); err == nil {
		// AUTH_SYS carries 16 groups at most.
		for _, g := range gids[:min(len(gids), 16)] {
			a.GIDs = append(a.GIDs, uint32(g))
		}
	}
	return a
}

// Client is an NFSv4 client: a client ID and, from 4.1, a session.
type Client struct {
	rpc   *rpc.Client
	minor uint32
	opts  Options
	owner []byte
	verf  Verifier4

	mu       sync.Mutex
	clientid Clientid4
	sess     Sessionid4
	slots    chan Slotid4
	seqs     []Sequenceid4
	maxOps   int
	maxReq   uint32
	maxResp  uint32
	// maxCached is the largest reply the server keeps for a resent call.
	maxCached uint32
	lease     time.Duration
	nextName  uint64
	// flags are the EXCHANGE_ID result flags.
	flags uint32
	// cbSeq is the last sequence of the back channel's only slot.
	cbSeq Sequenceid4
	// queue is what callbacks left for the worker, wake signals it.
	queue []func(context.Context)
	wake  chan struct{}

	// dirs are the delegated directories, by handle; fills the calls
	// under way whose answers may enter them.
	dirs  map[string]*dirCache
	fills map[string]*dirFill
	noGDD bool
	// freeing is set while revoked state is freed.
	freeing bool

	// layouts are the layouts held, by handle; ltypes the layout type
	// used on each export, 0 for none; devices the devices known; dss
	// the connections to the data servers, by version and address.
	layouts map[string]*layout
	ltypes  map[string]Layouttype4
	devices map[deviceKey]*device
	dss     map[string]func() (dsConn, error)
	// vols are the devices of block layouts (blockclient.go).
	vols map[Deviceid4]*volEntry

	stats stats
	// bg is cancelled on Close, for the client's own goroutines.
	bg   context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
}

// Dial connects to the NFSv4 server at host and establishes a client ID
// and, from 4.1, a session.
func Dial(ctx context.Context, host string, opts *Options) (*Client, error) {
	c := &Client{verf: randomVerifier(), dirs: map[string]*dirCache{}, fills: map[string]*dirFill{}, wake: make(chan struct{}, 1),
		layouts: map[string]*layout{}, ltypes: map[string]Layouttype4{}, devices: map[deviceKey]*device{},
		dss: map[string]func() (dsConn, error){}}
	c.bg, c.stop = context.WithCancel(context.Background())
	if opts != nil {
		c.opts = *opts
	}
	o := &c.opts
	if o.Port == 0 {
		o.Port = 2049
	}
	if o.Auth == nil {
		o.Auth = DefaultAuth()
	}
	if o.Reconnect == 0 {
		o.Reconnect = 3
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.ClientID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:]) // crypto/rand.Read never fails
		h, _ := os.Hostname()
		o.ClientID = fmt.Sprintf("go-nfs/%s/%x", h, b)
	}
	c.owner = []byte(o.ClientID)
	conn := o.Conn
	if conn.Handler == nil {
		conn.Handler = c.callbacks()
	}
	var err error
	c.rpc, err = rpc.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(o.Port)), &rpc.DialOptions{
		ConnOptions: conn, Auth: o.Auth, ReservedPort: o.ReservedPort, Reconnect: o.Reconnect,
		TLS: o.TLS, TLSProgram: NFS4_PROGRAM, TLSVersion: NFS_V4, OnConnect: c.bindBack,
	})
	if err != nil {
		c.stop()
		return nil, err
	}
	minors := []uint32{2, 1, 0}
	switch {
	case o.Minor == MinorV40:
		minors = []uint32{0}
	case o.Minor == 1:
		minors = []uint32{1, 0}
	}
	for _, m := range minors {
		c.minor = m
		if err = c.establish(ctx); StatusOf(err) != NFS4ERR_MINOR_VERS_MISMATCH {
			break
		}
	}
	if err != nil {
		c.stop()
		_ = c.rpc.Close() // the establishment error is the one to report
		return nil, err
	}
	c.wg.Add(2)
	go c.renewer(c.bg)
	go c.worker(c.bg)
	return c, nil
}

// Minor returns the minor version in use.
func (c *Client) Minor() uint32 { return c.minor }

// ClientID returns the client ID the server assigned.
func (c *Client) ClientID() Clientid4 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clientid
}

// Session returns the session ID, zero in NFSv4.0.
func (c *Client) Session() Sessionid4 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess
}

// Close ends the session and client ID and closes the connection.
func (c *Client) Close(ctx context.Context) error {
	c.stop()
	c.wg.Wait()
	c.closeVolumes()
	c.mu.Lock()
	dss := c.dss
	c.dss = map[string]func() (dsConn, error){}
	c.mu.Unlock()
	for _, dial := range dss {
		if ds, err := dial(); err == nil {
			_ = ds.Close(ctx) // its state goes with its lease
		}
	}
	if c.minor > 0 {
		c.mu.Lock()
		sess, id := c.sess, c.clientid
		c.mu.Unlock()
		// Best effort: the server reclaims both when the lease expires.
		_, _ = c.call(ctx, []NfsArgop4{{Argop: OP_DESTROY_SESSION, OpdestroySession: &DESTROYSESSION4args{DsaSessionid: sess}}})
		_, _ = c.call(ctx, []NfsArgop4{{Argop: OP_DESTROY_CLIENTID, OpdestroyClientid: &DESTROYCLIENTID4args{DcaClientid: id}}})
	}
	return c.rpc.Close()
}

// call sends a COMPOUND as is.
func (c *Client) call(ctx context.Context, ops []NfsArgop4) (*COMPOUND4res, error) {
	args := &COMPOUND4args{Minorversion: Uint32T(c.minor), Argarray: ops}
	res := &COMPOUND4res{}
	auth, ok := ctx.Value(authKey{}).(rpc.ClientAuth)
	if !ok {
		auth = c.opts.Auth
	}
	if err := c.rpc.CallAuth(ctx, auth, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND, args, res); err != nil {
		return nil, err
	}
	if !matches(ops, res) {
		return nil, fmt.Errorf("%w: COMPOUND results do not match its operations", rpc.ErrBadReply)
	}
	if res.Status == NFS4_OK {
		return res, nil
	}
	op := NfsOpnum4(OP_ILLEGAL)
	if n := len(res.Resarray); n > 0 {
		op = res.Resarray[n-1].Resop
	}
	return res, &Error{Op: op, Status: res.Status}
}

// matches reports whether res answers ops: callers index the results
// of their operations.
func matches(ops []NfsArgop4, res *COMPOUND4res) bool {
	n := len(res.Resarray)
	if n > len(ops) || res.Status == NFS4_OK && n != len(ops) {
		return false
	}
	for i := range res.Resarray {
		r := &res.Resarray[i]
		st := r.status()
		if i == n-1 && st == res.Status && (r.Resop == ops[i].Argop || r.Resop == OP_ILLEGAL) {
			continue
		}
		if r.Resop != ops[i].Argop || st != NFS4_OK || i == n-1 {
			return false
		}
	}
	return true
}

// establish sets up the client ID and session.
func (c *Client) establish(ctx context.Context) error {
	if c.minor == 0 {
		return c.setclientid(ctx)
	}
	res, err := c.call(ctx, []NfsArgop4{{Argop: OP_EXCHANGE_ID, OpexchangeId: &EXCHANGEID4args{
		EiaClientowner:  ClientOwner4{CoVerifier: c.verf, CoOwnerid: c.owner},
		EiaFlags:        Uint32T(c.opts.pnfs),
		EiaStateProtect: StateProtect4A{SpaHow: SP4_NONE},
		EiaClientImplId: []NfsImplId4{{NiiDomain: Utf8strCis("github.com"), NiiName: Utf8strCs("PlakarKorp/go-nfs")}},
	}}})
	if err != nil {
		return err
	}
	eid := res.Resarray[0].OpexchangeId.EirResok4
	c.mu.Lock()
	c.clientid = eid.EirClientid
	c.flags = uint32(eid.EirFlags)
	c.mu.Unlock()
	c.forgetGrants()
	if err := c.createSession(ctx, eid.EirSequenceid); err != nil {
		return err
	}
	_, err = c.Compound(ctx, []NfsArgop4{{Argop: OP_RECLAIM_COMPLETE, OpreclaimComplete: &RECLAIMCOMPLETE4args{}}})
	if StatusOf(err) == NFS4ERR_COMPLETE_ALREADY {
		err = nil
	}
	if err != nil {
		return err
	}
	return c.fetchLease(ctx)
}

func (c *Client) createSession(ctx context.Context, seq Sequenceid4) error {
	const slots = 16
	fore := ChannelAttrs4{
		CaMaxrequestsize: MaxIO + sizeSlack, CaMaxresponsesize: MaxIO + sizeSlack,
		CaMaxresponsesizeCached: 8 << 10, CaMaxoperations: 16, CaMaxrequests: slots,
	}
	back := ChannelAttrs4{CaMaxrequestsize: 64 << 10, CaMaxresponsesize: 4096, CaMaxoperations: 2, CaMaxrequests: 1}
	c.mu.Lock()
	id := c.clientid
	c.mu.Unlock()
	res, err := c.call(ctx, []NfsArgop4{{Argop: OP_CREATE_SESSION, OpcreateSession: &CREATESESSION4args{
		CsaClientid: id, CsaSequence: seq, CsaFlags: CREATE_SESSION4_FLAG_CONN_BACK_CHAN, CsaForeChanAttrs: fore, CsaBackChanAttrs: back,
		CsaCbProgram: 0x40000000, CsaSecParms: []CallbackSecParms4{{CbSecflavor: AUTH_NONE}},
	}}})
	if err != nil {
		return err
	}
	cs := res.Resarray[0].OpcreateSession.CsrResok4
	n := int(min(max(cs.CsrForeChanAttrs.CaMaxrequests, 1), slots))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sess = cs.CsrSessionid
	c.cbSeq = 0
	c.seqs = make([]Sequenceid4, n)
	c.slots = make(chan Slotid4, n)
	for i := range n {
		c.slots <- Slotid4(i)
	}
	c.maxOps = int(cs.CsrForeChanAttrs.CaMaxoperations)
	c.maxReq = uint32(cs.CsrForeChanAttrs.CaMaxrequestsize)
	c.maxResp = uint32(cs.CsrForeChanAttrs.CaMaxresponsesize)
	c.maxCached = uint32(cs.CsrForeChanAttrs.CaMaxresponsesizeCached)
	return nil
}

func (c *Client) setclientid(ctx context.Context) error {
	res, err := c.call(ctx, []NfsArgop4{{Argop: OP_SETCLIENTID, Opsetclientid: &SETCLIENTID4args{
		Client:   NfsClientId4{Verifier: c.verf, Id: c.owner},
		Callback: CbClient4{CbProgram: 0x40000000, CbLocation: Netaddr4{NaRNetid: "tcp", NaRAddr: "0.0.0.0.0.0"}},
	}}})
	if err != nil {
		return err
	}
	ok := res.Resarray[0].Opsetclientid.Resok4
	if _, err := c.call(ctx, []NfsArgop4{{Argop: OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &SETCLIENTIDCONFIRM4args{
		Clientid: ok.Clientid, SetclientidConfirm: ok.SetclientidConfirm,
	}}}); err != nil {
		return err
	}
	c.mu.Lock()
	c.clientid = ok.Clientid
	c.mu.Unlock()
	return c.fetchLease(ctx)
}

// fetchLease reads the server's lease time.
func (c *Client) fetchLease(ctx context.Context) error {
	res, err := c.Compound(ctx, []NfsArgop4{opPutrootfh(), opGetattr(FATTR4_LEASE_TIME)})
	if err != nil {
		return err
	}
	a, err := DecodeAttrs(&res.Resarray[1].Opgetattr.Resok4.ObjAttributes)
	if err != nil {
		return err
	}
	lease := 90 * time.Second
	if v, ok := Get[Fattr4LeaseTime](a, FATTR4_LEASE_TIME); ok && v > 0 {
		lease = time.Duration(v) * time.Second
	}
	c.mu.Lock()
	c.lease = lease
	c.mu.Unlock()
	return nil
}

// renewer keeps the lease alive until ctx is done.
func (c *Client) renewer(ctx context.Context) {
	defer c.wg.Done()
	for {
		c.mu.Lock()
		every := c.lease / 3
		c.mu.Unlock()
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		var ops []NfsArgop4 // from 4.1, SEQUENCE alone renews
		if c.minor == 0 {
			c.mu.Lock()
			ops = []NfsArgop4{{Argop: OP_RENEW, Oprenew: &RENEW4args{Clientid: c.clientid}}}
			c.mu.Unlock()
		}
		// Compound recovers a lost client ID or session; a failure
		// persisting is for the next call to report.
		_, _ = c.Compound(ctx, ops)
	}
}

// recover re-establishes the client ID or session after st.
func (c *Client) recover(ctx context.Context, st Nfsstat4) error {
	switch st {
	case NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION, NFS4ERR_CONN_NOT_BOUND_TO_SESSION:
		res, err := c.call(ctx, []NfsArgop4{{Argop: OP_EXCHANGE_ID, OpexchangeId: &EXCHANGEID4args{
			EiaClientowner:  ClientOwner4{CoVerifier: c.verf, CoOwnerid: c.owner},
			EiaStateProtect: StateProtect4A{SpaHow: SP4_NONE},
		}}})
		if err != nil {
			return err
		}
		eid := res.Resarray[0].OpexchangeId.EirResok4
		c.mu.Lock()
		same := eid.EirClientid == c.clientid
		c.clientid = eid.EirClientid
		c.mu.Unlock()
		if !same {
			c.forgetGrants()
		}
		if err := c.createSession(ctx, eid.EirSequenceid); err != nil {
			return err
		}
		if !same {
			_, err = c.Compound(ctx, []NfsArgop4{{Argop: OP_RECLAIM_COMPLETE, OpreclaimComplete: &RECLAIMCOMPLETE4args{}}})
			if StatusOf(err) == NFS4ERR_COMPLETE_ALREADY {
				err = nil
			}
		}
		return err
	}
	return c.establish(ctx)
}

// Compound runs operations, behind a SEQUENCE from 4.1, retrying while
// the server asks to wait and recovering lost sessions. A failed
// operation is returned as an *Error with the results so far.
func (c *Client) Compound(ctx context.Context, ops []NfsArgop4) (*COMPOUND4res, error) {
	delay := 10 * time.Millisecond
	recovered := false
	uncached := 0
	for {
		res, err := c.compoundOnce(ctx, ops)
		st := StatusOf(err)
		switch st {
		case NFS4ERR_DELAY, NFS4ERR_GRACE:
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return res, err
			case <-t.C:
			}
			delay = min(delay*2, time.Second)
			continue
		case NFS4ERR_RETRY_UNCACHED_REP:
			// The connection broke after the server ran the operations,
			// and it did not keep the reply.
			if uncached++; uncached > c.opts.Reconnect || !repeatable(ops) {
				return res, err
			}
			continue
		case NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION, NFS4ERR_STALE_CLIENTID, NFS4ERR_EXPIRED:
			var e *Error
			if recovered || !errors.As(err, &e) || (c.minor > 0 && e.Op != OP_SEQUENCE && st != NFS4ERR_STALE_CLIENTID) {
				return res, err
			}
			recovered = true
			if err := c.recover(ctx, st); err != nil {
				return res, err
			}
			continue
		}
		return res, err
	}
}

// repeatable reports whether running ops again does no harm.
func repeatable(ops []NfsArgop4) bool {
	for _, op := range ops {
		switch op.Argop {
		case OP_PUTFH, OP_PUTROOTFH, OP_GETFH, OP_SAVEFH, OP_RESTOREFH,
			OP_LOOKUP, OP_LOOKUPP, OP_GETATTR, OP_ACCESS, OP_VERIFY, OP_NVERIFY,
			OP_READ, OP_READ_PLUS, OP_READDIR, OP_READLINK, OP_SEEK,
			OP_GETXATTR, OP_LISTXATTRS, OP_SECINFO, OP_SECINFO_NO_NAME,
			OP_GETDEVICEINFO, OP_LAYOUTGET, OP_WRITE, OP_COMMIT:
		default:
			return false
		}
	}
	return true
}

// minCached is enough for the reply of any operation not repeatable.
const minCached = 1024

func (c *Client) compoundOnce(ctx context.Context, ops []NfsArgop4) (*COMPOUND4res, error) {
	if c.minor == 0 {
		return c.call(ctx, ops)
	}
	c.mu.Lock()
	slots, sess := c.slots, c.sess
	c.mu.Unlock()
	var slot Slotid4
	select {
	case slot = <-slots:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c.mu.Lock()
	seq := c.seqs[slot] + 1
	high := Slotid4(len(c.seqs) - 1)
	cache := c.maxCached >= minCached && !repeatable(ops)
	c.mu.Unlock()
	all := append([]NfsArgop4{{Argop: OP_SEQUENCE, Opsequence: &SEQUENCE4args{
		SaSessionid: sess, SaSequenceid: seq, SaSlotid: slot, SaHighestSlotid: high, SaCachethis: cache,
	}}}, ops...)
	res, err := c.call(ctx, all)
	if res != nil && len(res.Resarray) > 0 && res.Resarray[0].Opsequence != nil && res.Resarray[0].Opsequence.SrResok4 != nil &&
		res.Resarray[0].Opsequence.SrResok4.SrStatusFlags&SEQ4_STATUS_RECALLABLE_STATE_REVOKED != 0 {
		c.stateRevoked()
	}
	c.mu.Lock()
	if c.sess == sess && (res == nil || len(res.Resarray) == 0 || res.Resarray[0].status() != NFS4ERR_SEQ_MISORDERED) {
		// Without a reply the request may have run: the slot moves on.
		c.seqs[slot] = seq
	}
	c.mu.Unlock()
	slots <- slot
	if res != nil && len(res.Resarray) > 0 {
		res.Resarray = res.Resarray[1:]
	}
	return res, err
}

// bindBack binds a new connection to the session's back channel, RFC
// 8881 18.34: the server calls back over the connections bound to it.
// A server that lost the session refuses: the next call recovers it.
func (c *Client) bindBack(ctx context.Context, conn *rpc.Conn) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if c.minor == 0 || sess == (Sessionid4{}) {
		return nil
	}
	args := &COMPOUND4args{Minorversion: Uint32T(c.minor), Argarray: []NfsArgop4{{Argop: OP_BIND_CONN_TO_SESSION,
		OpbindConnToSession: &BINDCONNTOSESSION4args{BctsaSessid: sess, BctsaDir: CDFC4_FORE_OR_BOTH}}}}
	return conn.Call(ctx, c.opts.Auth, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND, args, &COMPOUND4res{})
}

// Operation builders.

func opPutfh(h []byte) NfsArgop4 {
	return NfsArgop4{Argop: OP_PUTFH, Opputfh: &PUTFH4args{Object: h}}
}
func opPutrootfh() NfsArgop4 { return NfsArgop4{Argop: OP_PUTROOTFH} }
func opGetfh() NfsArgop4     { return NfsArgop4{Argop: OP_GETFH} }
func opSavefh() NfsArgop4    { return NfsArgop4{Argop: OP_SAVEFH} }
func opLookup(name string) NfsArgop4 {
	return NfsArgop4{Argop: OP_LOOKUP, Oplookup: &LOOKUP4args{Objname: Component4(name)}}
}
func opGetattr(bits ...uint32) NfsArgop4 {
	return NfsArgop4{Argop: OP_GETATTR, Opgetattr: &GETATTR4args{AttrRequest: Bitmap(bits...)}}
}
