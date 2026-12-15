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

/*
 * ONC RPC version 2 messages, RFC 5531 section 9, and the AUTH_SYS
 * credentials of appendix A. AUTH_TLS is RFC 9289's.
 */

enum auth_flavor {
	AUTH_NONE  = 0,
	AUTH_SYS   = 1,
	AUTH_SHORT = 2,
	AUTH_DH    = 3,
	RPCSEC_GSS = 6,
	AUTH_TLS   = 7
};

struct opaque_auth {
	auth_flavor flavor;
	opaque body<400>;
};

enum msg_type {
	CALL  = 0,
	REPLY = 1
};

enum reply_stat {
	MSG_ACCEPTED = 0,
	MSG_DENIED   = 1
};

enum accept_stat {
	SUCCESS       = 0,
	PROG_UNAVAIL  = 1,
	PROG_MISMATCH = 2,
	PROC_UNAVAIL  = 3,
	GARBAGE_ARGS  = 4,
	SYSTEM_ERR    = 5
};

enum reject_stat {
	RPC_MISMATCH = 0,
	AUTH_ERROR   = 1
};

enum auth_stat {
	AUTH_OK                  = 0,
	AUTH_BADCRED             = 1,
	AUTH_REJECTEDCRED        = 2,
	AUTH_BADVERF             = 3,
	AUTH_REJECTEDVERF        = 4,
	AUTH_TOOWEAK             = 5,
	AUTH_INVALIDRESP         = 6,
	AUTH_FAILED              = 7,
	AUTH_KERB_GENERIC        = 8,
	AUTH_TIMEEXPIRE          = 9,
	AUTH_TKT_FILE            = 10,
	AUTH_DECODE              = 11,
	AUTH_NET_ADDR            = 12,
	RPCSEC_GSS_CREDPROBLEM   = 13,
	RPCSEC_GSS_CTXPROBLEM    = 14
};

struct mismatch_info {
	unsigned int low;
	unsigned int high;
};

union accepted_reply_data switch (accept_stat stat) {
case SUCCESS:
	void;	/* procedure results follow the reply header */
case PROG_MISMATCH:
	mismatch_info mismatch;
default:
	void;
};

struct accepted_reply {
	opaque_auth verf;
	accepted_reply_data reply_data;
};

union rejected_reply switch (reject_stat rstat) {
case RPC_MISMATCH:
	mismatch_info mismatch;
case AUTH_ERROR:
	auth_stat astat;
};

union reply_body switch (reply_stat rstat) {
case MSG_ACCEPTED:
	accepted_reply areply;
case MSG_DENIED:
	rejected_reply rreply;
};

struct call_body {
	unsigned int rpcvers;
	unsigned int prog;
	unsigned int vers;
	unsigned int proc;
	opaque_auth cred;
	opaque_auth verf;
	/* procedure arguments follow */
};

union rpc_msg_body switch (msg_type mtype) {
case CALL:
	call_body cbody;
case REPLY:
	reply_body rbody;
};

struct rpc_msg {
	unsigned int xid;
	rpc_msg_body body;
};

struct authsys_parms {
	unsigned int stamp;
	string machinename<255>;
	unsigned int uid;
	unsigned int gid;
	unsigned int gids<16>;
};

/*
 * RPCSEC_GSS version 1, RFC 2203 section 5, and the version 3 values of
 * RFC 7861 that a version 1 peer must recognise.
 */

enum rpc_gss_proc_t {
	RPCSEC_GSS_DATA          = 0,
	RPCSEC_GSS_INIT          = 1,
	RPCSEC_GSS_CONTINUE_INIT = 2,
	RPCSEC_GSS_DESTROY       = 3
};

enum rpc_gss_service_t {
	rpc_gss_svc_none      = 1,
	rpc_gss_svc_integrity = 2,
	rpc_gss_svc_privacy   = 3
};

const RPCSEC_GSS_VERS_1 = 1;

struct rpc_gss_cred_vers_1_t {
	rpc_gss_proc_t gss_proc;
	unsigned int seq_num;
	rpc_gss_service_t service;
	opaque handle<>;
};

union rpc_gss_cred_t switch (unsigned int version) {
case RPCSEC_GSS_VERS_1:
	rpc_gss_cred_vers_1_t rpc_gss_cred_vers_1;
};

const MAXSEQ = 0x80000000;

struct rpc_gss_init_res {
	opaque handle<>;
	unsigned int gss_major;
	unsigned int gss_minor;
	unsigned int seq_window;
	opaque gss_token<>;
};

struct rpc_gss_integ_data {
	opaque databody_integ<>;
	opaque checksum<>;
};

struct rpc_gss_priv_data {
	opaque databody_priv<>;
};
