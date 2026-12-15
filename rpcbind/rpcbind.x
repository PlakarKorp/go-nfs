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
 * Port mapper version 2 and rpcbind versions 3 and 4, RFC 1833.
 */

const PMAP_PORT = 111;

struct mapping {
	unsigned int prog;
	unsigned int vers;
	unsigned int prot;
	unsigned int port;
};

const IPPROTO_TCP = 6;
const IPPROTO_UDP = 17;

struct pmaplist {
	mapping map;
	pmaplist *next;
};

struct pmaplist_ptr {
	pmaplist *list;
};

struct call_args {
	unsigned int prog;
	unsigned int vers;
	unsigned int proc;
	opaque args<>;
};

struct call_result {
	unsigned int port;
	opaque res<>;
};

struct rpcb {
	unsigned int r_prog;
	unsigned int r_vers;
	string r_netid<>;
	string r_addr<>;
	string r_owner<>;
};

struct rp__list {
	rpcb rpcb_map;
	rp__list *rpcb_next;
};

struct rpcblist_ptr {
	rp__list *list;
};

struct rpcb_rmtcallargs {
	unsigned int prog;
	unsigned int vers;
	unsigned int proc;
	opaque args<>;
};

struct rpcb_rmtcallres {
	string addr<>;
	opaque results<>;
};

struct rpcb_entry {
	string r_maddr<>;
	string r_nc_netid<>;
	unsigned int r_nc_semantics;
	string r_nc_protofmly<>;
	string r_nc_proto<>;
};

struct rpcb_entry_list {
	rpcb_entry rpcb_entry_map;
	rpcb_entry_list *rpcb_entry_next;
};

struct rpcb_entry_list_ptr {
	rpcb_entry_list *list;
};

const rpcb_highproc_2 = 5;
const rpcb_highproc_3 = 8;
const rpcb_highproc_4 = 12;
const RPCBSTAT_HIGHPROC = 13;
const RPCBVERS_STAT = 3;
const RPCBVERS_4_STAT = 2;
const RPCBVERS_3_STAT = 1;
const RPCBVERS_2_STAT = 0;

struct rpcbs_addrlist {
	unsigned int prog;
	unsigned int vers;
	int success;
	int failure;
	string netid<>;
	rpcbs_addrlist *next;
};

struct rpcbs_rmtcalllist {
	unsigned int prog;
	unsigned int vers;
	unsigned int proc;
	int success;
	int failure;
	int indirect;
	string netid<>;
	rpcbs_rmtcalllist *next;
};

typedef int rpcbs_proc[RPCBSTAT_HIGHPROC];
typedef rpcbs_addrlist *rpcbs_addrlist_ptr;
typedef rpcbs_rmtcalllist *rpcbs_rmtcalllist_ptr;

struct rpcb_stat {
	rpcbs_proc info;
	int setinfo;
	int unsetinfo;
	rpcbs_addrlist_ptr addrinfo;
	rpcbs_rmtcalllist_ptr rmtinfo;
};

typedef rpcb_stat rpcb_stat_byvers[RPCBVERS_STAT];

struct netbuf {
	unsigned int maxlen;
	opaque buf<>;
};

typedef string rpcb_string<>;

program PMAP_PROG {
	version PMAP_VERS {
		void PMAPPROC_NULL(void) = 0;
		bool PMAPPROC_SET(mapping) = 1;
		bool PMAPPROC_UNSET(mapping) = 2;
		unsigned int PMAPPROC_GETPORT(mapping) = 3;
		pmaplist_ptr PMAPPROC_DUMP(void) = 4;
		call_result PMAPPROC_CALLIT(call_args) = 5;
	} = 2;
} = 100000;

program RPCBPROG {
	version RPCBVERS {
		bool RPCBPROC_SET(rpcb) = 1;
		bool RPCBPROC_UNSET(rpcb) = 2;
		rpcb_string RPCBPROC_GETADDR(rpcb) = 3;
		rpcblist_ptr RPCBPROC_DUMP(void) = 4;
		rpcb_rmtcallres RPCBPROC_CALLIT(rpcb_rmtcallargs) = 5;
		unsigned int RPCBPROC_GETTIME(void) = 6;
		netbuf RPCBPROC_UADDR2TADDR(rpcb_string) = 7;
		rpcb_string RPCBPROC_TADDR2UADDR(netbuf) = 8;
	} = 3;
	version RPCBVERS4 {
		bool RPCBPROC4_SET(rpcb) = 1;
		bool RPCBPROC4_UNSET(rpcb) = 2;
		rpcb_string RPCBPROC4_GETADDR(rpcb) = 3;
		rpcblist_ptr RPCBPROC4_DUMP(void) = 4;
		rpcb_rmtcallres RPCBPROC_BCAST(rpcb_rmtcallargs) = 5;
		unsigned int RPCBPROC4_GETTIME(void) = 6;
		netbuf RPCBPROC4_UADDR2TADDR(rpcb_string) = 7;
		rpcb_string RPCBPROC4_TADDR2UADDR(netbuf) = 8;
		rpcb_string RPCBPROC_GETVERSADDR(rpcb) = 9;
		rpcb_rmtcallres RPCBPROC_INDIRECT(rpcb_rmtcallargs) = 10;
		rpcb_entry_list_ptr RPCBPROC_GETADDRLIST(rpcb) = 11;
		rpcb_stat_byvers RPCBPROC_GETSTAT(void) = 12;
	} = 4;
} = 100000;
