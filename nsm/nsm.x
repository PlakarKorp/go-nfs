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
 * Network Status Monitor version 1, X/Open XNFS chapter 11.
 */

const SM_MAXSTRLEN = 1024;

struct sm_name {
	string mon_name<SM_MAXSTRLEN>;
};

struct my_id {
	string my_name<SM_MAXSTRLEN>;
	int my_prog;
	int my_vers;
	int my_proc;
};

struct mon_id {
	string mon_name<SM_MAXSTRLEN>;
	my_id my_id;
};

struct mon {
	mon_id mon_id;
	opaque priv[16];
};

enum res {
	stat_succ = 0,
	stat_fail = 1
};

struct sm_stat_res {
	res res_stat;
	int state;
};

struct sm_stat {
	int state;
};

struct stat_chge {
	string mon_name<SM_MAXSTRLEN>;
	int state;
};

/* The callback a monitored host's change triggers: what the monitoring
 * program receives at my_proc. */
struct status {
	string mon_name<SM_MAXSTRLEN>;
	int state;
	opaque priv[16];
};

program SM_PROG {
	version SM_VERS {
		void SM_NULL(void) = 0;
		sm_stat_res SM_STAT(sm_name) = 1;
		sm_stat_res SM_MON(mon) = 2;
		sm_stat SM_UNMON(mon_id) = 3;
		sm_stat SM_UNMON_ALL(my_id) = 4;
		void SM_SIMU_CRASH(void) = 5;
		void SM_NOTIFY(stat_chge) = 6;
	} = 1;
} = 100024;
