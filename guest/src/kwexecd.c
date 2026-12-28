// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 rekernel contributors
/* kwexecd: runs programs for the host, and connects it to TCP ports of the guest (kw_exec_server.h). */
#define _GNU_SOURCE
#include "kw_exec_server.h"

int main(void)
{
	int l = kw_exec_listen();

	if (l < 0) {
		perror("kwexecd: vsock port 1022");
		return 1;
	}
	kw_exec_serve(l);
}
