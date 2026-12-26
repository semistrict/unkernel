/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 rekernel contributors */
/*
 * The network of a guest, for its PID 1: the loopback interface, and eth0 (kwnet), whose other end is the host's
 * user-mode network. Its addresses are the same with every host: js/core/net.ts, and rekernel's
 * runtime/kwnet_broker.zig.
 */
#ifndef KW_NET_UP_H
#define KW_NET_UP_H

#include <arpa/inet.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define KW_NET_ADDRESS	"10.0.2.15"
#define KW_NET_MASK	"255.255.255.0"
#define KW_NET_GATEWAY	"10.0.2.2"
#define KW_NET_DNS	"10.0.2.3"

static void kw_net_address(struct sockaddr *to, const char *address)
{
	struct sockaddr_in in = { .sin_family = AF_INET };

	(void)inet_pton(AF_INET, address, &in.sin_addr);
	memcpy(to, &in, sizeof(in));
}

/* Whether there is such an interface, which is up now, with @address if that is not NULL. */
static int kw_net_interface_up(int s, const char *name, const char *address, const char *mask)
{
	struct ifreq ifr = { 0 };

	strncpy(ifr.ifr_name, name, sizeof(ifr.ifr_name) - 1);
	if (address) {
		kw_net_address(&ifr.ifr_addr, address);
		if (ioctl(s, SIOCSIFADDR, &ifr) < 0)
			return 0;
		kw_net_address(&ifr.ifr_netmask, mask);
		if (ioctl(s, SIOCSIFNETMASK, &ifr) < 0)
			return 0;
	}
	if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0)
		return 0;
	ifr.ifr_flags |= IFF_UP;
	return ioctl(s, SIOCSIFFLAGS, &ifr) == 0;
}

/* Whether the host has a network for the guest. */
static int kw_net_up(void)
{
	struct rtentry route = { .rt_flags = RTF_UP | RTF_GATEWAY, .rt_dev = (char *)"eth0" };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), up;

	if (s < 0)
		return 0;
	(void)kw_net_interface_up(s, "lo", NULL, NULL); /* the kernel gives it its address */
	up = kw_net_interface_up(s, "eth0", KW_NET_ADDRESS, KW_NET_MASK);
	if (up) {
		kw_net_address(&route.rt_dst, "0.0.0.0");
		kw_net_address(&route.rt_genmask, "0.0.0.0");
		kw_net_address(&route.rt_gateway, KW_NET_GATEWAY);
		up = ioctl(s, SIOCADDRT, &route) == 0;
	}
	close(s);
	return up;
}

#endif
