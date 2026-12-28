/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static int server_port = 8080;
static volatile int server_ready = 0;

static void *http_server(void *arg)
{
	(void)arg;
	int sfd = socket(AF_INET, SOCK_STREAM, 0);
	if (sfd < 0) {
		perror("socket");
		return (void *)1;
	}
	int one = 1;
	setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)server_port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("bind");
		close(sfd);
		return (void *)1;
	}
	if (listen(sfd, 16) < 0) {
		perror("listen");
		close(sfd);
		return (void *)1;
	}

	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = sfd };
	epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev);

	server_ready = 1;

	struct epoll_event out[4];
	int n = epoll_wait(ep, out, 4, 5000);
	if (n <= 0) {
		fprintf(stderr, "epoll_wait failed/timeout (%d)\n", n);
		close(ep);
		close(sfd);
		return (void *)1;
	}

	int cfd = accept(sfd, NULL, NULL);
	if (cfd < 0) {
		perror("accept");
		close(ep);
		close(sfd);
		return (void *)1;
	}

	char req[512];
	ssize_t r = read(cfd, req, sizeof(req) - 1);
	if (r > 0)
		req[r] = '\0';

	const char *resp =
		"HTTP/1.1 200 OK\r\n"
		"Content-Type: text/plain\r\n"
		"Content-Length: 27\r\n"
		"Connection: close\r\n"
		"\r\n"
		"hello from wasm64 linux tcp";
	(void)write(cfd, resp, strlen(resp));
	close(cfd);
	close(ep);
	close(sfd);
	return NULL;
}

int main(void)
{
	pthread_t tid;
	if (pthread_create(&tid, NULL, http_server, NULL) != 0) {
		perror("pthread_create");
		return 1;
	}

	while (!server_ready)
		usleep(1000);

	int cfd = socket(AF_INET, SOCK_STREAM, 0);
	if (cfd < 0) {
		perror("client socket");
		return 1;
	}
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)server_port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("connect");
		close(cfd);
		return 1;
	}

	const char *req = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
	if (write(cfd, req, strlen(req)) < 0) {
		perror("write");
		close(cfd);
		return 1;
	}

	char buf[512];
	size_t total = 0;
	for (;;) {
		ssize_t n = read(cfd, buf + total, sizeof(buf) - 1 - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	buf[total] = '\0';
	close(cfd);

	void *srv_res = NULL;
	pthread_join(tid, &srv_res);

	char *body = strstr(buf, "\r\n\r\n");
	if (!body) {
		fprintf(stderr, "invalid HTTP response: %s\n", buf);
		return 1;
	}
	printf("http_body=%s\n", body + 4);
	return (srv_res == NULL && strcmp(body + 4, "hello from wasm64 linux tcp") == 0) ? 0 : 1;
}
