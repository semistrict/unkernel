// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// TCP between a guest and what is outside it, tested from either end: the program is both ends, and runs in the
// guest and, compiled for that, on the host.
//
//   sockets serve ADDRESS PORT        the server
//   sockets test ADDRESS PORT [NAME]  a client of it: the tests, with "ok NAME" or "not ok NAME: why" for each,
//                                     only that one, or with -NAME all but that one
//   sockets bench ADDRESS PORT        a client of it that measures
//   sockets typed ADDRESS PORT        a client of one whose console somebody types "typed" at, each time that this
//                                     says "type"
//   sockets stop ADDRESS PORT         ends it
//   sockets refused ADDRESS PORT      a client of a port that nobody listens on
//   sockets unreachable ADDRESS PORT  a client on a machine that has no way out
//   sockets self                      all but the measurements, on the loopback interface
//
// A connection begins with a line that says what the server has to do with it.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#include <sys/sendfile.h>
#endif
#include "suite.h"
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* What the program was started as, for exec. */
static const char *self;
static struct sockaddr_in server;

static void pause_ms(int ms)
{
	struct timespec t = { ms / 1000, ms % 1000 * 1000000L };

	while (nanosleep(&t, &t) < 0 && errno == EINTR)
		;
}

/* The byte at each place of a long message. */
static unsigned char at(uint64_t place)
{
	return (unsigned char)(place * 31 + (place >> 8) * 17 + (place >> 16) * 7);
}

static int send_all(int s, const void *data, size_t size)
{
	const char *from = data;

	while (size) {
		ssize_t n = send(s, from, size, MSG_NOSIGNAL);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		from += n;
		size -= n;
	}
	return 0;
}

/* How many bytes, fewer than @size only at the end. */
static ssize_t receive_all(int s, void *data, size_t size)
{
	size_t got = 0;

	while (got < size) {
		ssize_t n = recv(s, (char *)data + got, size - got, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -1;
		if (n == 0)
			break;
		got += n;
	}
	return got;
}

static int send_pattern(int s, uint64_t size)
{
	unsigned char block[65536];

	for (uint64_t place = 0; place < size;) {
		size_t part = size - place < sizeof(block) ? size - place : sizeof(block);

		for (size_t i = 0; i < part; i++)
			block[i] = at(place + i);
		if (send_all(s, block, part) < 0)
			return -1;
		place += part;
	}
	return 0;
}

/* Up to the end of what the other side sends: how much, or -1 if it is not the pattern, or not all of it came. */
static int64_t receive_pattern(int s)
{
	unsigned char block[65536];
	uint64_t place = 0;

	for (;;) {
		ssize_t n = recv(s, block, sizeof(block), 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -1;
		if (n == 0)
			return place;
		for (ssize_t i = 0; i < n; i++)
			if (block[i] != at(place + i)) {
				errno = EBADMSG;
				return -1;
			}
		place += n;
	}
}

static int set_blocking(int s, int blocking)
{
	int flags = fcntl(s, F_GETFL);

	return fcntl(s, F_SETFL, blocking ? flags & ~O_NONBLOCK : flags | O_NONBLOCK);
}

/* The events of @events that @s has within @ms. */
static int wait_for(int s, int events, int ms)
{
	struct pollfd p = { .fd = s, .events = events };
	int n;

	while ((n = poll(&p, 1, ms)) < 0 && errno == EINTR)
		;
	return n < 0 ? -1 : n == 0 ? 0 : p.revents;
}

/* ---- The server ---- */

/*
 * An echo on the first CPU, which is the one that looks for console input: until there is some, which it sends. One
 * thread answers all, so that the CPU also waits for what comes to @s.
 */
static void echo_until_typed(int s)
{
	struct pollfd either[2] = { { .fd = s, .events = POLLIN }, { .fd = STDIN_FILENO, .events = POLLIN } };
	char data[64];
	ssize_t n;
#ifdef __linux__
	cpu_set_t first;

	CPU_ZERO(&first);
	CPU_SET(0, &first);
	sched_setaffinity(0, sizeof(first), &first);
#endif
	while (poll(either, 2, -1) > 0) {
		n = read(either[1].revents ? STDIN_FILENO : s, data, sizeof(data));
		if (n <= 0 || send_all(s, data, n) < 0 || either[1].revents)
			return;
	}
}

/* Of all of its processes: what "half" received after it had ended its own side; -1 before that. */
static int64_t *after_end;

static void echo(int from, int to)
{
	char block[65536];
	ssize_t n;

	while ((n = read(from, block, sizeof(block))) > 0 || (n < 0 && errno == EINTR))
		for (ssize_t sent = 0; n > 0 && sent < n;) {
			ssize_t m = write(to, block + sent, n - sent);

			if (m <= 0)
				return;
			sent += m;
		}
}

/* Up to @size bytes, as fast as it goes: how many. */
static uint64_t bulk(int s, uint64_t size, int sending)
{
	static char block[262144];
	uint64_t done = 0;

	while (done < size) {
		size_t part = size - done < sizeof(block) ? size - done : sizeof(block);
		ssize_t n = sending ? send(s, block, part, MSG_NOSIGNAL) : recv(s, block, part, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		done += n;
	}
	return done;
}

/* What is written to @stop ends the server. */
static void serve_connection(int s, int stop)
{
	struct linger at_once = { .l_onoff = 1, .l_linger = 0 };
	char line[64], word[16] = "";
	struct sockaddr_in peer;
	socklen_t size = sizeof(peer);
	unsigned long long number = 0;
	size_t length = 0;
	int64_t got;

	do {
		if (length == sizeof(line) - 1 || recv(s, line + length, 1, 0) != 1)
			return;
	} while (line[length++] != '\n');
	line[length] = 0;
	sscanf(line, "%15s %llu", word, &number);

	if (!strcmp(word, "echo")) {
		echo(s, s);
	} else if (!strcmp(word, "source")) { /* NUMBER bytes */
		send_pattern(s, number);
	} else if (!strcmp(word, "bulk")) { /* NUMBER bytes, whatever they are */
		bulk(s, number, 1);
	} else if (!strcmp(word, "swallow")) {
		bulk(s, UINT64_MAX, 0);
		send_all(s, "x", 1);
	} else if (!strcmp(word, "sink")) { /* until the end, after NUMBER ms */
		pause_ms(number);
		got = receive_pattern(s);
		send_all(s, &got, sizeof(got));
	} else if (!strcmp(word, "reset")) {
		setsockopt(s, SOL_SOCKET, SO_LINGER, &at_once, sizeof(at_once));
	} else if (!strcmp(word, "half")) { /* ends its side first, optionally pauses NUMBER ms */
		__atomic_store_n(after_end, -1, __ATOMIC_SEQ_CST);
		send_all(s, "hello", 5);
		shutdown(s, SHUT_WR);
		if (number)
			pause_ms(number);
		__atomic_store_n(after_end, receive_pattern(s), __ATOMIC_SEQ_CST);
	} else if (!strcmp(word, "after-end")) {
		while ((got = __atomic_load_n(after_end, __ATOMIC_SEQ_CST)) < 0)
			pause_ms(1);
		send_all(s, &got, sizeof(got));
	} else if (!strcmp(word, "late")) { /* "x" after NUMBER ms, again and again */
		do {
			pause_ms(number);
		} while (send_all(s, "x", 1) == 0);
	} else if (!strcmp(word, "peer")) {
		getpeername(s, (struct sockaddr *)&peer, &size);
		send_all(s, &peer.sin_port, sizeof(peer.sin_port));
	} else if (!strcmp(word, "cpus")) {
		number = sysconf(_SC_NPROCESSORS_ONLN);
		send_all(s, &number, sizeof(number));
	} else if (!strcmp(word, "busy")) { /* computes until the end */
		while (recv(s, line, 1, MSG_DONTWAIT) < 0)
			for (volatile int i = 0; i < 1000000; i++)
				;
	} else if (!strcmp(word, "typed")) {
		echo_until_typed(s);
	} else if (!strcmp(word, "stop")) {
		(void)!write(stop, "x", 1);
	} else if (!strcmp(word, "exec")) { /* as inetd does */
		dup2(s, STDIN_FILENO);
		dup2(s, STDOUT_FILENO);
		execlp(self, self, "echo", NULL);
	}
}

static void serve_datagrams(int s)
{
	char message[2048];
	struct sockaddr_in from;

	for (;;) {
		socklen_t size = sizeof(from);
		ssize_t n = recvfrom(s, message, sizeof(message), 0, (struct sockaddr *)&from, &size);

		if (n >= 0)
			sendto(s, message, n, 0, (struct sockaddr *)&from, size);
	}
}

static int serve(const char *address, int port)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
	int listener = socket(AF_INET, SOCK_STREAM, 0), datagrams = socket(AF_INET, SOCK_DGRAM, 0), on = 1, stop[2];
	struct pollfd wait_for[2] = { { .fd = listener, .events = POLLIN }, { .events = POLLIN } };
	pid_t pid, datagrams_pid;

	after_end = mmap(NULL, sizeof(*after_end), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	inet_pton(AF_INET, address, &to.sin_addr);
	setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if (after_end == MAP_FAILED || pipe(stop) < 0 || bind(listener, (struct sockaddr *)&to, sizeof(to)) < 0 ||
	    listen(listener, 128) < 0 || bind(datagrams, (struct sockaddr *)&to, sizeof(to)) < 0) {
		perror("sockets: serve");
		return 1;
	}
	wait_for[1].fd = stop[0];
	datagrams_pid = fork();
	if (datagrams_pid == 0)
		serve_datagrams(datagrams);
	printf("serving\n");
	fflush(stdout);
	while (poll(wait_for, 2, -1) < 0 || !wait_for[1].revents) {
		int s = wait_for[0].revents ? accept(listener, NULL, NULL) : -1;

		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		if (s < 0)
			continue;
		pid = fork();
		if (pid == 0) {
			close(listener);
			serve_connection(s, stop[1]);
			exit(0);
		}
		if (pid < 0)
			perror("sockets: fork");
		close(s);
	}
	kill(datagrams_pid, SIGKILL);
	while (wait(NULL) > 0)
		;
	printf("PASS\n");
	return 0;
}

/* ---- The tests ---- */

static int open_socket(void)
{
	return socket(AF_INET, SOCK_STREAM, 0);
}

/* A connection to the server, which is told @what. */
static int ask(const char *what)
{
	int s = open_socket();
	char line[64];

	snprintf(line, sizeof(line), "%s\n", what);
	if (s < 0)
		return -1;
	if (connect(s, (struct sockaddr *)&server, sizeof(server)) < 0 || send_all(s, line, strlen(line)) < 0) {
		int error = errno;

		close(s);
		errno = error;
		return -1;
	}
	return s;
}

/* Wait until there are @size bytes, and leave them there. (Linux may wait for ever for MSG_PEEK with MSG_WAITALL.) */
static int peek_all(int s, void *data, size_t size)
{
	for (int i = 0; i < 20000; i++) {
		if (recv(s, data, size, MSG_PEEK) == (ssize_t)size)
			return 0;
		pause_ms(1);
	}
	return -1;
}

static int test_echo(void)
{
	char message[1000], back[1000];
	int s = ask("echo");

	CHECK(s >= 0);
	for (size_t i = 0; i < 1000; i++) {
		size_t size = i % 100 ? i % 7 + 1 : sizeof(message);

		memset(message, i, size);
		CHECK(send_all(s, message, size) == 0);
		CHECK(receive_all(s, back, size) == (ssize_t)size && !memcmp(message, back, size));
	}
	CHECK(shutdown(s, SHUT_WR) == 0);
	CHECK(recv(s, back, 1, 0) == 0);
	CHECK(recv(s, back, 1, 0) == 0);
	close(s);
	return 0;
}

static int test_source(void)
{
	int s = ask("source 20000003");

	CHECK(s >= 0);
	CHECK(receive_pattern(s) == 20000003);
	close(s);
	return 0;
}

static int test_sink(void)
{
	int s = ask("sink");
	int64_t got = 0;

	CHECK(s >= 0);
	CHECK(send_pattern(s, 20000003) == 0);
	CHECK(shutdown(s, SHUT_WR) == 0);
	CHECK(receive_all(s, &got, sizeof(got)) == sizeof(got));
	CHECK(got == 20000003);
	close(s);
	return 0;
}

/* Both ways at once, without ever waiting in read or write. */
static int test_both_ways(void)
{
	enum { total = 8000000 };
	static unsigned char out[50000], in[50000];
	size_t sent = 0, got = 0;
	int s = ask("echo");

	CHECK(s >= 0);
	CHECK(set_blocking(s, 0) == 0);
	while (got < total) {
		int events = wait_for(s, sent < total ? POLLIN | POLLOUT : POLLIN, 20000);

		CHECK(events > 0 && !(events & (POLLERR | POLLNVAL)));
		if (events & POLLOUT) {
			size_t part = total - sent < sizeof(out) ? total - sent : sizeof(out);
			ssize_t n;

			for (size_t i = 0; i < part; i++)
				out[i] = at(sent + i);
			n = send(s, out, part, MSG_NOSIGNAL);
			CHECK(n > 0 || (n < 0 && errno == EAGAIN));
			sent += n > 0 ? n : 0;
			if (sent == total)
				CHECK(shutdown(s, SHUT_WR) == 0);
		}
		if (events & POLLIN) {
			ssize_t n = recv(s, in, sizeof(in), 0);

			CHECK(n > 0 || (n < 0 && errno == EAGAIN));
			for (ssize_t i = 0; i < n; i++)
				CHECK(in[i] == at(got + i));
			got += n > 0 ? n : 0;
		}
	}
	CHECK(wait_for(s, POLLIN, 20000) & POLLIN);
	CHECK(recv(s, in, 1, 0) == 0);
	close(s);
	return 0;
}

static int test_nonblocking_connect(void)
{
	int s = open_socket(), error = -1;
	socklen_t size = sizeof(error);
	char back[4];

	CHECK(s >= 0 && set_blocking(s, 0) == 0);
	if (connect(s, (struct sockaddr *)&server, sizeof(server)) < 0) {
		CHECK(errno == EINPROGRESS);
		CHECK(wait_for(s, POLLOUT, 20000) == POLLOUT);
		CHECK(getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0);
	}
	/* Linux says once that it is done. */
	CHECK(connect(s, (struct sockaddr *)&server, sizeof(server)) == 0 || errno == EISCONN);
	CHECK(connect(s, (struct sockaddr *)&server, sizeof(server)) < 0 && errno == EISCONN);
	CHECK(recv(s, back, 4, 0) < 0 && errno == EAGAIN);
	CHECK(send_all(s, "echo\nabcd", 9) == 0);
	CHECK(wait_for(s, POLLIN, 20000) == POLLIN);
	CHECK(set_blocking(s, 1) == 0);
	CHECK(receive_all(s, back, 4) == 4 && !memcmp(back, "abcd", 4));
	close(s);
	return 0;
}

static int test_reset(void)
{
	char c;
	int s = ask("reset"), events;

	CHECK(s >= 0);
	events = wait_for(s, POLLIN, 20000);
	CHECK(events > 0 && (events & POLLHUP));
	CHECK(recv(s, &c, 1, 0) < 0 && errno == ECONNRESET);
	CHECK(recv(s, &c, 1, 0) == 0);
	CHECK(send(s, "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE);
	close(s);

	/* One who waits in read. */
	s = ask("reset");
	CHECK(s >= 0);
	CHECK(recv(s, &c, 1, 0) < 0 && errno == ECONNRESET);
	close(s);
	return 0;
}

static int test_server_ends_first(void)
{
	char back[8];
	int64_t got = -1;
	int s = ask("half");

	CHECK(s >= 0);
	CHECK(receive_all(s, back, sizeof(back)) == 5 && !memcmp(back, "hello", 5));
#ifdef POLLRDHUP
	CHECK(wait_for(s, POLLIN | POLLOUT | POLLRDHUP, 20000) == (POLLIN | POLLOUT | POLLRDHUP));
#endif
	CHECK(send_pattern(s, 3000000) == 0);
	close(s);

	s = ask("after-end");
	CHECK(s >= 0);
	CHECK(receive_all(s, &got, sizeof(got)) == sizeof(got) && got == 3000000);
	close(s);

	/* Peer half-closes and pauses reading: nonblocking send must return EAGAIN, not spin. */
	s = ask("half 300");
	CHECK(s >= 0);
	CHECK(receive_all(s, back, sizeof(back)) == 5 && !memcmp(back, "hello", 5));
	CHECK(set_blocking(s, 0) == 0);
	{
		static unsigned char block[100000];
		uint64_t sent = 0;
		int waited = 0;

		while (sent < 30000000) {
			size_t part = 30000000 - sent < sizeof(block) ? 30000000 - sent : sizeof(block);
			ssize_t n;

			for (size_t i = 0; i < part; i++)
				block[i] = at(sent + i);
			n = send(s, block, part, MSG_DONTWAIT | MSG_NOSIGNAL);
			if (n < 0) {
				CHECK(errno == EAGAIN);
				waited++;
				CHECK(wait_for(s, POLLOUT, 20000) & POLLOUT);
			} else {
				CHECK(n > 0);
				sent += n;
			}
		}
		CHECK(waited > 0);
	}
	close(s);
	s = ask("after-end");
	CHECK(s >= 0);
	CHECK(receive_all(s, &got, sizeof(got)) == sizeof(got) && got == 30000000);
	close(s);
	return 0;
}

static int test_full_buffers(void)
{
	static unsigned char block[100000];
	uint64_t sent = 0;
	int64_t got = -1;
	int s = ask("sink 300"), waited = 0;

	CHECK(s >= 0);
	CHECK(set_blocking(s, 0) == 0);
	while (sent < 30000000) {
		ssize_t n;

		for (size_t i = 0; i < sizeof(block); i++)
			block[i] = at(sent + i);
		n = send(s, block, sizeof(block), MSG_NOSIGNAL);
		if (n < 0) {
			CHECK(errno == EAGAIN);
			waited++;
			CHECK(wait_for(s, POLLOUT, 20000) == POLLOUT);
			continue;
		}
		sent += n;
	}
	CHECK(waited);
	CHECK(set_blocking(s, 1) == 0);
	CHECK(shutdown(s, SHUT_WR) == 0);
	CHECK(receive_all(s, &got, sizeof(got)) == sizeof(got));
	CHECK((uint64_t)got == sent);
	close(s);
	return 0;
}

static int test_timeouts(void)
{
	struct timeval time = { .tv_usec = 100000 }, back = { 0 };
	socklen_t size = sizeof(back);
	double start;
	char c;
	int s = ask("echo");

	CHECK(s >= 0);
	CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof(time)) == 0);
	CHECK(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &back, &size) == 0 && back.tv_usec >= 100000);
	start = now();
	CHECK(recv(s, &c, 1, 0) < 0 && errno == EAGAIN);
	CHECK(now() - start > 0.09 && now() - start < 5);
	start = now();
	CHECK(wait_for(s, POLLIN, 100) == 0);
	CHECK(now() - start > 0.09 && now() - start < 5);
	CHECK(send_all(s, "x", 1) == 0);
	time.tv_usec = 0;
	CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof(time)) == 0);
	CHECK(recv(s, &c, 1, 0) == 1 && c == 'x');
	close(s);
	return 0;
}

static int test_flags(void)
{
	char back[16] = "";
	int unread = -1, s = ask("echo");

	CHECK(s >= 0);
	CHECK(recv(s, back, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
	CHECK(send_all(s, "abcdefgh", 8) == 0);
	CHECK(peek_all(s, back, 8) == 0 && !memcmp(back, "abcdefgh", 8));
	CHECK(ioctl(s, FIONREAD, &unread) == 0 && unread == 8);
	CHECK(recv(s, back, 3, MSG_PEEK) == 3 && !memcmp(back, "abc", 3));
	CHECK(recv(s, back, 3, 0) == 3 && !memcmp(back, "abc", 3));
	CHECK(recv(s, back, 5, MSG_WAITALL) == 5 && !memcmp(back, "defgh", 5));
	CHECK(ioctl(s, FIONREAD, &unread) == 0 && unread == 0);
	/* In two parts, for one who waits for all of it. */
	CHECK(send_all(s, "12", 2) == 0);
	if (fork() == 0) {
		pause_ms(50);
		_exit(send_all(s, "34", 2) != 0);
	}
	CHECK(recv(s, back, 4, MSG_WAITALL) == 4 && !memcmp(back, "1234", 4));
	CHECK(wait(&unread) > 0 && unread == 0);
	close(s);
	return 0;
}

static int test_vectors(void)
{
	char a[3], b[5], c[9];
	struct iovec out[3] = { { "abc", 3 }, { "", 0 }, { "defghi", 6 } }, in[2] = { { a, 3 }, { b, 5 } };
	struct msghdr message = { .msg_iov = out, .msg_iovlen = 3 };
	int s = ask("echo");

	CHECK(s >= 0);
	CHECK(sendmsg(s, &message, MSG_NOSIGNAL) == 9);
	CHECK(peek_all(s, c, 9) == 0);
	CHECK(readv(s, in, 2) == 8 && !memcmp(a, "abc", 3) && !memcmp(b, "defgh", 5));
	CHECK(read(s, c, 9) == 1 && c[0] == 'i');
	close(s);
	return 0;
}

/* Two processes with one connection, which is there until both are done with it. */
static int test_fork(void)
{
	char back[6];
	int status, s = ask("echo");
	pid_t pid;

	CHECK(s >= 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		int copy = dup(s);

		close(s);
		pause_ms(50);
		_exit(send_all(copy, "abc", 3) != 0);
	}
	CHECK(receive_all(s, back, 3) == 3 && !memcmp(back, "abc", 3));
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	CHECK(send_all(s, "defghi", 6) == 0);
	CHECK(receive_all(s, back, 6) == 6 && !memcmp(back, "defghi", 6));

	/* The parent lets go, and the child goes on. */
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		pause_ms(50);
		_exit(send_all(s, "abc", 3) != 0 || receive_all(s, back, 3) != 3);
	}
	close(s);
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	return 0;
}

static int test_exec(void)
{
	char back[5];
	int s = ask("exec");

	CHECK(s >= 0);
	CHECK(send_all(s, "abcde", 5) == 0);
	CHECK(receive_all(s, back, 5) == 5 && !memcmp(back, "abcde", 5));
	CHECK(shutdown(s, SHUT_WR) == 0);
	CHECK(recv(s, back, 1, 0) == 0);
	close(s);
	return 0;
}

static int test_after_the_end(void)
{
	char c;
	int s = ask("source 1");

	CHECK(s >= 0);
	CHECK(recv(s, &c, 1, 0) == 1 && recv(s, &c, 1, 0) == 0);
	/* The first is answered with a reset, and the next finds that. */
	for (int i = 0; i < 1000 && send(s, "x", 1, MSG_NOSIGNAL) == 1; i++)
		pause_ms(1);
	CHECK(send(s, "x", 1, MSG_NOSIGNAL) < 0 && (errno == EPIPE || errno == ECONNRESET));
	close(s);

	s = ask("echo");
	CHECK(s >= 0);
	CHECK(shutdown(s, SHUT_WR) == 0);
	CHECK(send(s, "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE);
	CHECK(shutdown(s, SHUT_RDWR) == 0 || errno == ENOTCONN);
	close(s);
	return 0;
}

static int test_names(void)
{
	struct sockaddr_in here, there;
	socklen_t size = sizeof(here);
	in_port_t port;
	int s = ask("peer");

	CHECK(s >= 0);
	CHECK(getsockname(s, (struct sockaddr *)&here, &size) == 0 && here.sin_family == AF_INET && here.sin_port);
	size = sizeof(there);
	CHECK(getpeername(s, (struct sockaddr *)&there, &size) == 0);
	CHECK(there.sin_port == server.sin_port && there.sin_addr.s_addr == server.sin_addr.s_addr);
	/* Between them may be some who have ports of their own. */
	CHECK(receive_all(s, &port, sizeof(port)) == sizeof(port) && port);
	close(s);
	return 0;
}

static int test_options(void)
{
	struct linger linger = { .l_onoff = 1, .l_linger = 5 };
	socklen_t size;
	int s = ask("echo"), value = 1, type = 0;
	char c;

	CHECK(s >= 0);
	size = sizeof(type);
	CHECK(getsockopt(s, SOL_SOCKET, SO_TYPE, &type, &size) == 0 && type == SOCK_STREAM);
	CHECK(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)) == 0);
	value = 0, size = sizeof(value);
	CHECK(getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, &size) == 0 && value);
	value = 1;
	CHECK(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &value, sizeof(value)) == 0);
	value = 0, size = sizeof(value);
	CHECK(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &value, &size) == 0 && value);
#ifdef TCP_KEEPIDLE
	value = 77;
	CHECK(setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &value, sizeof(value)) == 0);
	value = 0, size = sizeof(value);
	CHECK(getsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &value, &size) == 0 && value == 77);
#endif
	value = 100000;
	CHECK(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &value, sizeof(value)) == 0);
	CHECK(setsockopt(s, SOL_SOCKET, SO_RCVBUF, &value, sizeof(value)) == 0);
	CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
	CHECK(send_all(s, "x", 1) == 0 && recv(s, &c, 1, 0) == 1);
	close(s);
	return 0;
}

static void on_alarm(int signal)
{
	(void)signal;
}

static int test_interrupted(void)
{
	struct sigaction action = { .sa_handler = on_alarm }, old;
	struct itimerval soon = { .it_value.tv_usec = 50000 };
	int s = ask("echo");
	char c;

	CHECK(s >= 0);
	CHECK(sigaction(SIGALRM, &action, &old) == 0);
	CHECK(setitimer(ITIMER_REAL, &soon, NULL) == 0);
	CHECK(recv(s, &c, 1, 0) < 0 && errno == EINTR);
	/* One that starts again: the answer comes after the signal. */
	action.sa_flags = SA_RESTART;
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	close(s);
	s = ask("late 150");
	CHECK(s >= 0);
	CHECK(setitimer(ITIMER_REAL, &soon, NULL) == 0);
	CHECK(recv(s, &c, 1, 0) == 1 && c == 'x');
	CHECK(sigaction(SIGALRM, &old, NULL) == 0);
	close(s);
	return 0;
}

static void *talk(void *number)
{
	char message[300], back[300];
	int s = ask("echo");

	if (s < 0)
		return "connect";
	for (int i = 0; i < 50; i++) {
		memset(message, (int)(intptr_t)number + i, sizeof(message));
		if (send_all(s, message, sizeof(message)) < 0)
			return "send";
		if (receive_all(s, back, sizeof(back)) != sizeof(back) || memcmp(message, back, sizeof(back)))
			return "receive";
	}
	close(s);
	return NULL;
}

static int test_many(void)
{
	enum { count = 50 };
	pthread_t threads[count];
	void *result;

	for (intptr_t i = 0; i < count; i++)
		CHECK(pthread_create(&threads[i], NULL, talk, (void *)i) == 0);
	for (int i = 0; i < count; i++) {
		CHECK(pthread_join(threads[i], &result) == 0);
		if (result)
			return fail("connection %d: %s (errno %d)", i, (char *)result, errno);
	}
	return 0;
}

/* One after the other, so that numbers and memory have to be used again. */
static int test_again(void)
{
	char c;

	for (int i = 0; i < 300; i++) {
		int s = ask("echo");

		CHECK(s >= 0);
		CHECK(send_all(s, "x", 1) == 0 && recv(s, &c, 1, 0) == 1 && c == 'x');
		close(s);
	}
	return 0;
}

/*
 * Two servers, each a process, are asked in turns: many times one after the other, so that a guest expects the next
 * from the same one, and then not. No answer is late.
 */
static int test_turns(void)
{
	int s[2];
	char c;

	for (int i = 0; i < 2; i++)
		CHECK((s[i] = ask("echo")) >= 0);
	for (int turn = 0; turn < 60; turn++) {
		for (int i = 0; i < 100; i++) {
			CHECK(send(s[turn % 2], "x", 1, 0) == 1);
			CHECK(wait_for(s[turn % 2], POLLIN, 2000) && recv(s[turn % 2], &c, 1, 0) == 1);
		}
		pause_ms(turn % 3 * 5);
	}
	for (int i = 0; i < 2; i++)
		close(s[i]);
	return 0;
}

/* Readers of one connection in two threads, and one who closes it. */
static void *read_one(void *socket)
{
	char c;

	return (void *)(intptr_t)recv((int)(intptr_t)socket, &c, 1, 0);
}

static int test_shutdown_wakes(void)
{
	int s = ask("echo");
	pthread_t thread;
	void *result;

	CHECK(s >= 0);
	CHECK(pthread_create(&thread, NULL, read_one, (void *)(intptr_t)s) == 0);
	pause_ms(50);
	CHECK(shutdown(s, SHUT_RDWR) == 0);
	CHECK(pthread_join(thread, &result) == 0 && result == 0);
	close(s);
	return 0;
}

static int send_datagram(int s, int byte, int size)
{
	char message[1200];

	memset(message, byte, size);
	return send(s, message, size, 0) == size;
}

/* Whether the @size bytes come back that are all @byte. They may be lost, but another answer is an error: -1. */
static int comes_back(int s, int byte, int size)
{
	char message[1200], back[1300];

	memset(message, byte, size);
	if (wait_for(s, POLLIN, 500) != POLLIN)
		return 0;
	return recv(s, back, sizeof(back), 0) == size && !memcmp(message, back, size) ? 1 : -1;
}

static int test_datagrams(void)
{
	int sockets[100], answers = 0, others = 0, n;

	for (int i = 0; i < 100; i++) {
		sockets[i] = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(sockets[i] >= 0);
		CHECK(connect(sockets[i], (struct sockaddr *)&server, sizeof(server)) == 0);
	}
	for (int i = 0; i < 20; i++, answers += n) {
		CHECK(send_datagram(sockets[0], i, 1 + i * 60));
		CHECK((n = comes_back(sockets[0], i, 1 + i * 60)) >= 0);
	}
	CHECK(answers >= 19);
	/* All of them wait for an answer, which the network between has to know from each other. */
	for (int i = 0; i < 100; i++)
		CHECK(send_datagram(sockets[i], i, 100));
	for (int i = 0; i < 100; i++, others += n)
		CHECK((n = comes_back(sockets[i], i, 100)) >= 0);
	CHECK(others >= 95);
	for (int i = 0; i < 100; i++)
		close(sockets[i]);
	return 0;
}

#ifdef __linux__
static int events_of(int e, struct epoll_event *event, int ms)
{
	int n;

	while ((n = epoll_wait(e, event, 1, ms)) < 0 && errno == EINTR)
		;
	return n == 1 ? (int)event->events : n;
}

static int test_epoll(void)
{
	struct epoll_event event = { .events = EPOLLIN | EPOLLRDHUP }, got;
	int e = epoll_create1(EPOLL_CLOEXEC), s = ask("echo");
	char back[8];

	CHECK(e >= 0 && s >= 0);
	CHECK(epoll_ctl(e, EPOLL_CTL_ADD, s, &event) == 0);
	CHECK(events_of(e, &got, 50) == 0);
	CHECK(send_all(s, "abcd", 4) == 0);
	CHECK(events_of(e, &got, 20000) == EPOLLIN);
	/* It says so again as long as there is something. */
	CHECK(recv(s, back, 2, 0) == 2);
	CHECK(events_of(e, &got, 20000) == EPOLLIN);
	CHECK(recv(s, back, 2, 0) == 2);
	CHECK(events_of(e, &got, 50) == 0);

	/* Once for what comes. */
	event.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
	CHECK(epoll_ctl(e, EPOLL_CTL_MOD, s, &event) == 0);
	CHECK(events_of(e, &got, 20000) == EPOLLOUT);
	CHECK(events_of(e, &got, 50) == 0);
	for (int i = 0; i < 100; i++) {
		CHECK(send_all(s, "x", 1) == 0);
		do {
			CHECK(events_of(e, &got, 20000) & (EPOLLIN | EPOLLOUT));
		} while (!(got.events & EPOLLIN));
		CHECK(recv(s, back, sizeof(back), MSG_DONTWAIT) == 1);
		CHECK(recv(s, back, sizeof(back), MSG_DONTWAIT) < 0 && errno == EAGAIN);
	}
	CHECK(shutdown(s, SHUT_WR) == 0);
	do {
		CHECK(events_of(e, &got, 20000) > 0);
	} while (!(got.events & EPOLLHUP));
	CHECK((got.events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) == (EPOLLIN | EPOLLRDHUP | EPOLLHUP));
	close(s);
	CHECK(events_of(e, &got, 0) == 0);

	/* Once, until it is asked for again. */
	s = ask("late 20");
	event.events = EPOLLIN | EPOLLONESHOT;
	CHECK(s >= 0 && epoll_ctl(e, EPOLL_CTL_ADD, s, &event) == 0);
	CHECK(events_of(e, &got, 20000) == EPOLLIN);
	CHECK(events_of(e, &got, 100) == 0);
	CHECK(epoll_ctl(e, EPOLL_CTL_MOD, s, &event) == 0);
	CHECK(events_of(e, &got, 20000) == EPOLLIN);
	close(s);
	close(e);
	return 0;
}

static int test_splice(void)
{
	enum { size = 300000 };
	char name[] = "/tmp/sockets-XXXXXX";
	int file = mkstemp(name), s = ask("echo"), ends[2];
	unsigned char *block = malloc(size);
	off_t from = 0;
	size_t got = 0;

	CHECK(file >= 0 && s >= 0 && block && pipe(ends) == 0);
	unlink(name);
	for (int i = 0; i < size; i++)
		block[i] = at(i);
	CHECK(write(file, block, size) == size);
	fflush(stdout);
	if (fork() == 0) {
		while (from < size)
			if (sendfile(s, file, &from, size - from) <= 0)
				_exit(1);
		_exit(0);
	}
	memset(block, 0, size);
	while (got < size) {
		ssize_t n = splice(s, NULL, ends[1], NULL, 65536, 0);

		/* A kind of socket need not have it. */
		if (n < 0 && errno == EINVAL && !got) {
			CHECK(receive_all(s, block, size) == size);
			got = size;
			break;
		}
		CHECK(n > 0);
		for (ssize_t part; n > 0; n -= part, got += part)
			CHECK((part = read(ends[0], block + got, n)) > 0);
	}
	for (int i = 0; i < size; i++)
		CHECK(block[i] == at(i));
	int status;
	CHECK(wait(&status) > 0 && status == 0);
	close(ends[0]), close(ends[1]), close(file), close(s), free(block);
	return 0;
}

/* A socket whose connection is over, or was given up, can have another. */
static int test_disconnect(void)
{
	struct sockaddr none = { .sa_family = AF_UNSPEC };
	char back[3];
	int s = ask("echo");

	CHECK(s >= 0);
	CHECK(connect(s, &none, sizeof(none)) == 0);
	CHECK(send(s, "x", 1, MSG_NOSIGNAL) < 0 && (errno == ECONNRESET || errno == EPIPE));
	CHECK(connect(s, (struct sockaddr *)&server, sizeof(server)) == 0);
	CHECK(send_all(s, "echo\nabc", 8) == 0);
	CHECK(receive_all(s, back, 3) == 3 && !memcmp(back, "abc", 3));
	close(s);
	return 0;
}
#endif

static const struct test tests[] = {
	{ "echo", test_echo },
	{ "source", test_source },
	{ "sink", test_sink },
	{ "both-ways", test_both_ways },
	{ "nonblocking-connect", test_nonblocking_connect },
	{ "reset", test_reset },
	{ "server-ends-first", test_server_ends_first },
	{ "full-buffers", test_full_buffers },
	{ "timeouts", test_timeouts },
	{ "flags", test_flags },
	{ "vectors", test_vectors },
	{ "fork", test_fork },
	{ "exec", test_exec },
	{ "after-the-end", test_after_the_end },
	{ "names", test_names },
	{ "options", test_options },
	{ "interrupted", test_interrupted },
	{ "many", test_many },
	{ "again", test_again },
	{ "turns", test_turns },
	{ "shutdown-wakes", test_shutdown_wakes },
	{ "datagrams", test_datagrams },
#ifdef __linux__
	{ "epoll", test_epoll },
	{ "splice", test_splice },
	{ "disconnect", test_disconnect },
#endif
};

static int stop(void)
{
	char c;
	int s = ask("stop");

	CHECK(s >= 0);
	CHECK(recv(s, &c, 1, 0) == 0);
	close(s);
	return 0;
}

/* What is typed at the server comes here soon, first when nothing else does, then among requests. */
static int typed(void)
{
	for (int among = 0; among < 2; among++) {
		int s = ask("typed");
		double asked;
		char c;

		CHECK(s >= 0);
		for (int i = 0; i < 1000; i++)
			CHECK(send(s, "x", 1, 0) == 1 && recv(s, &c, 1, 0) == 1 && c == 'x');
		printf("type\n");
		fflush(stdout);
		asked = now();
		do {
			CHECK(!among || send(s, "x", 1, 0) == 1);
			CHECK(wait_for(s, POLLIN, 5000) && recv(s, &c, 1, 0) == 1);
			CHECK(now() - asked < 5);
		} while (among && c == 'x');
		CHECK(c == 't');
		close(s);
	}
	return 0;
}

/* A connection fails with @wanted, at once or later. */
static int refused(int wanted)
{
	int s = open_socket(), error = 0;
	socklen_t size = sizeof(error);

	CHECK(s >= 0);
	CHECK(connect(s, (struct sockaddr *)&server, sizeof(server)) < 0 && errno == wanted);
	close(s);
	s = open_socket();
	CHECK(s >= 0 && set_blocking(s, 0) == 0);
	if (connect(s, (struct sockaddr *)&server, sizeof(server)) < 0 && errno == EINPROGRESS) {
		CHECK(wait_for(s, POLLOUT, 20000) & (POLLERR | POLLHUP));
		CHECK(getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == wanted);
	} else {
		CHECK(errno == wanted);
	}
	close(s);
	return 0;
}

/* ---- Measurements ---- */

/* One byte there and back, @rounds times. */
static int round_trips(const char *what, int rounds)
{
	int s = ask("echo"), on = 1;
	double start = now();
	char c;

	CHECK(s >= 0);
	setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
	for (int i = 0; i < rounds; i++)
		CHECK(send(s, "x", 1, 0) == 1 && recv(s, &c, 1, 0) == 1);
	printf("%s: %.1f us\n", what, (now() - start) / rounds * 1e6);
	close(s);
	return 0;
}

static int bench(void)
{
	enum { rounds = 20000, pairs = 16 };
	const uint64_t bytes = 1ull << 31;
	unsigned long long cpus = 0;
	double start;
	char c;
	int s, on = 1, busy[256];

	if (round_trips("round trip", rounds))
		return 1;
	s = ask("cpus");
	CHECK(s >= 0 && receive_all(s, &cpus, sizeof(cpus)) == sizeof(cpus) && cpus && cpus <= 256);
	close(s);
	for (unsigned i = 0; i < cpus; i++)
		CHECK((busy[i] = ask("busy")) >= 0);
	pause_ms(200);
	if (round_trips("round trip, with all of the server's CPUs busy", 300))
		return 1;
	for (unsigned i = 0; i < cpus; i++)
		close(busy[i]);

	start = now();
	for (int i = 0; i < pairs; i++)
		if (fork() == 0) {
			s = ask("echo");
			setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
			for (int j = 0; j < rounds; j++)
				if (send(s, "x", 1, 0) != 1 || recv(s, &c, 1, 0) != 1)
					_exit(1);
			_exit(0);
		}
	for (int status; wait(&status) > 0;)
		CHECK(status == 0);
	printf("round trips of %d at once: %.0f per second\n", pairs, pairs * rounds / (now() - start));

	start = now();
	for (int i = 0; i < 1000; i++) {
		s = ask("source 1");
		CHECK(s >= 0 && recv(s, &c, 1, 0) == 1);
		close(s);
	}
	printf("connections: %.0f per second\n", 1000 / (now() - start));

	s = ask("bulk 2147483648");
	CHECK(s >= 0);
	start = now();
	CHECK(bulk(s, bytes, 0) == bytes);
	printf("from the server: %.0f MiB/s\n", (bytes >> 20) / (now() - start));
	close(s);

	s = ask("swallow");
	CHECK(s >= 0);
	start = now();
	CHECK(bulk(s, bytes, 1) == bytes && shutdown(s, SHUT_WR) == 0 && recv(s, &c, 1, 0) == 1);
	printf("to the server: %.0f MiB/s\n", (bytes >> 20) / (now() - start));
	close(s);
	return 0;
}

static int self_test(void)
{
	int status, failures;
	pid_t pid = fork();

	if (pid == 0)
		exit(serve("127.0.0.1", 7000));
	pause_ms(200);
	inet_pton(AF_INET, "127.0.0.1", &server.sin_addr);
	server.sin_port = htons(7000);
	failures = RUN_TESTS(tests, "", NULL) + stop();
	waitpid(pid, &status, 0);
	server.sin_port = htons(7001);
	failures += refused(ECONNREFUSED);
	if (*why)
		printf("%s\n", why);
	return failures || status;
}

int main(int argc, char **argv)
{
	const char *what = argc > 1 ? argv[1] : "";

	self = argv[0];
	if (!strcmp(what, "echo")) {
		echo(STDIN_FILENO, STDOUT_FILENO);
		return 0;
	}
	server.sin_family = AF_INET;
	if (!strcmp(what, "self"))
		return self_test();
	if (argc < 4) {
		fprintf(stderr, "usage: sockets serve|test|bench|typed|stop|refused|unreachable ADDRESS PORT, or sockets self\n");
		return 2;
	}
	if (!strcmp(what, "serve"))
		return serve(argv[2], atoi(argv[3]));
	inet_pton(AF_INET, argv[2], &server.sin_addr);
	server.sin_port = htons(atoi(argv[3]));
	if (!strcmp(what, "test"))
		return RUN_TESTS(tests, "", argc > 4 ? argv[4] : NULL);
	if (!strcmp(what, "bench") ? bench() :
	    !strcmp(what, "typed") ? typed() :
	    !strcmp(what, "stop") ? stop() :
	    refused(!strcmp(what, "unreachable") ? ENETUNREACH : ECONNREFUSED)) {
		printf("not ok %s: %s\n", what, why);
		return 1;
	}
	printf("ok %s\n", what);
	return 0;
}
