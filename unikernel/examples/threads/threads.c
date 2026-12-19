/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define NUM_WORKERS 4
#define ITERS 5000

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready = 0;
static int go = 0;
static long counter = 0;

static void *worker(void *arg)
{
	int id = *(int *)arg;

	pthread_mutex_lock(&mu);
	ready++;
	if (ready == NUM_WORKERS)
		pthread_cond_broadcast(&cv);
	while (!go)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);

	struct timespec ts = { .tv_sec = 0, .tv_nsec = (id + 1) * 5000000L };
	nanosleep(&ts, NULL);

	for (int i = 0; i < ITERS; i++) {
		pthread_mutex_lock(&mu);
		counter++;
		pthread_mutex_unlock(&mu);
	}

	return (void *)(long)(id * 10);
}

int main(void)
{
	pthread_t tids[NUM_WORKERS];
	int ids[NUM_WORKERS];

	for (int i = 0; i < NUM_WORKERS; i++) {
		ids[i] = i;
		if (pthread_create(&tids[i], NULL, worker, &ids[i]) != 0) {
			perror("pthread_create");
			return 1;
		}
	}

	pthread_mutex_lock(&mu);
	while (ready < NUM_WORKERS)
		pthread_cond_wait(&cv, &mu);
	go = 1;
	pthread_cond_broadcast(&cv);
	pthread_mutex_unlock(&mu);

	long ret_sum = 0;
	for (int i = 0; i < NUM_WORKERS; i++) {
		void *res = NULL;
		if (pthread_join(tids[i], &res) != 0) {
			perror("pthread_join");
			return 1;
		}
		ret_sum += (long)res;
	}

	long expected = (long)NUM_WORKERS * ITERS;
	printf("threads=%d counter=%ld expected=%ld ret_sum=%ld\n",
	       NUM_WORKERS, counter, expected, ret_sum);
	return (counter == expected && ret_sum == 60) ? 0 : 1;
}
