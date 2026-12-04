/*
 * nsholder.c - a process in a new user namespace, for newuidmap/newgidmap to map
 *
 * 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Usage: nsholder DIR
 *
 * Enters a new user namespace, writes its pid to DIR/pid, and waits for SIGUSR1
 * (at most 60 s). Then it writes what the kernel shows of its namespace to DIR/maps
 * (uid_map, gid_map, setgroups) and exits.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t go;

static void on_usr1(int s)
{
	(void) s;
	go = 1;
}

static void dump(FILE *out, const char *name)
{
	char path[64], buf[4096];
	FILE *f;
	size_t n;

	snprintf(path, sizeof(path), "/proc/self/%s", name);
	fprintf(out, "== %s\n", name);
	f = fopen(path, "r");
	if (f == NULL) {
		fprintf(out, "(cannot open)\n");
		return;
	}
	n = fread(buf, 1, sizeof(buf), f);
	fwrite(buf, 1, n, out);
	fclose(f);
}

int main(int argc, char **argv)
{
	char path[4096];
	FILE *f;
	sigset_t set, old;
	int i;

	if (argc != 2)
		return 120;
	signal(SIGUSR1, on_usr1);
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, &old);
	if (unshare(CLONE_NEWUSER) != 0) {
		perror("nsholder: unshare");
		return 121;
	}
	snprintf(path, sizeof(path), "%s/pid.tmp", argv[1]);
	f = fopen(path, "w");
	if (f == NULL)
		return 122;
	fprintf(f, "%d\n", (int) getpid());
	fclose(f);
	{
		char done[4096];
		snprintf(done, sizeof(done), "%s/pid", argv[1]);
		rename(path, done);
	}
	for (i = 0; i < 600 && !go; i++) {
		struct timespec ts = { 0, 100000000 };
		sigprocmask(SIG_SETMASK, &old, NULL);
		nanosleep(&ts, NULL);
		sigprocmask(SIG_BLOCK, &set, NULL);
	}
	snprintf(path, sizeof(path), "%s/maps", argv[1]);
	f = fopen(path, "w");
	if (f == NULL)
		return 123;
	dump(f, "uid_map");
	dump(f, "gid_map");
	dump(f, "setgroups");
	fclose(f);
	return 0;
}
