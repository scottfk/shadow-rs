/*
 * ptyrun.c - run a program on a new pseudo-terminal and drive it from a script,
 * for the differential tests
 *
 * 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261204 - Kill the program 10 s after the script ends - Claude - scottfk
 * 20261214 - Exit 125 on an unknown script command or signal name, not ignore or
 *            send SIGTSTP - Claude - scottfk
 *
 * Usage: ptyrun SCRIPT TRANSCRIPT PROGRAM [ARG...]
 *
 * PROGRAM runs in a new session with the pty as its controlling terminal and its
 * stdin, stdout and stderr. Everything it writes to the terminal (echo included) is
 * copied to TRANSCRIPT. SCRIPT has one command per line:
 *
 *   expect TEXT   wait (up to 10 s) until the output since the last match has TEXT
 *   send TEXT     type TEXT; \n, \r, \t, \\ and \xHH are escapes
 *   eof           type the terminal's end-of-file character (^D)
 *   signal NAME   send INT, TERM, HUP, QUIT or TSTP to the program's process group
 *
 * Waiting for the prompt before typing matters: readpassphrase() and libpam's
 * misc_conv() flush typed-ahead input when they turn echo off. After the script, the
 * output is copied until the program exits; ptyrun exits with its status (128 +
 * signal for a signal, 124 if an expect timed out or the program was still running
 * 10 s after the script; it's killed then; 125 for a script line it doesn't know).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int master, tfd;
static char out[1 << 16];
static size_t outlen, mark;
static pid_t child;

/* Copy what the program wrote, waiting up to ms milliseconds: 2 if something was
 * copied, 1 if nothing came, 0 at EOF. */
static int pump(int ms)
{
	struct pollfd p = { .fd = master, .events = POLLIN };
	char buf[4096];
	ssize_t n;

	if (poll(&p, 1, ms) <= 0)
		return 1;
	if (!(p.revents & POLLIN))
		return 0;
	n = read(master, buf, sizeof(buf));
	if (n <= 0)
		return 0;
	if (write(tfd, buf, n) != n)
		return 0;
	if (outlen + n > sizeof(out)) {
		/* Keep the tail. */
		memmove(out, out + outlen / 2, outlen - outlen / 2);
		mark = mark > outlen / 2 ? mark - outlen / 2 : 0;
		outlen -= outlen / 2;
	}
	memcpy(out + outlen, buf, n);
	outlen += n;
	return 2;
}

static int expect(const char *text)
{
	struct timespec t0, t;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		if (memmem(out + mark, outlen - mark, text, strlen(text)) != NULL) {
			char *at = memmem(out + mark, outlen - mark, text, strlen(text));
			mark = (size_t) (at - out) + strlen(text);
			/* Let the program get to its read(). */
			usleep(20000);
			return 0;
		}
		clock_gettime(CLOCK_MONOTONIC, &t);
		if (t.tv_sec - t0.tv_sec >= 10)
			return -1;
		if (!pump(100))
			return -1;
	}
}

static size_t unescape(const char *s, char *d)
{
	size_t n = 0;

	while (*s != '\0') {
		if (*s == '\\' && s[1] != '\0') {
			s++;
			switch (*s) {
			case 'n': d[n++] = '\n'; break;
			case 'r': d[n++] = '\r'; break;
			case 't': d[n++] = '\t'; break;
			case 'x': {
				unsigned v = 0;
				sscanf(s + 1, "%2x", &v);
				d[n++] = (char) v;
				s += 2;
				break;
			}
			default: d[n++] = *s;
			}
			s++;
		} else {
			d[n++] = *s++;
		}
	}
	return n;
}

int main(int argc, char **argv)
{
	FILE *script;
	char line[8192], data[8192];
	int st, timed_out = 0, bad_script = 0;
	struct termios tio;

	if (argc < 4) {
		fprintf(stderr, "usage: ptyrun SCRIPT TRANSCRIPT PROGRAM [ARG...]\n");
		return 120;
	}
	script = fopen(argv[1], "r");
	tfd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (script == NULL || tfd == -1 || master == -1 || grantpt(master) || unlockpt(master)) {
		perror("ptyrun");
		return 121;
	}
	child = fork();
	if (child == 0) {
		int slave;

		setsid();
		slave = open(ptsname(master), O_RDWR);
		if (slave == -1)
			_exit(122);
		ioctl(slave, TIOCSCTTY, 0);
		/* Fixed settings, so both runs see the same terminal. */
		tcgetattr(slave, &tio);
		cfmakeraw(&tio);
		tio.c_iflag |= ICRNL;
		tio.c_oflag |= OPOST | ONLCR;
		tio.c_lflag |= ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL * 0;
		tcsetattr(slave, TCSANOW, &tio);
		dup2(slave, 0);
		dup2(slave, 1);
		dup2(slave, 2);
		if (slave > 2)
			close(slave);
		close(master);
		execv(argv[3], argv + 3);
		_exit(127);
	}
	while (fgets(line, sizeof(line), script) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (strncmp(line, "expect ", 7) == 0) {
			if (expect(line + 7) != 0) {
				timed_out = 1;
				break;
			}
		} else if (strncmp(line, "send ", 5) == 0) {
			size_t n = unescape(line + 5, data);
			if (write(master, data, n) != (ssize_t) n)
				break;
		} else if (strcmp(line, "eof") == 0) {
			char c = 4;
			if (write(master, &c, 1) != 1)
				break;
		} else if (strncmp(line, "signal ", 7) == 0) {
			int s = strcmp(line + 7, "INT") == 0 ? SIGINT : strcmp(line + 7, "TERM") == 0 ? SIGTERM
			      : strcmp(line + 7, "HUP") == 0 ? SIGHUP : strcmp(line + 7, "QUIT") == 0 ? SIGQUIT
			      : strcmp(line + 7, "TSTP") == 0 ? SIGTSTP : 0;
			if (s == 0) {
				bad_script = 1;
				break;
			}
			kill(-child, s);
		} else if (line[0] != '\0') {
			bad_script = 1;
			break;
		}
	}
	if (bad_script) {
		kill(-child, SIGKILL);
		waitpid(child, &st, 0);
		return 125;
	}
	if (timed_out) {
		kill(-child, SIGKILL);
		while (pump(100) == 2)
			;
		waitpid(child, &st, 0);
		return 124;
	}
	/* Copy the rest until the program has gone (EIO once the slave closes). */
	struct timespec t0, t;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		int r = pump(50);
		pid_t w = waitpid(child, &st, WNOHANG);

		if (w == child) {
			while (pump(50) == 2)
				;
			break;
		}
		if (r == 0) {
			waitpid(child, &st, 0);
			break;
		}
		clock_gettime(CLOCK_MONOTONIC, &t);
		if (t.tv_sec - t0.tv_sec >= 10) {
			kill(-child, SIGKILL);
			while (pump(100) == 2)
				;
			waitpid(child, &st, 0);
			return 124;
		}
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
