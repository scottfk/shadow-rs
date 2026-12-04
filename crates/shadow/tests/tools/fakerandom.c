/*
 * fakerandom.c - LD_PRELOAD shim: deterministic "random" bytes, for the differential
 * tests
 *
 * 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Salts come from libxcrypt (arc4random_buf()) and shadow's csrand() (getentropy()).
 * With this shim both the C programs and the port get the same bytes in the same
 * order, so their hashes come out the same. The stream is a simple counter mixed
 * with a fixed key: test data, not randomness.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

static uint64_t state = 0x5eed5eed5eed5eedULL;

static uint8_t next_byte(void)
{
	/* splitmix64, one byte at a time. */
	uint64_t z;

	state += 0x9e3779b97f4a7c15ULL;
	z = state;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return (uint8_t) (z ^ (z >> 31));
}

static void fill(void *buf, size_t n)
{
	uint8_t *p = buf;

	while (n-- > 0)
		*p++ = next_byte();
}

void arc4random_buf(void *buf, size_t n)
{
	fill(buf, n);
}

uint32_t arc4random(void)
{
	uint32_t r;

	fill(&r, sizeof(r));
	return r;
}

uint32_t arc4random_uniform(uint32_t upper)
{
	return upper < 2 ? 0 : arc4random() % upper;
}

int getentropy(void *buf, size_t n)
{
	fill(buf, n);
	return 0;
}

ssize_t getrandom(void *buf, size_t n, unsigned int flags)
{
	(void) flags;
	fill(buf, n);
	return (ssize_t) n;
}
