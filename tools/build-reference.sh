#!/bin/bash
# build-reference.sh - build upstream C shadow at the pinned release, for the differential tests
#
# 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261216 - Reference is shadow-4.20.5 (sys-apps/shadow-4.20.5, same flags, no patches) - Claude - scottfk
#
# Usage: tools/build-reference.sh [DIR]
#
# DIR defaults to ../shadow (next to this checkout), which is where the tests
# will look (override with SHADOW_REFERENCE=/path/to/shadow). The sources are
# the release tarball named in tools/REFERENCE_TAG (shadow-4.20.5);
# sys-apps/shadow-4.20.5 applies no source patches. The configure flags are the
# ebuild's for hydra's
# USE="acl pam -audit -nls -selinux -skey -split-usr -su -systemd" on glibc/Linux.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../shadow}
rel=$(cat "$here/tools/REFERENCE_TAG")
distdir=${DISTDIR:-/var/cache/distfiles}
tarball=$distdir/$rel.tar.xz
url=https://github.com/shadow-maint/shadow/releases/download/${rel#shadow-}/$rel.tar.xz

if [[ ! -f $dir/configure.ac ]]; then
	if [[ ! -f $tarball ]]; then
		tarball=$(mktemp -d)/$rel.tar.xz
		curl -fsSL -o "$tarball" "$url"
	fi
	mkdir -p "$dir"
	tar -xJf "$tarball" -C "$dir" --strip-components=1
fi
cd "$dir"
if [[ ! -f config.status ]]; then
	CONFIG_SHELL=/bin/bash \
	CFLAGS="${CFLAGS:--O3 -pipe -march=native}" \
	LDFLAGS="${LDFLAGS:--Wl,-O1 -Wl,--as-needed -Wl,-z,pack-relative-relocs}" \
	/bin/bash ./configure -q --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
		--libdir=/usr/lib64 --disable-dependency-tracking --disable-silent-rules \
		--enable-lastlog --disable-static --with-btrfs \
		--without-libbsd --without-group-name-max-length --without-tcb \
		--with-bcrypt --with-yescrypt --disable-nls --disable-logind \
		--with-acl --without-audit --with-nscd --with-libpam \
		--without-selinux --without-skey --without-su
fi
make -s -j"$(nproc)" >/dev/null 2>&1 || make -s -j"$(nproc)"
echo "reference: $dir (src/{passwd,chsh,chfn,newgrp,gpasswd,newuidmap,newgidmap,chage})"
