#!/bin/bash
# vm-shadowcheck.sh - exercise the installed shadow programs on the test VM, for the packaging rehearsal
#
# 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261216 - Comment: the C build is now 4.20.5 - Claude - scottfk
#
# Usage (as root on the VM): vm-shadowcheck.sh OUTFILE
#
# Runs the same steps whichever build of sys-apps/shadow is installed (C 4.20.5
# or shadow-rs), as root and as the test users alice and bob, and writes what
# they print, their exit statuses and the account files afterward (password
# hashes masked: pam_unix's salts are random) to OUTFILE, so two runs can be
# diffed. The account files and /etc/subuid, /etc/subgid are restored first and
# afterward.

set -u
out=$1
keep=/root/shadowcheck.orig
files="passwd shadow group gshadow subuid subgid"
if [ ! -d "$keep" ]; then
	mkdir -p "$keep"
	for f in $files; do cp -a "/etc/$f" "$keep/" 2>/dev/null; done
fi
restore() { for f in $files; do [ -e "$keep/$f" ] && cp -a "$keep/$f" "/etc/$f"; done; rm -f /etc/*.lock /etc/*-; }
restore
echo 'alice:200000:65536' >>/etc/subuid
echo 'alice:200000:65536' >>/etc/subgid

exec 3>"$out"
run() { echo "== $*" >&3; "$@" >&3 2>&1; echo "exit $?" >&3; }
as() { local u=$1; shift; echo "== ($u) $*" >&3; su "$u" -s /bin/sh -c "$*" >&3 2>&1 </dev/null; echo "exit $?" >&3; }

for p in passwd chsh chfn newgrp sg gpasswd newuidmap newgidmap chage; do
	echo "== mode $p $(stat -L -c '%A %U:%G' /usr/bin/$p)" >&3
done
run chage -l alice
run chage -M 33 -W 5 -d 2026-11-01 alice
run chage -l alice
run chage -l nosuchuser
run passwd -S alice
run passwd -l bob
run passwd -S bob
run passwd -u bob
echo 'Rehearse-pw-123!' | run passwd -s alice
run passwd -S alice
run passwd -e bob
run chsh -s /bin/sh alice
run chsh -s /no/such/shell alice
run chfn -f 'Alice Rehearsal' -r 7 -w 555 alice
run chfn -o 'too,long' -f "$(printf 'x%.0s' $(seq 1 90))" alice
run gpasswd -a bob staff
run gpasswd -d bob staff
run gpasswd -d bob staff
run gpasswd -A alice staff
run sg staff -c 'id -gn'
as alice "sg staff -c 'id -gn; id -Gn'"
as alice "newgrp staff </dev/null; echo newgrp-done"
as alice "chage -l alice"
as alice "chage -M 1 alice"
as alice "passwd -S"
as alice "passwd -S bob"
as alice "gpasswd -a bob staff"
as alice "chsh -s /bin/sh"
as alice "unshare --user --map-auto --map-root-user sh -c 'id -u; cat /proc/self/uid_map /proc/self/gid_map /proc/self/setgroups'"
as alice "unshare --user --map-current-user sh -c 'cat /proc/self/uid_map'"
as bob "unshare --user --map-auto sh -c 'cat /proc/self/uid_map'"
for f in $files; do
	echo "== /etc/$f $(stat -c '%A %U:%G' /etc/$f)" >&3
	sed -E 's/\$(1|2b|5|6|y)\$[^:]*/$HASH/' "/etc/$f" >&3
done
ls /etc/*.lock /etc/*.cio* >&3 2>&1
restore
