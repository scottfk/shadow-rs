# shadow-rs

A drop-in port/reimplementation, in Rust, of the setuid and setgid tools from
[shadow](https://github.com/shadow-maint/shadow), the Linux user account utilities:
`passwd`, `chsh`, `chfn`, `newgrp` (and `sg`), `gpasswd`, `newuidmap`, `newgidmap` and
`chage`. Currently just something fun for me to tinker with in Claude, and the follow-on
to [autofs-rs](https://github.com/scottfk/autofs-rs) and the ports before it.

These eight programs are the ones any local user can run with someone else's privileges
(root, or group `shadow` for `chage`), and they read and rewrite `/etc/passwd`,
`/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/subuid` and `/etc/subgid`, so they are
the part of shadow where memory safety matters most.

## Goals

- **Drop-in compatible with shadow 4.20.5** (Gentoo's `sys-apps/shadow`), as built for
  hydra: the same options; the same handling of `/etc/login.defs`, `/etc/shells`, PAM
  and the account files; the same changes to those files, made under the same locks, in
  the same way (backups, modes and owners, the `nscd` and `sssd` cache flushes); the same
  prompts, messages, syslog lines and exit statuses. Upstream quirks are reproduced on
  purpose and listed in QUIRKS.md. Improvements come later, as deliberate changes.
- **Lives alongside C shadow.** `useradd`, `usermod`, `vipw`, `pwck` and the rest stay C,
  and so does `libsubid.so`. The account files are shared with them, so the locking
  protocol (`<file>.lock` through a hard link, the `<file>-` backup, the rewrite through
  `<file>+`) has to match exactly.
- **PAM and libcrypt through FFI.** Authentication and password changes go through the
  system libpam, as in C; password hashes come from libxcrypt's `crypt_gensalt()` and
  `crypt()`, so they match C's byte for byte. These are the only C libraries the port
  links.
- **Linux only.**
- **Small and boring:** `libc` as the only outside crate dependency, no async, and
  `unsafe` confined to `sys` modules.

## Status

All six phases are done (PRs #2 to #8): the account files, `login.defs`, `--root` and
`--prefix`, all eight programs (`chage`, `passwd`, `chsh`, `chfn`, `newgrp`/`sg`,
`gpasswd`, `newuidmap` and `newgidmap`), a hostile-input pass over them, and a Gentoo
ebuild (`contrib/gentoo`, now `sys-apps/shadow-4.20.5_p9999`) that installs them over C's,
rehearsed on the test VM. `passwd` changes passwords
through PAM (on a terminal through libpam_misc's conversation, or `--stdin`) or, with
`--prefix`, directly with libcrypt and every `ENCRYPT_METHOD`. Since 2026-12-04 hydra
runs it (see [below](#how-hydra-uses-it)).

Fixed since (2026-12-04): the programs started through the Rust runtime, which ignores
SIGPIPE before `main`, so the shell `newgrp` and `sg` start ran with SIGPIPE ignored
(`yes | head -1` then printed "Broken pipe"). They now start as C does (`c_main!`), and
the test sandbox no longer passes on the test runner's ignored SIGPIPE, which had hidden
it.

Gentoo updates: the reference follows the `sys-apps/shadow` ebuild in Gentoo's tree
(recorded in `tools/GENTOO_EBUILD`), and each new one is ported on its own branch (see
the [roadmap](#roadmap)). It is now `sys-apps/shadow-4.20.5` (#23): upstream's 4.20.5
finds `--root` and `--prefix` with `getopt_long()` instead of looking for the exact
words, and drops `chage -m`, `passwd -n` and `gpasswd -g`; the port follows.

Everything matches C in about 900 differential cases: the same output, exit status,
syslog lines and account files (password hashes included: the tests fix the entropy
salts come from), the same lock, backup and rewrite steps (checked with strace), and
the same terminal session for the interactive cases, run on a pseudo-terminal against
hydra's own PAM stack and others. Porting turned up two memory-safety bugs in C shadow
(a heap use-after-free in `chage`, and a null dereference behind `passwd --prefix -S
+`); the port doesn't reproduce them ([SECURITY.md](SECURITY.md#fixed-in-the-port)).

The plan and its status live in the [roadmap](#roadmap) below, which is updated as each
step lands.

The reference is the `shadow-4.20.5` release tarball (Gentoo applies no source patches
to it), built as `sys-apps/shadow-4.20.5` builds it
([tools/build-reference.sh](tools/build-reference.sh)):

- USE="acl pam -audit -nls -selinux -skey -split-usr -su -systemd": PAM on, ACLs kept on
  home directories (for `useradd`, not in scope), no audit, SELinux, S/Key, `logind`
  or translations (so every message is the English text in the source), and no `su`
  (hydra's comes from util-linux);
- `--enable-lastlog --with-bcrypt --with-yescrypt --with-btrfs --with-nscd
  --without-tcb --without-libbsd --without-group-name-max-length`;
- installed setuid root: `passwd`, `chsh`, `chfn`, `newgrp` (`sg` is a symlink to it),
  `gpasswd`, `newuidmap`, `newgidmap`; setgid `shadow`: `chage`.

The reference build's eight programs import exactly the same symbols from libc,
libcrypt, libpam and libpam_misc as the installed ones.

### How hydra uses it

Since 2026-12-04, hydra runs shadow-rs's ebuild from localrepo (USE="acl pam";
`sys-apps/shadow-4.20.4_p9999`, then `4.20.5_p9999` from the 4.20.5 update): the eight
programs are shadow-rs's, alongside hydra's other ports, with C's `useradd` and friends
next to them. They're used every day: `passwd`, `chsh`, `chfn` and `chage` through
hydra's PAM stack (system-auth with pam_passwdqc and pam_unix), and
`newuidmap`/`newgidmap` by every user namespace that maps subordinate ids, including
this project's own test sandboxes. The C build is kept as a binary package for going
back.

## Layout

Upstream's code in scope is about 3,700 lines in `src/` for the eight programs and about
6,200 lines of `lib/` (the 65 of its files they link, plus the inline functions in its
headers). The plan is one crate with one binary per program, sharing a library that
follows upstream's `lib/`:

| Path | What |
|---|---|
| `crates/shadow/src/libshadow/` | `lib/`: `commonio.c` and the `pwio`/`shadowio`/`groupio`/`sgroupio` tables, `getdef.c` (`login.defs`), `prefix_flag.c` and `root_flag.c`, `chkname.c`, `fields.c`, `isexpired.c`, `nscd.c`, `sssd.c` and `spawn.c`, `env.c` and `fd.c`, `shadowlog.c`, and the number, string and date helpers they use; later `salt.c`, `encrypt.c`, `pam_pass.c`, `obscure.c`, `idmapping.c` and `agetpass.c` |
| `crates/shadow/src/glibc.rs` | the parts of glibc 2.44 that read and write the account files, which C shadow calls on `FILE` streams: `putpwent()`, `putspent()`, `putgrent()`, `putsgent()`, `sgetspent()`, `sgetsgent()`, and the `fget*ent()` reading of `--prefix` |
| `crates/shadow/src/bin/` | `src/`: `passwd.c`, `chsh.c`, `chfn.c`, `newgrp.c`, `gpasswd.c`, `newuidmap.c`, `newgidmap.c`, `chage.c` |
| `crates/shadow/src/sys.rs` | every call into C: glibc's `getopt_long()`, `lckpwdf()`, NSS lookups, `strtoimax()`, the time functions and syslog; later libpam and libcrypt |
| `crates/shadow/tests/` | differential tests and the harness |
| `contrib/gentoo/` | packaging |
| `tools/` | the reference build and the checks run on the test VM |

glibc is called where C calls it for what isn't the files' format: option parsing (and
its messages), NSS lookups, the `/etc/.pwd.lock` lock, and dates in the locale. What C
shadow writes and reads through `FILE` streams is ported, so the files come out byte for
byte the same.

The `pam` module will be written so util-linux's `su` can reuse it later (as a git
dependency, the way rpcbind-rs's `tirpc` crate went to nfs-utils-rs and autofs-rs).

## Testing

Two tiers, as in the earlier ports:

- **Unprivileged, on the host:** each case runs the C build and then the port in a
  private user, mount and pid namespace where the caller is mapped to root, with its own
  `/etc` (the fixtures in `crates/shadow/tests/fixtures`, with throwaway test passwords,
  or the case's own files, `pam.d` stacks included). The program is installed with the case's
  owner and mode (setuid and setgid copies work in the namespace) and run as root or,
  through a small `runas` helper, as another user. The comparison covers stdout,
  stderr, the exit status, syslog lines, the account files afterward (contents, modes,
  owners, backups and lock files), and, for runs that aren't setuid, the file
  operations on them as strace sees them. Interactive cases run on a pseudo-terminal
  driven by a script (`tests/tools/ptyrun.c`, which waits for each prompt before
  typing), and compare the whole terminal session. An `LD_PRELOAD` shim fixes the
  entropy salts are made from, so hashes compare too (setuid runs ignore it, and their
  hashes are compared as `$HASH`). Where the port fixes a C memory-safety bug, the case
  checks that C still shows it and that the port does what C meant to.
- **As root, on a test VM:** if a later phase needs it (see the open questions).

## Roadmap

1. **Groundwork and the account files (done, PR #2):** the workspace; the harness;
   `getdef.c` (every `login.defs` key, with C's messages for unknown keys); the account
   file tables and `commonio.c` (locking with `lckpwdf()` and the lock files, stale and
   live locks, backups, the rewrite, the `nscd`/`sssd` flushes), with glibc's readers
   and writers for them; `--root` and `--prefix`; all of `chage` (moved here from phase
   3, since it exercises every part of commonio); and `passwd -S`, `-Sa` and root's
   `-l`, `-u`, `-d`, `-e`, `-x`, `-w`, `-i` (moved here from phase 2: none of them
   touches a password). Found: the two C bugs in SECURITY.md, and that 4.20 empties the
   minimum-age field of every shadow entry it rewrites (QUIRKS.md).
2. **PAM, crypt and the password change (done, PR #3):** the PAM calls with libpam_misc's
   `misc_conv()` and the `--stdin` conversation (written in Rust), `readpassphrase()`
   and `agetpass()`, libcrypt through `crypt()` and `crypt_gensalt()`, `salt.c` (every
   `ENCRYPT_METHOD`, with `SHA_CRYPT_*_ROUNDS`, `BCRYPT_*_ROUNDS` and
   `YESCRYPT_COST_FACTOR`), `pw_encrypt()`, `obscure()`, and the rest of `passwd`: `-k`,
   `-q`, `-s`, and `new_password()` for `--prefix`. The programs use glibc's own
   `stdout` and `stderr`, so their buffering (and its order with what libpam writes) is
   C's. Tested on a pseudo-terminal (`tests/tools/ptyrun.c`) with hydra's PAM stack,
   pam_unix with SHA-512 and yescrypt, pam_deny and pam_echo, as root and as a user
   with `passwd` installed setuid, with the entropy for salts fixed by an `LD_PRELOAD`
   shim (`tests/tools/fakerandom.c`) so the hashes compare. pam_wrapper's modules
   turned out not to be needed: the sandbox has its own `/etc/pam.d`.
3. **`chsh` and `chfn` (done, PR #4):** `/etc/shells` through glibc's `getusershell()`
   and the shell checks, `chfn`'s fields, their validation and `CHFN_RESTRICT`, the
   prompts, and the PAM check both make (`pam_authenticate()` and `pam_acct_mgmt()` for
   the caller), tested as root and as users with the programs setuid, through hydra's
   stack on a pseudo-terminal and through permissive and denying ones.
4. **`newgrp`/`sg` and `gpasswd` (done, PR #5):** membership (supplementary groups,
   member lists, split groups sharing a gid) and group passwords from `/etc/gshadow` or
   `/etc/group`, the fork that logs the return with `SYSLOG_SG_ENAB`, the shell or
   command and its environment and `argv[0]`; `gpasswd`'s password change, members and
   administrators, `-r` and `-R`, with and without `/etc/gshadow`, its cleanup stack at
   exit, and `MAX_MEMBERS_PER_GROUP` splitting a group as it's written. Tested as root
   and as users (an administrator, a non-member, a user without a password) with the
   programs setuid, on a pseudo-terminal where a password is asked for.
5. **`newuidmap`/`newgidmap` and hostile input:** in two parts.
   - **5a (done, PR #6):** `lib/subordinateio.c` (the ranges, found by name and by uid,
     across several lines), the subid NSS module named in `nsswitch.conf` (through
     `dlopen()`, as in C), `lib/idmapping.c` (the arguments, giving up all
     capabilities but the one needed, the map written through `openat2()`), and the
     `setgroups` rule. Tested against a real process in a new user namespace
     (`tests/tools/nsholder.c`), comparing the maps the kernel then shows; the ranges
     lie inside the sandbox's own ids, so the kernel grants what the program decides.
     Settled: no VM needed for this either.
   - **5b (done, PR #7):** hostile input over all eight programs
     (`tests/diff_hostile.rs`): CRLF, empty, garbage, NUL-ridden, huge (20,000 users,
     5,000 members, 40 KB fields) and malformed account files; symlinks, directories
     and hard links where the files, their locks, `<file>.<pid>` and the backups go;
     hostile environments for the setuid runs (`LD_*`, locales with slashes, 100 KB
     variables); each standard descriptor closed; `ulimit -f` and `-n`; a full disk;
     100 KB and malformed arguments; and hostile terminal input. Fixed in the port: it
     used one descriptor more than C to read a file (so a low `ulimit -n` failed one
     step earlier), and grew its buffers differently from glibc's own `getspnam()`,
     `getpwnam()` and friends (so a long entry made C read the file more times); the
     programs now call glibc's non-reentrant functions where C does, and C's `x*`
     wrappers' loop where C uses those. Found in C: a symlink at `<file>.<pid>` is
     followed (QUIRKS.md).
6. **Packaging (done, PR #8):** `sys-apps/shadow-4.20.4_p9999` (`contrib/gentoo`, also
   in localrepo) builds `sys-apps/shadow-4.20.4` as that ebuild does and installs the
   eight Rust programs over C's (setuid root, `chage` setgid `shadow`; `sg` stays a
   link to `newgrp`), with README, QUIRKS and SECURITY under the docs. It requires
   `pam` and no `audit`, `nls`, `selinux`, `skey`, `split-usr`, `su` or `systemd`, as
   hydra's build is. Rehearsed on the test VM (`hydra-autofs-test`, snapshots
   `pre-shadow-rs` and `shadow-rs-rehearsed`) with `tools/vm-shadowcheck.sh`, which
   runs the same steps as root and as users (`passwd` through the stock PAM stack,
   `chage`, `chsh`, `chfn`, `gpasswd`, `sg`/`newgrp`, and `newuidmap`/`newgidmap`
   through `unshare --map-auto`) and dumps the account files: C 4.20.4, then
   shadow-rs, then C again from a binary package, all three identical.
7. **Gentoo updates (ongoing):** each new `sys-apps/shadow` ebuild in Gentoo's tree is
   ported on a `gentoo-<version>` branch, with the reference, `tools/GENTOO_EBUILD` and
   the ebuild in `contrib/gentoo` moved to it.
   - **4.20.5 (done, #23):** Gentoo's ebuild changed only its version. Upstream's
     `process_root_flag()` and `process_prefix_flag()` now find `--root` and `--prefix`
     with passes of `getopt_long()` over the program's own options (so attached,
     abbreviated and bundled forms count, and another option's argument doesn't),
     which also print getopt's complaints once a pass (QUIRKS.md); `chage -m`,
     `passwd -n` and `gpasswd -g` are gone. The port makes the same `getopt_long()`
     calls on one shared array, as C does on `argv`.

Open questions, to settle in the phase where they come up:

- Whether `chage`, which links the same code as the others, should share their binary
  (one multi-call binary dispatching on `argv[0]`) or stay separate. The plan is
  separate binaries, as C has, sharing the library crate.
- Whether the root tier on a VM is still needed: settled for phase 1 (no). Setuid and
  setgid programs work in the host tier's user namespace (the build directory isn't
  mounted `nosuid`, and the files' owner is mapped), so runs as other users through
  real setuid copies are tested there. PAM needed nothing more (phase 2): the
  sandbox's `/etc/pam.d` and the real modules work as root and setuid. What's left is
  whether the kernel's id maps for other users' namespaces need it: settled in phase
  5a (no; the sandbox's nested user namespaces do).

Not planned: the other shadow programs (`useradd` and the rest, `vipw`, `login`, `su`,
`newusers`, `chpasswd`, `pwck`, `grpck`, `faillog`, `lastlog`, `getsubids`) and
`libsubid.so`. None of them is setuid on hydra.

## License

BSD-3-Clause, as shadow (see [LICENSE](LICENSE), upstream's `COPYING`). The files in
scope are all BSD-3-Clause but `lib/salt.c`, which is under the Unlicense (public
domain), so its port is too.
