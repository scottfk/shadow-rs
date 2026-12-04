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

- **Drop-in compatible with shadow 4.20.4** (Gentoo's `sys-apps/shadow`), as built for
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

Phase 1 is done (PR #2): the account files, `login.defs`, `--root` and `--prefix`, all
of `chage` (listing, the option-driven changes and the interactive prompts), and the
parts of `passwd` that don't change a password: the status reports (`-S`, `-Sa`) and
root's `-l`, `-u`, `-d`, `-e`, `-x`, `-w` and `-i`. Changing a password (through PAM, or
libcrypt with `--prefix`) comes with phase 2; until then `passwd` says it can't.

Everything matches C in about 220 differential cases: the same output, exit status,
syslog lines and account files, and the same lock, backup and rewrite steps on them
(checked with strace), including runs as other users with the programs installed
setuid and setgid. Porting turned up two memory-safety bugs in C shadow (a heap
use-after-free in `chage`, and a null dereference behind `passwd --prefix -S +`); the
port doesn't reproduce them ([SECURITY.md](SECURITY.md#fixed-in-the-port)).

The plan and its status live in the [roadmap](#roadmap) below, which is updated as each
step lands.

The reference is the `shadow-4.20.4` release tarball (Gentoo applies no source patches
to it), built as `sys-apps/shadow-4.20.4` builds it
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
  `/etc` (the fixtures in `crates/shadow/tests/fixtures`, or the case's own files; later
  `pam.d` stacks built from [pam_wrapper](https://cwrap.org/pam_wrapper.html)'s test
  modules, so no real passwords are involved). The program is installed with the case's
  owner and mode (setuid and setgid copies work in the namespace) and run as root or,
  through a small `runas` helper, as another user. The comparison covers stdout,
  stderr, the exit status, syslog lines, the account files afterward (contents, modes,
  owners, backups and lock files), and, for runs that aren't setuid, the file
  operations on them as strace sees them. Where the port fixes a C memory-safety bug,
  the case checks that C still shows it and that the port does what C meant to.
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
2. **PAM, crypt and the password change:** the PAM conversation (through pam_wrapper in
   tests), the libcrypt calls and `salt.c` (every `ENCRYPT_METHOD` and its rounds), and
   the rest of `passwd`: the change itself through PAM (`-k`, `-q`, `-s`) and, with
   `--prefix`, through `new_password()` and libcrypt.
3. **`chsh` and `chfn`:** `/etc/shells` and the shell checks, `chfn`'s field validation
   and `CHFN_RESTRICT`, and their PAM checks.
4. **`newgrp`/`sg` and `gpasswd`:** group membership and group passwords, `gshadow`
   administrators and members, `sg`'s command handling, and the shell `newgrp` starts.
5. **`newuidmap`/`newgidmap` and hostile input:** the subordinate id ranges, the map
   writes, the `setgroups` rule; then hostile input over all eight programs (long and
   malformed fields, colons and newlines where they don't belong, huge files, lock
   races, signals in the middle of a rewrite, a full disk, symlinked account files,
   closed standard descriptors, hostile environments).
6. **Packaging:** a Gentoo ebuild that installs the eight Rust programs over C's and
   leaves the rest of shadow as C builds it, a rehearsal on the test VM, then hydra.

Open questions, to settle in the phase where they come up:

- Whether `chage`, which links the same code as the others, should share their binary
  (one multi-call binary dispatching on `argv[0]`) or stay separate. The plan is
  separate binaries, as C has, sharing the library crate.
- Whether the root tier on a VM is still needed: settled for phase 1 (no). Setuid and
  setgid programs work in the host tier's user namespace (the build directory isn't
  mounted `nosuid`, and the files' owner is mapped), so runs as other users through
  real setuid copies are tested there. What needs real root (PAM's own stacks, the
  kernel's id maps for other users' namespaces) is settled in phases 2 and 5.

Not planned: the other shadow programs (`useradd` and the rest, `vipw`, `login`, `su`,
`newusers`, `chpasswd`, `pwck`, `grpck`, `faillog`, `lastlog`, `getsubids`) and
`libsubid.so`. None of them is setuid on hydra.

## License

BSD-3-Clause, as shadow (see [LICENSE](LICENSE), upstream's `COPYING`). The files in
scope are all BSD-3-Clause but `lib/salt.c`, which is under the Unlicense (public
domain), so its port is too.
