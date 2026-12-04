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

Just started (2026-12-04): this PR has the project docs and the reference build. The plan
and its status live in the [roadmap](#roadmap) below, which is updated as each step
lands.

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
| `crates/shadow/src/lib/` | `lib/`: `commonio.c` and the `pwio`/`shadowio`/`groupio`/`sgroupio`/`subordinateio` tables, `getdef.c` (`login.defs`), `salt.c` and `encrypt.c`, `pam_pass.c`, `obscure.c`, `chkname.c`, `fields.c`, `isexpired.c`, `nscd.c` and `sssd.c`, `prefix_flag.c` and `root_flag.c`, `idmapping.c`, `agetpass.c`, `shadowlog.c`, and the string and number helpers they use |
| `crates/shadow/src/bin/` | `src/`: `passwd.c`, `chsh.c`, `chfn.c`, `newgrp.c`, `gpasswd.c`, `newuidmap.c`, `newgidmap.c`, `chage.c` |
| `crates/shadow/src/sys/` | the FFI and syscalls: libpam, libcrypt, `setuid`-family calls, `/proc/<pid>/uid_map` |
| `crates/shadow/tests/` | differential tests and the harness |
| `contrib/gentoo/` | packaging |
| `tools/` | the reference build and the checks run on the test VM |

The `pam` module is written so util-linux's `su` can reuse it later (as a git dependency,
the way rpcbind-rs's `tirpc` crate went to nfs-utils-rs and autofs-rs).

## Testing

Two tiers, as in the earlier ports:

- **Unprivileged, on the host:** each case runs the C build and then the port in a
  private user, mount and pid namespace where the caller is mapped to root, with its own
  `/etc` (passwd, shadow, group, gshadow, subuid, subgid, `login.defs`, `shells`, and
  `pam.d` stacks built from [pam_wrapper](https://cwrap.org/pam_wrapper.html)'s test
  modules, so no real passwords are involved). Answers to prompts come through a pty.
  The comparison covers stdout, stderr, what was written to the terminal, the exit
  status, syslog lines, the account files afterward (contents, modes, owners, backups),
  and the order of the lock, link, rename and unlink calls on them. This covers almost
  everything for root callers, which is most of each program.
- **As root, on a test VM:** the programs are installed setuid (or setgid `shadow`) and run
  by unprivileged users, for what only shows across a real privilege boundary: which user
  may change what, `newgrp` with group passwords, `newuidmap`/`newgidmap` against real
  child user namespaces, and how they clean the environment and descriptors they were
  started with.

The host tier sets up its namespaces with `newuidmap` and `newgidmap`, two of the
programs being ported. They come from the installed shadow, whichever build that is, so
once hydra runs the port, the harness runs on it.

## Roadmap

1. **Groundwork and the account files:** the workspace; the harness; `getdef.c` (every
   `login.defs` key, with C's warnings for unknown keys and bad values); the account file
   tables and `commonio.c` (locking, the lock file's pid check, backups, the rewrite, the
   `nscd`/`sssd` flushes); `--root` and `--prefix`; and the read-only paths that exercise
   them (`chage -l`, `passwd -S` and `-Sa`).
2. **PAM, crypt and `passwd`:** the PAM conversation (through pam_wrapper in tests), the
   libcrypt calls and `salt.c` (every `ENCRYPT_METHOD` and its rounds), and all of
   `passwd`: `-l`/`-u`/`-d`/`-e`, `-n`/`-x`/`-w`/`-i`, `-k`, `-q`, `-r`, `-S` and `-a`, and
   the password change itself.
3. **`chsh`, `chfn` and `chage`:** `/etc/shells` and the shell checks, `chfn`'s field
   validation and `CHFN_RESTRICT`, and all of `chage` (interactive and by option).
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
- How the root tier drives the VM: the plan is the autofs-rs approach (the host builds
  both, copies the binaries and a case runner over ssh, and compares there).

Not planned: the other shadow programs (`useradd` and the rest, `vipw`, `login`, `su`,
`newusers`, `chpasswd`, `pwck`, `grpck`, `faillog`, `lastlog`, `getsubids`) and
`libsubid.so`. None of them is setuid on hydra.

## License

BSD-3-Clause, as shadow (see [LICENSE](LICENSE), upstream's `COPYING`). The files in
scope are all BSD-3-Clause but `lib/salt.c`, which is under the Unlicense (public
domain), so its port is too.
