# Upstream quirks, kept on purpose

shadow-rs reproduces shadow **4.20.5** (with libpam, libxcrypt and glibc), as Gentoo
builds it, exactly, including behavior that looks like a bug. Each item here is marked
`QUIRK` in the source, or described where the code follows C step by step. Fixing one is
a deliberate, separate change (ideally upstream as well), not something to slip into the
port.

Severity: **high** means a local user can change accounts, files or mappings they
shouldn't, or learn secrets; **medium** means it's surprising and user-visible; **low**
means it's cosmetic or hard to hit.

Two C bugs the port does *not* reproduce, because reproducing them would mean reading
freed or null memory, are in [SECURITY.md](SECURITY.md#fixed-in-the-port). The last
section here lists where the port can't or doesn't follow C, and why.

## The account files (lib/commonio.c and friends)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| medium | Every shadow entry commonio reads or writes goes through `__spw_dup()`, which in 4.20 sets the minimum password age to -1. So any program that rewrites an entry (`chage`, `passwd -l`...) empties its minimum-age field, and `passwd -S` always prints `-1` for it. | `Spwd::dup` | `passwd_root_lock`, `chage_set_max` |
| medium | A file whose last line has no newline is a "Non-text file": the program can't open it at all. So is a file with a NUL byte anywhere in a line. | `CommonioDb::open` | `chage_files_passwd_no_newline`, `chage_files_shadow_nul` |
| low | The lock file `<file>.<pid>` holds the pid followed by a NUL byte, and an existing lock's pid is read up to the NUL. | `do_lock_file` | `chage_lock_*` |
| medium | The lock is made through `<file>.<pid>`, opened with `O_CREAT|O_TRUNC` and no `O_NOFOLLOW`: a symlink planted there (which takes write access to `/etc`, so root) is followed, and its target truncated and overwritten with the pid, before the lock is refused ("lock file already used (nlink: 1)"). | `commonio::do_lock_file` | `hostile_pidfile_symlink_*` |
| low | Killed in the middle of a rewrite (`SIGXFSZ` under a small `ulimit -f`, say), a program leaves its lock files, and possibly its `.cio` temporary file, behind; the next run takes over the stale locks (their pid is gone). `passwd` raises the limit first, which a user namespace's root can't do above the hard limit. | `commonio` | `hostile_fsize_*` |
| low | On a full disk, writing the pid into `<file>.<pid>` fails ("file write error: No space left on device") and so does the lock. | `commonio::do_lock_file` | `hostile_disk_full_*` |
| low | An entry whose uid or gid is 4294967295 (`(uid_t) -1`) is read, but can't be written back: rewriting it fails ("failure while writing changes"). | `Passwd::put` | `hostile_uid_minus_one_*` |
| low | `--root` and `--prefix` are found by passes of `getopt_long()` over all the options before the real one, and each pass prints getopt's complaints: an unknown option or a missing argument is reported three times by `chage` and `passwd` (a `--root` pass, a `--prefix` pass, the real one) and twice by `chsh`, `chfn` and `gpasswd`, before the usage. (4.20.4 found them by looking for the exact words, so `chage -d -R ...` took `-R` as the flag; 4.20.5 fixed that.) | `root_flag::process_root_flag`, `prefix_flag::process_prefix_flag` | `chage_usage_bad_option`, `chage_root_missing_arg`, `passwd_lower_n_twice`, `chsh_chroot_bad_option`, `gpasswd_root_bad_option` |
| low | With `--prefix`, `login.defs` is `<prefix>//etc/login.defs` (two slashes), which shows in messages and syslog. | `process_prefix_flag` | `chage_prefix_*` |

## /etc/login.defs (lib/getdef.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| low | "configuration error - cannot parse KEY value: 'VALUE'" has no newline, so whatever comes next on stderr runs into it. | `getdef::parse_error` | `passwd_prefix_yescrypt_cost_bad` |
| medium | Built with PAM, the keys PAM handles (`PASS_MIN_LEN`, `OBSCURE_CHECKS_ENAB`, `PASS_CHANGE_TRIES`, `PASS_ALWAYS_WARN`...) are known but never stored: setting them does nothing and says nothing, even for `passwd --prefix`, which doesn't use PAM (so it always allows 5 tries, and checks nothing about the new password). | `getdef::KNOWNDEF_TABLE` | `passwd_prefix_pam_keys` |
| low | Lines are read 1023 bytes at a time, so the rest of a longer line is parsed as a line of its own (and can set a key). | `getdef::def_load` | `chage_defs_long_line` |
| low | A value starts after any spaces, tabs and double quotes, and ends at the first double quote: `KEY "a b" c` is `a b`, and `KEY a"b` is `a`. | `getdef::def_load` | `chage_defs_quotes` |
| low | A `login.defs` that can't be read (a directory, for instance) makes every program exit 1 with nothing on stderr: the error only goes to syslog. | `getdef::def_load` | `chage_defs_dir` |

## glibc 2.44 (what C shadow calls for /etc/shadow, /etc/gshadow and --prefix)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| medium | Shadow file numbers are converted with `strtoul()` and then cast to `int`: a value over `INT_MAX` comes back negative, one over 4294967295 as -1, and a negative number is taken modulo 2^64 first (so `-5` is -1). | `glibc::parse_spent` | `chage_edge_int_wrap`, `chage_edge_negative` |
| low | With `--prefix`, the files are read with `fgetpwent()` and friends, which drop leading white space with a `memmove()` that doesn't move the NUL: an indented last line without a newline gets its end repeated (`"  ab"` reads as `"abab"`). | `glibc::nss_lines` | `passwd_prefix_indented_last` |

## chage (src/chage.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| low | The interactive prompts read 199 bytes at a time: the rest of a longer answer is the answer to the next prompt. | `fields::change_field` | `chage_interactive_long_line` |

## passwd (src/passwd.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| low | `passwd -S` prints `-1` for the minimum age whatever the entry has (see above). | `passwd::print_status` | `passwd_status_*` |
| medium | `passwd -s` (the new password from stdin) exits 0 even when PAM refused the change; only the message on stderr says so. | `passwd::main` | `passwd_stdin_deny` |
| medium | `passwd --prefix` run by anyone but root reads the new password and then fails: `--prefix` gave up the setuid privileges, and the `setuid(0)` before the update can't work ("Cannot change ID to root."). | `passwd::main` | `passwd_prefix_user`, `passwd_prefix_user_nopass` |
| low | The password prompts (`readpassphrase()`) return an empty password at end of file, so ^D at both prompts of `passwd --prefix` sets an empty password. | `sys::readpassphrase` | `passwd_prefix_eof` |
| low | `ENCRYPT_METHOD` is case-sensitive: `sha256` is invalid and gives SHA512, with a message. | `salt::crypt_make_salt` | `passwd_prefix_lowercase` |

## chsh and chfn (src/chsh.c, src/chfn.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| low | Without `/etc/shells`, the shells glibc's `getusershell()` falls back on (`/bin/sh`, `/bin/csh`) are the listed ones, whether they exist or not. | `chsh::shell_is_listed` | `chsh_shells_missing` |
| low | `-R`/`--root` chroots before PAM starts, so the PAM modules (and `/etc/pam.d`) have to be in the new root too; otherwise it's "PAM: Critical error - immediate abort". | `chsh::main`, `chfn::main` | `chsh_chroot` |
| low | The new GECOS field has to fit in 79 bytes ("fields too long"), though `-o` alone may be 80. | `chfn::seprintf` | `chfn_root_exactly_79`, `chfn_root_exactly_80`, `chfn_root_other_80` |
| low | Non-ASCII bytes are allowed, with a warning, in the full name, the room and the other field, but not in the phone numbers, and not in a shell. | `chfn::check_fields`, `chsh::main` | `chfn_root_non_ascii_*`, `chsh_root_non_ascii` |

## newgrp, sg and gpasswd (src/newgrp.c, src/gpasswd.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| medium | `newgrp` and `sg` don't clean the environment, as the other programs do: everything (`LD_*`, `PATH`, `SHELL`...) passes to the new shell or command, and `$SHELL` picks the shell (unless `-` is given). | `newgrp::main` | `newgrp_root_env_shell`, `sg_root_env` |
| medium | A user without a password is asked for the group's password even when listed as a member (unless the group is already one of their supplementary groups). | `newgrp::check_perms` | `sg_user_empty_password` |
| low | A group whose password is `!` or `*` (or anything libcrypt can't use as a salt) fails with "failed to crypt password with previous salt: Invalid argument" rather than "Invalid password." | `newgrp::check_perms` | `sg_user_locked_group` |
| low | `newgrp` ignores everything after the group, and `sg` everything after the command; `sg group cmd` works as `sg group -c cmd`. | `newgrp::main` | `newgrp_root_extra_args`, `sg_root_no_c` |
| low | `gpasswd -M` and `-A` report every unknown user, an empty name (from `,,`) included, before giving up. | `gpasswd::is_valid_user_list` | `gpasswd_root_members_bad` |
| low | Interrupted at the password prompts, `gpasswd` exits with the signal number as its status (2 for ^C). | `gpasswd::catch_signals` | `gpasswd_root_password_interrupt` |

## newuidmap and newgidmap (src/newuidmap.c, src/newgidmap.c, lib/subordinateio.c)

| Severity | Quirk | Where | Test |
|---|---|---|---|
| medium | Neither cleans the environment or checks the standard descriptors, as the other setuid programs do. | `newuidmap::main`, `newgidmap::main` | (phase 5b) |
| medium | `SUB_UID_COUNT 0` (or `SUB_GID_COUNT 0`) is meant to keep the file out of it, but the range check opens it anyway, and doesn't look at whether that worked: with the count at 0 the ranges in the file still count, and a missing file is no error. | `subordinateio::have_range` | `newuidmap_files_count_off`, `newuidmap_files_count_off_missing` |
| low | A subordinate line of 1024 bytes or more is ignored, even if it's valid; the numbers may have leading white space (`strtoul()`). | `SubordinateRange::parse` | `newuidmap_files_long_line`, `newuidmap_files_long_line_ok` |
| low | A range given by uid (`1000:20000:100`), or by another name of the same uid, only counts in `/etc/subuid` and `/etc/subgid` themselves (not under `--prefix`). | `subordinateio::find_range` | `newuidmap_by_uid_entry` |
| low | Separate lines that together cover a range allow it: `alice:10000:5000` and `alice:15000:100` allow 5100 ids from 10000. | `subordinateio::have_range` | `newuidmap_across_two_ranges` |

## Where the port doesn't follow C

- **Write sizes.** C writes the account files through stdio, in 4096-byte `write()`s; the
  port writes each file with one. The files and the order of the file operations
  (open, lock, link, backup, rename, unlink) are the same, which the tests check with
  strace.
- **Clearing secrets.** C clears passwords with `explicit_bzero()` before freeing
  them; the port clears its copies with volatile writes when they're dropped. Copies
  libpam and libcrypt make are theirs to clear, as in C.
