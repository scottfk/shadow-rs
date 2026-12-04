# Contributing

Thanks for stopping by. This is a personal project, a Rust port of the setuid and setgid
tools from [shadow](https://github.com/shadow-maint/shadow) (`passwd`, `chsh`, `chfn`,
`newgrp`, `gpasswd`, `newuidmap`, `newgidmap` and `chage`), that I tinker with in my spare
time, but contributions are welcome. Here's how things work.

## What this project is

shadow-rs aims to be a **drop-in replacement** for those eight programs. Given the same
options, the same `/etc/login.defs`, PAM configuration and account files, and the same
answers at the prompts, it should print the same prompts and messages, log the same
syslog lines, make the same changes to the account files in the same way (locks, backups,
modes and owners), and exit the same way. It is not a redesign: if upstream has an odd
edge case, we copy the odd edge case and list it in QUIRKS.md.

The upstream release we track is pinned in `tools/REFERENCE_TAG`, built the way Gentoo
builds it (see the README). Behavior is checked against a build of that release, not
against the man pages or what seems sensible.

The layout follows upstream's sources (`passwd.c`, `commonio.c`, `getdef.c` and so on);
the README describes it as it grows.

## What's useful to contribute

- **Behavior differences.** If shadow-rs does something different from C shadow at the
  pinned release, that's a bug. Please send the command line, the relevant files
  (`login.defs`, the `pam.d` stack, the account file lines involved, with any real hashes
  replaced), what you typed at the prompts, and both results. A new differential test
  case is even better.
- **Quirk fixes, as separate changes.** Fixing something listed in QUIRKS.md is welcome,
  but as its own PR that says which quirk it fixes. Ideally it gets fixed upstream too.
- **Reference bumps.** Moving `tools/REFERENCE_TAG` to a newer upstream release, plus the
  fixes needed so the tests pass again.
- **Documentation.** Corrections or additions, especially install notes for other distros.

## What doesn't fit

- **"Improvements" that change behavior quietly.** New options, changed defaults and nicer
  messages belong upstream in shadow first. Once they ship in a release, we'll match them.
- **New dependencies** without a strong reason. The only outside crate is `libc`, and the
  only C libraries linked are libpam, libpam_misc and libcrypt, as in C.
- **`unsafe` outside the `sys` modules.** If you need a new syscall or library call, add a
  safe wrapper there.
- **The other shadow programs** (`useradd` and friends, `vipw`, `login`, `su`) or
  `libsubid.so`, unless one of them becomes setuid in the reference build.

## Building and testing

You need Rust 1.88 or newer (edition 2024). For the tests you also need a C compiler and
the PAM and libxcrypt headers to build upstream shadow, the PAM modules the test
stacks use (pam_unix, pam_deny, pam_permit, pam_echo, and pam_passwdqc for the default
stack), strace, unprivileged user namespaces, a subordinate id range of at least
65536 for your user in `/etc/subuid` and `/etc/subgid`, and the checkout on a file
system that isn't mounted `nosuid` (the tests install setuid and setgid copies of the
programs inside their user namespace). The `en_US.UTF-8` and `en_GB.UTF-8` locales are
used for the date formats.

```sh
make                # release build
make reference      # build the C reference at the pinned release into ../shadow
make check          # build the reference if needed and run the host tests
make clippy         # cargo clippy --all-targets -D warnings
make fmt            # cargo fmt
```

**Before sending a PR, please make sure `make check`, `make clippy` and `make fmt` are
clean.**

### Differential tests

Most testing is done by running the C reference and shadow-rs side by side on the same
input, the way the earlier ports do it:

- Each case runs in private namespaces with its own `/etc` (and PAM stack, for the
  password changes); answers to prompts come through a pseudo-terminal, and the
  entropy salts come from is fixed, so hashes compare.
- Everything they do is compared: stdout, stderr, the terminal, syslog lines, the exit
  status, the account files afterward (contents, modes, owners, backups), and the order
  of the file operations on them.

When you fix a difference or change behavior, add cases that cover it, including error
paths and malformed input. Unit tests are fine for internal helpers, but a differential
test is what shows the behavior matches.

## Code conventions

- **Port, don't paraphrase.** Each function's doc comment names the upstream function it
  ports (e.g. `` `commonio_lock_nowait()` `` or `` `update_noshadow()` ``). Keep the
  structure close enough to the C that someone can read the two side by side.
- **Bytes, not strings.** User names, GECOS fields, paths and file lines are
  `Vec<u8>`/`&[u8]`, as they are in C. Don't round-trip through `String` where non-UTF-8
  input could show up (it can: GECOS fields and passwords are whatever the user typed).
- **Secrets don't linger.** Passwords and hashes live in buffers that are zeroed when
  dropped, as C's `erase_pass()` and `freezero()` do, and are never formatted into
  messages.
- **Bounds before trust.** Every field, line and number read from a file, the terminal or
  the environment is checked against upstream's limits before anything is allocated.
- **Mark quirks.** Reproduced upstream bugs get a `QUIRK:` comment in the code and a row in
  QUIRKS.md.
- **Every `unsafe` block gets a `// SAFETY:` comment.** The lints enforce this
  (`undocumented_unsafe_blocks`, `unsafe_op_in_unsafe_fn`).
- **US-English spelling** in comments, docs and identifiers, except where a name or string
  must match upstream.
- **Script headers.** Shell scripts, C probes and the Makefile have a changelog comment at
  the top, one line per change: `YYYYMMDD - <description> - <author>`. Please add a line
  when you change one.

## How to submit changes

The repo lives at <https://github.com/scottfk/shadow-rs>.

1. Fork the repo and create a branch.
2. Make your change, with tests.
3. In the PR description, explain **what** changed and **why**. For a behavior fix,
   include the input that showed the difference.
4. If you bumped or tested against a different upstream release, PAM or libxcrypt, say
   which.

There's no CLA. Contributions are accepted under the project's license (see
[LICENSE](LICENSE)), the same as upstream shadow's.

## Issues

You can open issues for questions, not just bugs. If something about the build or the
reference setup is confusing, ask. I can't promise a fast response, but I do read them.

## Code of conduct

Be straightforward and respectful. That's the whole policy. See
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
