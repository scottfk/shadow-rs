# Security

shadow-rs reimplements eight programs that any local user can run with someone else's
privileges: `passwd`, `chsh`, `chfn`, `newgrp`, `gpasswd`, `newuidmap` and `newgidmap` are
setuid root, and `chage` is setgid `shadow`. They start with an environment, descriptors,
arguments and terminal input chosen by the caller; they read and rewrite the system's
account files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/subuid`,
`/etc/subgid`); and they handle passwords and password hashes. Security bugs here matter,
even though this is a hobby project.

## Status and supported versions

shadow-rs is pre-release (0.x). There are no maintained release branches: only the
latest `main` gets fixes.

## What counts as a security issue

These are the kinds of bugs I most want to hear about:

- **Privilege checks.** A user changing an account, group or id mapping that C wouldn't
  let them change, or getting a shell, group or mapping C wouldn't give them.
- **Account file corruption or injection.** Input (a GECOS field, a shell, a name, a group
  member list) that adds or changes a line or field it shouldn't, or a rewrite that
  leaves a file truncated, with the wrong mode or owner, or without its lock held.
- **Lock and file races.** Symlinks, hard links or replaced files that make a rewrite land
  somewhere else, or locks that two programs (C or Rust) can both believe they hold.
- **Secrets.** Passwords or hashes that end up in messages, logs, core dumps, the
  environment of a child, or memory that isn't cleared.
- **Environment and descriptors.** Anything the caller passes in (variables, closed or odd
  standard descriptors, resource limits, signals) that changes what the privileged
  program does in a way C's doesn't.
- **Memory safety.** Unsoundness in the `unsafe` code, or anything reachable from safe code
  that causes undefined behavior.
- **Divergence from upstream that weakens security.** For example, a check that C does and
  shadow-rs skips.

Upstream behavior that is reproduced on purpose will be listed in QUIRKS.md. Reports about
it are still welcome, especially if the impact is worse than described. It will be fixed
as deliberate changes.

If the same bug is also present in **upstream shadow**, please report it to the
[shadow maintainers](https://github.com/shadow-maint/shadow/security) as well. Upstream's
fix is what shadow-rs will follow.

## How to report

For anything that could be exploited, **please don't put the details in a public issue.**
Email them to me instead:

    scone-void-baggage (at) duck (dot) com

(Replace `(at)` with `@` and `(dot)` with `.`, and remove the spaces.)

If you don't get a reply, open an issue on <https://github.com/scottfk/shadow-rs/issues>
that only says you've sent a security report, without any details.

For low-risk problems, such as hardening suggestions or issues that need root already (a
malicious `login.defs` or PAM stack, for instance), a normal public issue is fine.

Useful things to include:

- The commit you tested.
- The command line, the relevant configuration and account file lines (with real hashes
  replaced), and what you typed (a script is ideal).
- What happened, and what C shadow does at the pinned release (`tools/REFERENCE_TAG`).

## What to expect

This is a spare-time project, so I can't promise a response time, but I'll acknowledge
security reports as soon as I can, fix confirmed bugs on `main`, and credit you in the
commit unless you'd rather I didn't.
