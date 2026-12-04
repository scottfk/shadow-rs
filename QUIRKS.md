# Upstream quirks, kept on purpose

shadow-rs reproduces shadow **4.20.4** (with libpam, libxcrypt and glibc), as Gentoo
builds it, exactly, including behavior that looks like a bug. Each item here is marked
`QUIRK` in the source, or described where the code follows C step by step. Fixing one is
a deliberate, separate change (ideally upstream as well), not something to slip into the
port.

Severity: **high** means a local user can change accounts, files or mappings they
shouldn't, or learn secrets; **medium** means it's surprising and user-visible; **low**
means it's cosmetic or hard to hit.

The last section lists where the port can't or doesn't follow C, and why.

None yet: the port starts with phase 1.
