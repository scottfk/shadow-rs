//! chsh and chfn, differentially: as root, as users with the programs installed
//! setuid (through hydra's PAM stack on a pseudo-terminal, or a permissive one), the
//! shell and field checks, CHFN_RESTRICT, and the prompts.

mod common;
use common::{Case, check, fixture};

/// A PAM stack that lets anyone through without asking.
const PERMIT: &str = "auth required pam_permit.so\naccount required pam_permit.so\n";

fn suid(c: Case, uid: u32) -> Case {
    c.installed("0:0", "4755").user(uid, uid, &[])
}

/// As dave (uid 1004), through a PAM stack that doesn't ask.
fn as_dave(c: Case, service: &str) -> Case {
    suid(c, 1004).pam(service, PERMIT)
}

#[test]
fn chsh_root() {
    let cases: &[(&str, &[&str])] = &[
        ("sh", &["-s", "/bin/sh", "alice"]),
        ("long_opt", &["--shell", "/bin/bash", "carol"]),
        ("listed_missing", &["-s", "/usr/bin/zsh", "alice"]),
        ("unlisted", &["-s", "/bin/false", "alice"]),
        ("unlisted_missing", &["-s", "/no/such/shell", "alice"]),
        ("not_executable", &["-s", "/etc/passwd", "alice"]),
        ("empty", &["-s", "", "alice"]),
        ("relative", &["-s", "bash", "alice"]),
        ("colon", &["-s", "/bin/ba:sh", "alice"]),
        ("comma", &["-s", "/bin/sh,x", "alice"]),
        ("equals", &["-s", "/bin/sh=x", "alice"]),
        ("non_ascii", &["-s", "/bin/sh\u{e9}", "alice"]),
        ("control", &["-s", "/bin/s\th", "alice"]),
        ("long", &["-s", &format!("/{}", "x".repeat(9000)), "alice"]),
        ("self", &["-s", "/bin/sh"]),
        ("nosuchuser", &["-s", "/bin/sh", "nosuchuser"]),
        ("bad_name", &["-s", "/bin/sh", "a:b"]),
        ("two_users", &["-s", "/bin/sh", "alice", "bob"]),
        ("help", &["-h"]),
        ("bad_option", &["-x"]),
        ("noshadow", &["-s", "/bin/sh", "noshadow"]),
    ];
    for (n, args) in cases {
        check(Case::new(&format!("chsh_root_{n}"), "chsh", args));
    }
}

#[test]
fn chsh_interactive() {
    let cases: &[(&str, &[u8])] = &[
        ("keep", b"\n"),
        ("new", b"/bin/sh\n"),
        ("trim", b"   /bin/sh  \n"),
        ("blank", b"   \n"),
        ("eof", b""),
        ("long", &[b'/'; 300]),
        ("bad", b"/bin/false\n"),
    ];
    for (n, input) in cases {
        check(Case::new(&format!("chsh_interactive_{n}"), "chsh", &["alice"]).stdin(input));
    }
}

#[test]
fn chsh_shells_file() {
    check(Case::new("chsh_shells_missing", "chsh", &["-s", "/bin/csh", "alice"]).no_etc("shells"));
    check(
        Case::new("chsh_shells_odd", "chsh", &["-s", "/bin/sh", "alice"])
            .etc("shells", b"# comment\n  /bin/sh  \n\n/bin/bash # trailing\nnot-absolute\n"),
    );
    check(as_dave(Case::new("chsh_shells_missing_user", "chsh", &["-s", "/bin/sh"]), "chsh").no_etc("shells"));
    check(
        as_dave(Case::new("chsh_shells_odd_user", "chsh", &["-s", "/bin/sh"]), "chsh")
            .etc("shells", b"  /bin/sh  \n/bin/bash\n"),
    );
}

#[test]
fn chsh_user() {
    check(as_dave(Case::new("chsh_user_sh", "chsh", &["-s", "/bin/sh"]), "chsh"));
    check(as_dave(Case::new("chsh_user_named", "chsh", &["-s", "/bin/sh", "dave"]), "chsh"));
    check(as_dave(Case::new("chsh_user_unlisted", "chsh", &["-s", "/bin/false"]), "chsh"));
    check(as_dave(Case::new("chsh_user_missing_shell", "chsh", &["-s", "/usr/bin/zsh"]), "chsh"));
    check(as_dave(Case::new("chsh_user_empty", "chsh", &["-s", ""]), "chsh"));
    check(as_dave(Case::new("chsh_user_other", "chsh", &["-s", "/bin/sh", "alice"]), "chsh"));
    check(as_dave(Case::new("chsh_user_interactive", "chsh", &[]), "chsh").stdin(b"/bin/sh\n"));
    // dave's own shell isn't in /etc/shells: restricted.
    let passwd = String::from_utf8(fixture("passwd")).unwrap().replace("/home/dave:/bin/bash", "/home/dave:/bin/rbash");
    check(
        as_dave(Case::new("chsh_user_restricted", "chsh", &["-s", "/bin/sh"]), "chsh").etc("passwd", passwd.as_bytes()),
    );
    check(suid(Case::new("chsh_user_unknown_uid", "chsh", &["-s", "/bin/sh"]), 4242).pam("chsh", PERMIT));
    check(
        suid(Case::new("chsh_user_pam_deny", "chsh", &["-s", "/bin/sh"]), 1004)
            .pam("chsh", "auth requisite pam_deny.so\n"),
    );
    check(
        suid(Case::new("chsh_user_pam_account_deny", "chsh", &["-s", "/bin/sh"]), 1004)
            .pam("chsh", "auth required pam_permit.so\naccount requisite pam_deny.so\n"),
    );
    // hydra's own stack (pam_rootok, then system-auth): dave types his password.
    let pw = |p: &str| vec!["expect Password: ".to_string(), format!("send {p}\\n")];
    let s = pw("dave-pw1");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(suid(Case::new("chsh_user_hydra", "chsh", &["-s", "/bin/sh"]), 1004).pty(&s).mask_hashes());
    let s = pw("wrong");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(suid(Case::new("chsh_user_hydra_wrong", "chsh", &["-s", "/bin/sh"]), 1004).pty(&s).mask_hashes());
    // An expired account fails pam_acct_mgmt().
    check(
        suid(Case::new("chsh_user_expired", "chsh", &["-s", "/bin/sh"]), 1000)
            .pty(&["expect Password: ", "send alice-pw1\\n"]),
    );
}

#[test]
fn chsh_root_dir() {
    let image = |c: Case| {
        c.setup("mkdir -p @T@/img/etc @T@/img/bin && cp /etc/passwd /etc/shadow /etc/group /etc/login.defs /etc/shells @T@/img/etc/")
            .setup("cp -r /etc/pam.d @T@/img/etc/ && cp /bin/bash @T@/img/bin/sh")
            .dump("@T@/img/etc")
    };
    check(image(Case::new("chsh_chroot", "chsh", &["-R", "@T@/img", "-s", "/bin/sh", "alice"])));
    check(image(Case::new("chsh_chroot_missing", "chsh", &["--root", "@T@/img", "-s", "/bin/bash", "alice"])));
    // 4.20.5's getopt_long() pass for --root (see diff_chage.rs).
    check(image(Case::new("chsh_chroot_attached", "chsh", &["-R@T@/img", "-s", "/bin/sh", "alice"])));
    check(image(Case::new("chsh_chroot_abbrev", "chsh", &["--ro=@T@/img", "-s", "/bin/sh", "alice"])));
    check(image(Case::new("chsh_chroot_as_shell", "chsh", &["-s", "-R", "alice"])));
    check(image(Case::new("chsh_chroot_missing_arg", "chsh", &["-s", "/bin/sh", "alice", "-R"])));
    check(image(Case::new("chsh_chroot_bad_option", "chsh", &["-z", "alice"])));
    check(image(Case::new("chfn_chroot_attached", "chfn", &["-R@T@/img", "-f", "A", "alice"])));
    check(image(Case::new("chfn_chroot_as_full_name", "chfn", &["-f", "-R", "alice"])));
    check(image(Case::new("chfn_chroot_bundled_arg", "chfn", &["-fR", "alice"])));
    check(image(Case::new("chfn_chroot_missing_arg", "chfn", &["alice", "-R"])));
}

#[test]
fn chfn_root() {
    let cases: &[(&str, &[&str])] = &[
        ("full", &["-f", "Alice Q. Example", "alice"]),
        ("all", &["-f", "A", "-r", "101", "-w", "555-1212", "-h", "555-3434", "-o", "extra,stuff", "alice"]),
        (
            "long_opts",
            &["--full-name=Bob B", "--room", "7", "--work-phone", "1", "--home-phone", "2", "--other", "o", "bob"],
        ),
        ("empty_gecos", &["-r", "12", "carol"]),
        ("clear", &["-f", "", "-r", "", "-w", "", "-h", "", "-o", "", "alice"]),
        ("colon", &["-f", "a:b", "alice"]),
        ("comma", &["-r", "1,2", "alice"]),
        ("equals", &["-w", "a=b", "alice"]),
        ("newline", &["-h", "a\nb", "alice"]),
        ("control", &["-f", "a\u{1}b", "alice"]),
        ("non_ascii_name", &["-f", "Zo\u{eb} Example", "alice"]),
        ("non_ascii_room", &["-r", "R\u{f6}om", "alice"]),
        ("non_ascii_phone", &["-w", "\u{2460}", "alice"]),
        ("non_ascii_other", &["-o", "\u{e9}", "alice"]),
        ("other_colon", &["-o", "a:b", "alice"]),
        ("other_80", &["-o", &"o".repeat(80), "alice"]),
        ("other_81", &["-o", &"o".repeat(81), "alice"]),
        ("too_long", &["-f", &"f".repeat(40), "-r", &"r".repeat(40), "alice"]),
        ("exactly_79", &["-f", &"f".repeat(76), "-r", "", "-w", "", "-h", "", "alice"]),
        ("exactly_80", &["-f", &"f".repeat(77), "-r", "", "-w", "", "-h", "", "alice"]),
        ("huge", &["-f", &"f".repeat(9000), "alice"]),
        ("self", &["-f", "Me"]),
        ("nosuchuser", &["-f", "x", "nosuchuser"]),
        ("help", &["-u"]),
        ("bad_option", &["-x"]),
        ("lower_h_is_phone", &["-h"]),
    ];
    for (n, args) in cases {
        check(Case::new(&format!("chfn_root_{n}"), "chfn", args));
    }
    let gecos_cases: &[(&str, &str)] = &[
        ("many_commas", "a,b,c,d,e,f,g"),
        ("trailing_comma", "a,b,c,d,"),
        ("two_fields", "Name,Room"),
        ("long", &"g".repeat(200)),
    ];
    for (n, gecos) in gecos_cases {
        let passwd = String::from_utf8(fixture("passwd")).unwrap().replace(":Alice Example,,,:", &format!(":{gecos}:"));
        check(Case::new(&format!("chfn_gecos_{n}"), "chfn", &["-w", "9", "alice"]).etc("passwd", passwd.as_bytes()));
    }
}

#[test]
fn chfn_interactive() {
    let cases: &[(&str, &[u8])] = &[
        ("keep", b"\n\n\n\n\n"),
        ("new", b"New Name\n12\n555\n666\nother\n"),
        ("bad_phone", b"\n\n5:5\n\n\n"),
        ("eof", b"Only Name\n"),
        ("too_long", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n\n\n\n"),
    ];
    for (n, input) in cases {
        check(Case::new(&format!("chfn_interactive_{n}"), "chfn", &["alice"]).stdin(input));
    }
}

#[test]
fn chfn_user() {
    for (n, restrict) in [
        ("default", None),
        ("yes", Some("yes")),
        ("no", Some("no")),
        ("f", Some("f")),
        ("empty", Some("")),
        ("unset", Some("#")),
    ] {
        let defs = match restrict {
            None => fixture("login.defs"),
            Some("#") => String::from_utf8(fixture("login.defs"))
                .unwrap()
                .replace("CHFN_RESTRICT", "#CHFN_RESTRICT")
                .into_bytes(),
            Some(r) => String::from_utf8(fixture("login.defs"))
                .unwrap()
                .replace("CHFN_RESTRICT\t\trwh", &format!("CHFN_RESTRICT\t\t{r}"))
                .into_bytes(),
        };
        check(
            as_dave(Case::new(&format!("chfn_user_{n}_full"), "chfn", &["-f", "Dave D"]), "chfn")
                .etc("login.defs", &defs),
        );
        check(
            as_dave(Case::new(&format!("chfn_user_{n}_room"), "chfn", &["-r", "9"]), "chfn").etc("login.defs", &defs),
        );
        check(
            as_dave(Case::new(&format!("chfn_user_{n}_interactive"), "chfn", &[]), "chfn")
                .etc("login.defs", &defs)
                .stdin(b"Dave New\n1\n2\n3\n"),
        );
    }
    check(as_dave(Case::new("chfn_user_other_opt", "chfn", &["-o", "x"]), "chfn"));
    check(as_dave(Case::new("chfn_user_other_user", "chfn", &["-r", "1", "alice"]), "chfn"));
    check(
        suid(Case::new("chfn_user_pam_deny", "chfn", &["-r", "1"]), 1004).pam("chfn", "auth requisite pam_deny.so\n"),
    );
    check(
        suid(Case::new("chfn_user_hydra", "chfn", &["-r", "42"]), 1004)
            .pty(&["expect Password: ", "send dave-pw1\\n"])
            .mask_hashes(),
    );
    check(
        suid(Case::new("chfn_user_hydra_wrong", "chfn", &["-r", "42"]), 1004)
            .pty(&["expect Password: ", "send nope\\n"]),
    );
}
