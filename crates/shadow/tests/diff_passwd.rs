//! passwd, differentially: status reports and the root-only changes. (Changing the
//! password itself comes with phase 2.)

mod common;
use common::{Case, check, fixture};

const USERS: &[&str] = &["root", "bin", "alice", "bob", "carol", "noshadow", "nobody", "nosuchuser"];

/// passwd as installed: setuid root.
fn suid(c: Case) -> Case {
    c.installed("0:0", "4755")
}

#[test]
fn status_each_user() {
    for u in USERS {
        check(Case::new(&format!("passwd_status_{u}"), "passwd", &["-S", u]));
        check(Case::new(&format!("passwd_status_long_{u}"), "passwd", &["--status", u]));
    }
    check(Case::new("passwd_status_self", "passwd", &["-S"]));
}

#[test]
fn status_all() {
    check(Case::new("passwd_status_all", "passwd", &["-S", "-a"]));
    check(Case::new("passwd_status_all_long", "passwd", &["--all", "--status"]));
    check(Case::new(
        "passwd_status_all_odd_lines",
        "passwd",
        &["-Sa"],
    ).etc("passwd", &[fixture("passwd"), b"# comment\n  indented:x:5:5::/:/bin/sh\n+\n-bob\n+nis:pw:::::\nbad:x:notanumber:1::/:\nshort:x:1\n\nlast:x:9:9::/:/bin/sh".to_vec()].concat()));
    check(
        Case::new("passwd_status_all_shadow_odd", "passwd", &["-Sa"]).etc(
            "shadow",
            &[fixture("shadow"), b"alice:dup:1::::::\n+\n#c\n  bob:indented:5::::::\n".to_vec()].concat(),
        ),
    );
    check(Case::new("passwd_status_all_no_shadow", "passwd", &["-Sa"]).no_etc("shadow"));
    check(Case::new("passwd_status_all_no_passwd", "passwd", &["-Sa"]).no_etc("passwd"));
}

#[test]
fn status_as_user() {
    check(suid(Case::new("passwd_user_status_self", "passwd", &["-S"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_status_own", "passwd", &["-S", "alice"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_status_other", "passwd", &["-S", "bob"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_status_all", "passwd", &["-Sa"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_lock", "passwd", &["-l", "alice"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_stdin", "passwd", &["-s"])).user(1000, 1000, &[]));
    check(suid(Case::new("passwd_user_unknown_uid", "passwd", &["-S"])).user(4242, 4242, &[]));
    check(Case::new("passwd_user_status_nosuid", "passwd", &["-S"]).user(1000, 1000, &[]));
}

#[test]
fn usage_errors() {
    let cases: &[(&str, &[&str])] = &[
        ("help", &["-h"]),
        ("bad_option", &["-z"]),
        ("two_users", &["-S", "alice", "bob"]),
        ("all_without_status", &["-a"]),
        ("all_with_user", &["-Sa", "alice"]),
        ("all_with_flag", &["-Sa", "-l"]),
        ("flag_without_user", &["-l"]),
        ("status_and_keep", &["-S", "-k", "alice"]),
        ("flag_and_status", &["-l", "-S", "alice"]),
        ("flag_and_keep", &["-u", "-k", "alice"]),
        ("bad_number", &["-x", "ten", "alice"]),
        ("negative", &["-w", "-5", "alice"]),
        ("repository_files", &["-r", "files", "-S", "alice"]),
        ("repository_nis", &["-r", "nis", "-S", "alice"]),
        ("lower_n", &["-n", "5", "alice"]),
        ("bad_name", &["-S", "al:ice"]),
        ("bad_name_dash", &["-S", "-", "--", "-alice"]),
        ("numeric_name", &["-S", "1000"]),
        ("upn", &["-S", "alice@example.com"]),
        ("bad_upn", &["-S", "alice@-example.com"]),
        ("long_name", &["-S", &"a".repeat(300)]),
        ("dollar_name", &["-S", "host$"]),
        ("missing_arg", &["-S", "-x"]),
    ];
    for (n, args) in cases {
        check(Case::new(&format!("passwd_usage_{n}"), "passwd", args));
    }
}

#[test]
fn root_changes() {
    let cases: &[(&str, &[&str])] = &[
        ("lock", &["-l", "alice"]),
        ("lock_locked", &["-l", "bob"]),
        ("unlock", &["-u", "bob"]),
        ("unlock_unlocked", &["-u", "alice"]),
        ("unlock_bang_only", &["-u", "lonely"]),
        ("unlock_bang_star", &["-u", "bin"]),
        ("delete", &["-d", "alice"]),
        ("delete_unlock", &["-d", "-u", "bob"]),
        ("delete_lock", &["-d", "-l", "alice"]),
        ("expire", &["-e", "alice"]),
        ("aging", &["-x", "30", "-w", "5", "-i", "2", "alice"]),
        ("aging_clear", &["-x", "-1", "-w", "-1", "-i", "-1", "alice"]),
        ("quiet", &["-q", "-l", "alice"]),
        ("noshadow_lock", &["-l", "noshadow"]),
        ("noshadow_aging", &["-x", "5", "noshadow"]),
        ("root_lock", &["-l", "root"]),
        ("unknown", &["-l", "nosuchuser"]),
    ];
    let shadow = [fixture("shadow"), b"lonely:!:20000::::::\n".to_vec()].concat();
    let passwd = [fixture("passwd"), b"lonely:x:1010:100::/:/bin/sh\n".to_vec()].concat();
    for (n, args) in cases {
        check(Case::new(&format!("passwd_root_{n}"), "passwd", args).etc("shadow", &shadow).etc("passwd", &passwd));
    }
    check(Case::new("passwd_root_no_shadow_file", "passwd", &["-l", "alice"]).no_etc("shadow"));
    check(Case::new("passwd_root_locked_files", "passwd", &["-l", "alice"]).setup("printf '1\\0' >/etc/shadow.lock"));
    check(Case::new("passwd_root_passwd_lock", "passwd", &["-l", "alice"]).setup("printf '1\\0' >/etc/passwd.lock"));
    check(
        Case::new("passwd_root_dup", "passwd", &["-l", "alice"])
            .etc("shadow", &[fixture("shadow"), b"alice:x:1::::::\n".to_vec()].concat()),
    );
    check(
        Case::new("passwd_root_bad_entry", "passwd", &["-x", "3", "carol"]).etc(
            "passwd",
            &fixture("passwd")
                .split(|&c| c == b'\n')
                .map(|l| {
                    if l.starts_with(b"carol:") {
                        b"carol:x:1002:1002:a\x01b:/home/carol:/bin/bash".to_vec()
                    } else {
                        l.to_vec()
                    }
                })
                .collect::<Vec<_>>()
                .join(&b'\n'),
        ),
    );
    check(suid(Case::new("passwd_root_suid", "passwd", &["-l", "alice"])));
}

#[test]
fn prefix_and_root() {
    let image = |c: Case| {
        c.setup("mkdir -p @T@/img/etc && cp /etc/passwd /etc/shadow /etc/group /etc/login.defs @T@/img/etc/")
            .setup("sed -i 's/^alice:\\([^:]*\\):[0-9]*:/alice:\\1:20999:/' @T@/img/etc/shadow")
            .dump("@T@/img/etc")
    };
    check(image(Case::new("passwd_prefix_status", "passwd", &["-P", "@T@/img", "-S", "alice"])));
    check(image(Case::new("passwd_prefix_status_all", "passwd", &["-P", "@T@/img", "-Sa"])));
    check(image(Case::new("passwd_prefix_lock", "passwd", &["-P", "@T@/img", "-l", "alice"])));
    check(image(Case::new("passwd_prefix_expire", "passwd", &["--prefix", "@T@/img", "-e", "bob"])));
    check(image(
        Case::new("passwd_prefix_aging", "passwd", &["--prefix=@T@/img", "-x", "3", "carol"])
            .env("SOURCE_DATE_EPOCH=1700000000"),
    ));
    check(image(Case::new("passwd_prefix_noshadow", "passwd", &["-P", "@T@/img", "-l", "noshadow"])));
    check(image(Case::new("passwd_prefix_unknown", "passwd", &["-P", "@T@/img", "-S", "nosuchuser"])));
    check(image(Case::new("passwd_prefix_no_files", "passwd", &["-P", "@T@/none", "-S", "alice"])));
    // 4.20.5's getopt_long() passes for --root and --prefix (see diff_chage.rs).
    let opts: &[(&str, &[&str])] = &[
        ("prefix_attached", &["-P@T@/img", "-S", "alice"]),
        ("prefix_abbrev", &["--pref=@T@/img", "-l", "alice"]),
        ("prefix_bundled", &["-SP", "@T@/img", "alice"]),
        ("prefix_as_inactive", &["-i", "-P", "@T@/img", "alice"]),
        ("prefix_missing_arg", &["-S", "alice", "-P"]),
        ("root_attached", &["-R@T@/none", "-S", "alice"]),
        ("root_abbrev", &["--roo=@T@/none", "-S", "alice"]),
        ("root_as_repository", &["-r", "-R", "-S", "alice"]),
        ("root_missing_arg", &["-S", "alice", "-R"]),
        ("lower_n_twice", &["-n", "5", "-n", "6", "alice"]),
    ];
    for (n, args) in opts {
        check(image(Case::new(&format!("passwd_{n}"), "passwd", args)));
    }
    // After image(): its setup makes @T@/img.
    check(
        image(Case::new("passwd_prefix_indented_last", "passwd", &["-P", "@T@/img", "-Sa"]))
            .setup("printf '  last:x:9:9::/:/bin/sh' >>@T@/img/etc/passwd"),
    );
    // The memmove() quirk: the repeated tail "0:" supplies the maximum age.
    check(image(Case::new("passwd_prefix_indented_shadow", "passwd", &["-P", "@T@/img", "-S", "tail"])).setup(
        "echo 'tail:x:1004:100::/:/bin/sh' >>@T@/img/etc/passwd && printf '  tail:P:5:0:' >>@T@/img/etc/shadow",
    ));
    check(image(Case::new("passwd_root_status", "passwd", &["-R", "@T@/img", "-S", "alice"])));
    check(image(Case::new("passwd_root_lock", "passwd", &["-R", "@T@/img", "-l", "alice"])));
    check(image(suid(Case::new("passwd_prefix_as_user", "passwd", &["-P", "@T@/img", "-S", "alice"])).user(
        1000,
        1000,
        &[],
    )));
    check(image(suid(Case::new("passwd_prefix_as_user_lock", "passwd", &["-P", "@T@/img", "-l", "alice"])).user(
        1000,
        1000,
        &[],
    )));
}

/// C's __pw_dup() calls strdup() on the null password glibc leaves in a `+` or `-`
/// entry, so looking one up crashes (SIGSEGV; SECURITY.md). The port reports the
/// entry as malformed, which print_status() has a branch for.
#[test]
fn nis_entry_fixed() {
    let passwd = [fixture("passwd"), b"+\n-bob\n".to_vec()].concat();
    let crashed = |c: &common::Outcome| c.status == "exit 139" && c.stdout.is_empty() && c.stderr.is_empty();
    let expect = |_: &common::Outcome, r: &common::Outcome| {
        r.status == "exit 0"
            && r.stdout.is_empty()
            && r.stderr == "passwd: malformed password data obtained for user +\n"
    };
    common::check_fixed(
        Case::new("passwd_fixed_nis_prefix", "passwd", &["-P", "@T@/img", "-S", "+"])
            .etc("passwd", &passwd)
            .setup("mkdir -p @T@/img/etc && cp /etc/passwd /etc/shadow /etc/login.defs @T@/img/etc/"),
        crashed,
        expect,
    );
    let c = Case::new("passwd_fixed_nis_nss", "passwd", &["-S", "+"]).etc("passwd", &passwd);
    let o = common::run(&c, "c", &common::reference_binary("passwd"));
    if crashed(&o) {
        common::check_fixed(c, crashed, expect);
    } else {
        check(c);
    }
}
