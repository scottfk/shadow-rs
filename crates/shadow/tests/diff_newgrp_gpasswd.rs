//! newgrp, sg and gpasswd, differentially.
//!
//! The extra group `proj` (gid 2000) has the password proj-pw1 in /etc/gshadow and
//! bob as its only member; `staff` (1050) has alice as administrator and alice and
//! carol as members.

mod common;
use common::{Case, check, fixture};

const PROJ_HASH: &str =
    "$6$projsaltprojsalt$CMLSiuBCzvXBB57xpCFpEtin4eQmNE4Bc/pNrLNTMt5T0tO3T3mvNNRUqgWp74dcCOfYnrXb86mEgQ8HcGyZ20";

/// The fixtures plus the `proj` group.
fn with_proj(c: Case) -> Case {
    let group = [fixture("group"), b"proj:x:2000:bob\n".to_vec()].concat();
    let gshadow = [fixture("gshadow"), format!("proj:{PROJ_HASH}::bob\n").into_bytes()].concat();
    c.etc("group", &group).etc("gshadow", &gshadow)
}

fn suid(c: Case, uid: u32, gid: u32, groups: &[u32]) -> Case {
    c.installed("0:0", "4755").user(uid, gid, groups)
}

/// The commands the new shell runs, to show its ids.
const IDS: &str = "id -u; id -g; id -G; grep ^Groups: /proc/self/status";

#[test]
fn sg_root() {
    let cases: &[(&str, &[&str])] = &[
        ("member", &["users", "-c", IDS]),
        ("no_c", &["users", IDS]),
        ("dash", &["-", "users", "-c", IDS]),
        ("dash_l", &["-l", "proj", "-c", IDS]),
        ("password_group", &["proj", "-c", IDS]),
        ("missing_group", &["nosuchgroup", "-c", IDS]),
        ("bad_name", &["a:b", "-c", IDS]),
        ("numeric", &["1050", "-c", IDS]),
        ("no_group", &[]),
        ("option_first", &["-c", IDS]),
        ("no_command", &["users"]),
        ("exit_status", &["users", "-c", "exit 7"]),
        ("killed", &["users", "-c", "kill -TERM $$"]),
        ("env", &["users", "-c", "env | sort"]),
    ];
    for (n, args) in cases {
        check(with_proj(Case::new(&format!("sg_root_{n}"), "sg", args)).stdin(b"id -g\n"));
    }
    check(
        with_proj(Case::new("sg_root_no_syslog", "sg", &["users", "-c", IDS]))
            .etc("login.defs", b"SYSLOG_SG_ENAB no\n"),
    );
}

#[test]
fn newgrp_root() {
    let cases: &[(&str, &[&str])] = &[
        ("group", &["users"]),
        ("default", &[]),
        ("dash", &["-", "staff"]),
        ("dash_only", &["-"]),
        ("option", &["-x"]),
        ("missing", &["nosuchgroup"]),
        ("extra_args", &["users", "ignored"]),
    ];
    for (n, args) in cases {
        check(with_proj(Case::new(&format!("newgrp_root_{n}"), "newgrp", args)).stdin(b"id -g; id -G; echo $0\n"));
    }
    check(
        with_proj(Case::new("newgrp_root_env_shell", "newgrp", &["users"]))
            .env("SHELL=/bin/sh")
            .env("FOO=bar")
            .stdin(b"echo $0 $FOO\n"),
    );
    check(with_proj(Case::new("newgrp_root_bad_shell", "newgrp", &["users"])).env("SHELL=/no/such/shell"));
    check(
        with_proj(Case::new("newgrp_root_script_shell", "newgrp", &["users"]))
            .setup("printf 'echo script-shell $0\\n' >@T@/shell.sh && chmod 755 @T@/shell.sh")
            .env("SHELL=@T@/shell.sh"),
    );
    let passwd = String::from_utf8(fixture("passwd"))
        .unwrap()
        .replace("root:x:0:0:root:/root:/bin/bash", "root:x:0:4242:root:/root:/bin/bash");
    check(Case::new("newgrp_root_gid_missing", "newgrp", &[]).etc("passwd", passwd.as_bytes()));
}

#[test]
fn sg_user() {
    // alice: primary 1000, supplementary users (100) and staff (1050), as at login.
    let alice = |c: Case| suid(c, 1000, 1000, &[100, 1050]);
    check(alice(with_proj(Case::new("sg_user_supplementary", "sg", &["staff", "-c", IDS]))));
    check(suid(with_proj(Case::new("sg_user_listed", "sg", &["staff", "-c", IDS])), 1000, 1000, &[]));
    check(alice(with_proj(Case::new("sg_user_primary", "sg", &["alice", "-c", IDS]))));
    let pw = |p: &str| vec!["expect Password: ".to_string(), format!("send {p}\\n")];
    let script = |p: &str| pw(p);
    let s = script("proj-pw1");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(alice(with_proj(Case::new("sg_user_group_password", "sg", &["proj", "-c", IDS]))).pty(&s));
    let s = script("wrong");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(alice(with_proj(Case::new("sg_user_group_password_wrong", "sg", &["proj", "-c", IDS]))).pty(&s));
    check(alice(with_proj(Case::new("sg_user_group_password_no_tty", "sg", &["proj", "-c", IDS]))));
    // bob's group has "!" in gshadow: no password works.
    let s = script("anything");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(alice(with_proj(Case::new("sg_user_locked_group", "sg", &["bob", "-c", IDS]))).pty(&s));
    // carol has no password; staff has one ("!"), so even a listed member is asked.
    let s = script("x");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(suid(with_proj(Case::new("sg_user_empty_password", "sg", &["staff", "-c", IDS])), 1002, 1002, &[]).pty(&s));
    // A group with no gshadow entry: its password in /etc/group.
    let group = [fixture("group"), format!("open:{PROJ_HASH}:2001:\n").into_bytes()].concat();
    let s = script("proj-pw1");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(alice(Case::new("sg_user_group_file_password", "sg", &["open", "-c", IDS])).etc("group", &group).pty(&s));
    // Split groups: another entry with the same gid lists alice.
    let group = [fixture("group"), b"proj:x:2000:bob\nproj2:x:2000:alice\n".to_vec()].concat();
    check(suid(Case::new("sg_user_split_group", "sg", &["proj", "-c", IDS]), 1000, 1000, &[]).etc("group", &group));
    check(suid(with_proj(Case::new("sg_user_unknown_uid", "sg", &["users", "-c", IDS])), 4242, 4242, &[]));
}

/// The signal dispositions and the descriptors the shell or command starts with are
/// the ones the program inherited: nothing ignored by default, SIGPIPE ignored only if
/// the caller ignored it.
#[test]
fn sg_newgrp_inherited_state() {
    const SIGS: &str = "grep -E '^Sig(Ign|Blk):' /proc/self/status; ls /proc/self/fd";
    let alice = |c: Case| suid(c, 1000, 1000, &[100, 1050]);
    check(with_proj(Case::new("sg_signals_root", "sg", &["users", "-c", SIGS])));
    check(alice(with_proj(Case::new("sg_signals_user", "sg", &["staff", "-c", SIGS]))));
    check(alice(with_proj(Case::new("sg_signals_pipe_ignored", "sg", &["staff", "-c", SIGS]))).pre("trap '' PIPE"));
    check(with_proj(Case::new("sg_signals_closed_stdin", "sg", &["users", "-c", SIGS])).closed(0));
    check(alice(with_proj(Case::new("newgrp_signals_user", "newgrp", &["staff"]))).stdin(SIGS.as_bytes()));
}

#[test]
fn newgrp_user() {
    let alice = |c: Case| suid(c, 1000, 1000, &[100, 1050]);
    check(alice(with_proj(Case::new("newgrp_user_staff", "newgrp", &["staff"]))).stdin(b"id -g; id -G\n"));
    check(alice(with_proj(Case::new("newgrp_user_default", "newgrp", &[]))).stdin(b"id -g; id -G\n"));
    check(alice(with_proj(Case::new("newgrp_user_login", "newgrp", &["-", "users"]))).stdin(b"pwd; id -g\n"));
    check(alice(with_proj(Case::new("newgrp_user_proj", "newgrp", &["proj"]))).pty(&[
        "expect Password: ",
        "send proj-pw1\\n",
        "expect $ ",
        "send id -g; exit\\n",
        "expect exit",
    ]));
}

#[test]
fn gpasswd_root() {
    let cases: &[(&str, &[&str])] = &[
        ("add", &["-a", "dave", "staff"]),
        ("add_existing", &["-a", "alice", "staff"]),
        ("add_missing_user", &["-a", "nosuchuser", "staff"]),
        ("delete", &["-d", "carol", "staff"]),
        ("delete_not_member", &["-d", "dave", "staff"]),
        ("delete_group_only", &["-d", "bob", "users"]),
        ("remove_password", &["-r", "proj"]),
        ("restrict", &["-R", "proj"]),
        ("members", &["-M", "dave,carol", "staff"]),
        ("members_empty", &["-M", "", "staff"]),
        ("members_bad", &["-M", "dave,nosuchuser,,x", "staff"]),
        ("admins", &["-A", "dave", "proj"]),
        ("admins_members", &["-A", "alice", "-M", "bob,dave", "proj"]),
        ("admins_bad", &["-A", "nobody2", "proj"]),
        ("two_actions", &["-a", "dave", "-d", "bob", "proj"]),
        ("no_group", &["-a", "dave"]),
        ("two_groups", &["-r", "proj", "staff"]),
        ("missing_group", &["-r", "nosuchgroup"]),
        ("help", &["-h"]),
        // -g was a no-op until 4.20.5, which dropped it.
        ("g_noop", &["-g", "-r", "proj"]),
        // --root (-Q) found by a getopt_long() pass from 4.20.5 (see diff_chage.rs).
        ("chroot_missing", &["-Q", "@T@/nowhere", "-r", "proj"]),
        ("chroot_attached", &["-Q@T@/nowhere", "-r", "proj"]),
        ("chroot_abbrev", &["--ro=@T@/nowhere", "-r", "proj"]),
        ("chroot_bundled", &["-rQ", "@T@/nowhere", "proj"]),
        ("chroot_as_member", &["-a", "-Q", "proj"]),
        ("chroot_missing_arg", &["-r", "proj", "-Q"]),
        ("chroot_twice", &["-Q", "@T@/a", "--root=@T@/b", "proj"]),
        ("bad_option", &["-z", "proj"]),
        ("no_gshadow_entry", &["-a", "dave", "nogroup"]),
        ("password_no_tty", &["proj"]),
    ];
    for (n, args) in cases {
        check(with_proj(Case::new(&format!("gpasswd_root_{n}"), "gpasswd", args)));
    }
    check(with_proj(Case::new("gpasswd_root_no_gshadow_file", "gpasswd", &["-a", "dave", "staff"])).no_etc("gshadow"));
    check(
        with_proj(Case::new("gpasswd_root_admins_no_gshadow", "gpasswd", &["-A", "dave", "staff"])).no_etc("gshadow"),
    );
    check(with_proj(Case::new("gpasswd_root_restrict_no_gshadow", "gpasswd", &["-R", "staff"])).no_etc("gshadow"));
    check(
        with_proj(Case::new("gpasswd_root_locked", "gpasswd", &["-a", "dave", "staff"]))
            .setup("printf '1\\0' >/etc/gshadow.lock"),
    );
    check(
        with_proj(Case::new("gpasswd_root_max_members", "gpasswd", &["-a", "dave", "staff"]))
            .etc("login.defs", b"MAX_MEMBERS_PER_GROUP 1\n"),
    );
    let twice = |a: &str, b: &str| {
        vec![
            "expect New Password: ".to_string(),
            format!("send {a}\\n"),
            "expect Re-enter new password: ".to_string(),
            format!("send {b}\\n"),
        ]
    };
    for (n, method) in
        [("default", ""), ("sha256", "ENCRYPT_METHOD SHA256\n"), ("yescrypt", "ENCRYPT_METHOD YESCRYPT\n")]
    {
        let s = twice("Group-pw-123", "Group-pw-123");
        let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
        let mut c = with_proj(Case::new(&format!("gpasswd_root_password_{n}"), "gpasswd", &["staff"])).pty(&s);
        if !method.is_empty() {
            c = c.etc("login.defs", &[fixture("login.defs"), method.as_bytes().to_vec()].concat());
        }
        check(c);
    }
    let s: Vec<String> = (0..3).flat_map(|i| twice("a", &format!("b{i}"))).collect();
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(with_proj(Case::new("gpasswd_root_password_mismatch", "gpasswd", &["staff"])).pty(&s));
    let s = twice("x", "x");
    let s: Vec<&str> = s.iter().map(|x| x.as_str()).collect();
    check(with_proj(Case::new("gpasswd_root_password_no_gshadow", "gpasswd", &["staff"])).no_etc("gshadow").pty(&s));
    check(
        with_proj(Case::new("gpasswd_root_password_interrupt", "gpasswd", &["staff"]))
            .pty(&["expect New Password: ", "signal INT"]),
    );
}

#[test]
fn gpasswd_user() {
    // alice administers staff.
    let alice = |c: Case| suid(c, 1000, 1000, &[100, 1050]).mask_hashes();
    check(alice(with_proj(Case::new("gpasswd_admin_add", "gpasswd", &["-a", "bob", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_delete", "gpasswd", &["-d", "carol", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_remove_password", "gpasswd", &["-r", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_restrict", "gpasswd", &["-R", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_members", "gpasswd", &["-M", "bob", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_admins", "gpasswd", &["-A", "bob", "staff"]))));
    check(alice(with_proj(Case::new("gpasswd_admin_password", "gpasswd", &["staff"]))).pty(&[
        "expect New Password: ",
        "send Admin-pw-9\\n",
        "expect Re-enter new password: ",
        "send Admin-pw-9\\n",
    ]));
    check(alice(with_proj(Case::new("gpasswd_not_admin", "gpasswd", &["-a", "dave", "proj"]))));
    check(
        alice(with_proj(Case::new("gpasswd_not_admin_no_gshadow", "gpasswd", &["-a", "dave", "staff"])))
            .no_etc("gshadow"),
    );
    check(suid(with_proj(Case::new("gpasswd_user_unknown_uid", "gpasswd", &["-r", "staff"])), 4242, 4242, &[]));
}
