//! Hostile input over all eight programs, differentially: malformed and huge account
//! files, symlinks where locks and backups go, hostile environments and arguments,
//! closed standard descriptors, resource limits, a full disk, and hostile terminal
//! input. The port must do whatever C does, failures included.

mod common;
use common::{Case, fixture};

/// `common::check()`, except where C's chage hits its update_age() use-after-free
/// (a user whose shadow entry doesn't parse; SECURITY.md): there C fails to write
/// /etc/shadow, and the port must succeed, unless it fails the same way for another
/// reason (then the outcomes are compared as usual).
fn check(case: Case) {
    if case.prog == "chage" && case.args.iter().any(|a| a == "-M") {
        let c = common::run(&case, "c", &common::reference_binary("chage"));
        if c.status == "exit 1" && c.stderr.contains("failure while writing changes to") {
            let r = common::run(&case, "r", &common::rust_binary("chage"));
            // Either the port writes the entry C meant to, or (the entry being too long
            // to write, say) it fails as C does, for the same reason.
            if r.status == "exit 0" {
                return;
            }
        }
    }
    common::check(case);
}

fn suid(c: Case, uid: u32) -> Case {
    c.installed("0:0", "4755").user(uid, uid, &[])
}

/// A PAM stack that lets anyone through (for chsh and chfn as a user).
const PERMIT: &str = "auth required pam_permit.so\naccount required pam_permit.so\npassword required pam_permit.so\n";

/// One representative run of each program, as root, that writes a file.
fn writers() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("chage", vec!["-M", "7", "alice"]),
        ("passwd", vec!["-l", "alice"]),
        ("chsh", vec!["-s", "/bin/sh", "alice"]),
        ("chfn", vec!["-r", "9", "alice"]),
        ("gpasswd", vec!["-a", "dave", "staff"]),
    ]
}

/// One representative run of each program that only reads.
fn readers() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![("chage", vec!["-l", "alice"]), ("passwd", vec!["-S", "alice"]), ("sg", vec!["staff", "-c", "id -g"])]
}

fn huge_passwd(n: usize) -> Vec<u8> {
    let mut v = fixture("passwd");
    for i in 0..n {
        v.extend_from_slice(format!("user{i}:x:{}:100:User {i}:/home/user{i}:/bin/sh\n", 3000 + i).as_bytes());
    }
    v
}

#[test]
fn account_files() {
    let bad: &[(&str, &str, Vec<u8>)] = &[
        ("crlf_passwd", "passwd", String::from_utf8(fixture("passwd")).unwrap().replace('\n', "\r\n").into_bytes()),
        ("crlf_shadow", "shadow", String::from_utf8(fixture("shadow")).unwrap().replace('\n', "\r\n").into_bytes()),
        ("empty_passwd", "passwd", Vec::new()),
        ("empty_shadow", "shadow", Vec::new()),
        ("empty_group", "group", Vec::new()),
        ("garbage_shadow", "shadow", (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect()),
        ("garbage_group", "group", (0..4096u32).map(|i| (i.wrapping_mul(40503) >> 7) as u8).collect()),
        ("blank_names", "passwd", [fixture("passwd"), b":x:5000:5000::/:/bin/sh\n::::::\n:::\n".to_vec()].concat()),
        (
            "uid_minus_one",
            "passwd",
            String::from_utf8(fixture("passwd")).unwrap().replace("alice:x:1000:", "alice:x:4294967295:").into_bytes(),
        ),
        (
            "uid_huge",
            "passwd",
            String::from_utf8(fixture("passwd")).unwrap().replace("alice:x:1000:", "alice:x:99999999999:").into_bytes(),
        ),
        (
            "gid_text",
            "passwd",
            String::from_utf8(fixture("passwd"))
                .unwrap()
                .replace("alice:x:1000:1000:", "alice:x:1000:staff:")
                .into_bytes(),
        ),
        (
            "long_gecos",
            "passwd",
            String::from_utf8(fixture("passwd")).unwrap().replace("Alice Example,,,", &"G".repeat(40000)).into_bytes(),
        ),
        (
            "long_shadow_hash",
            "shadow",
            String::from_utf8(fixture("shadow"))
                .unwrap()
                .replacen(":20100:", &format!("{}:20100:", "h".repeat(40000)), 1)
                .into_bytes(),
        ),
        (
            "shadow_numbers_huge",
            "shadow",
            [
                fixture("shadow"),
                b"alice:x:99999999999999999999:99999999999999999999:99999999999999999999:-99999999999999999999:::\n"
                    .to_vec(),
            ]
            .concat(),
        ),
        (
            "group_many_members",
            "group",
            String::from_utf8(fixture("group"))
                .unwrap()
                .replace(
                    "staff:x:1050:alice,carol",
                    &format!(
                        "staff:x:1050:alice,carol,{}",
                        (0..5000).map(|i| format!("m{i}")).collect::<Vec<_>>().join(",")
                    ),
                )
                .into_bytes(),
        ),
        (
            "group_empty_members",
            "group",
            String::from_utf8(fixture("group"))
                .unwrap()
                .replace("staff:x:1050:alice,carol", "staff:x:1050:,alice,,carol,")
                .into_bytes(),
        ),
        ("gshadow_odd", "gshadow", [fixture("gshadow"), b"staff:!:,,:,,\nstaff\n+\n::::\n".to_vec()].concat()),
        ("nul_in_group", "group", [b"bad\0line:x:7:\n".to_vec(), fixture("group")].concat()),
    ];
    for (n, file, content) in bad {
        for (prog, args) in writers().into_iter().chain(readers()) {
            let args: Vec<&str> = args.clone();
            check(Case::new(&format!("hostile_{n}_{prog}"), prog, &args).etc(file, content));
        }
    }
    let big = huge_passwd(20000);
    check(Case::new("hostile_huge_passwd_chfn", "chfn", &["-r", "1", "user19999"]).etc("passwd", &big));
    check(Case::new("hostile_huge_passwd_chage", "chage", &["-M", "3", "user19999"]).etc("passwd", &big));
    check(Case::new("hostile_huge_passwd_status_all", "passwd", &["-Sa"]).etc("passwd", &big));
}

#[test]
fn special_files() {
    let cases: &[(&str, &str)] = &[
        ("dangling_shadow", "rm /etc/shadow && ln -s /nowhere /etc/shadow"),
        ("shadow_to_dev_null", "rm /etc/shadow && ln -s /dev/null /etc/shadow"),
        ("group_dir", "rm /etc/group && mkdir /etc/group"),
        ("gshadow_hardlinked", "ln /etc/gshadow /etc/gshadow.extra"),
    ];
    for (n, setup) in cases {
        for (prog, args) in writers().into_iter().chain(readers()) {
            check(Case::new(&format!("hostile_{n}_{prog}"), prog, &args).setup(setup));
        }
    }
}

#[test]
fn lock_and_backup_tricks() {
    for (prog, args) in writers() {
        let c = |n: &str| Case::new(&format!("hostile_{n}_{prog}"), prog, &args).dump("/etc/victims");
        // The <file>.<pid> lock file C opens with O_CREAT|O_TRUNC, as a symlink, for
        // the next pids (made by one process, so the program's pid is among them).
        let pids = "mkdir /etc/victims && P=$(perl -e 'print $$') && perl -e 'for $p ($ARGV[0]..$ARGV[0]+60) { for $f (qw(passwd shadow group gshadow)) { open(F, \">/etc/victims/$f.$p\"); print F \"keep\\n\"; close F; symlink(\"victims/$f.$p\", \"/etc/$f.$p\") } }' $P";
        check(c("pidfile_symlink").setup(pids));
        check(
            c("lock_symlink_dangling")
                .setup("for f in passwd shadow group gshadow; do ln -s /nowhere /etc/$f.lock; done"),
        );
        check(
            c("lock_symlink_pid")
                .setup("echo 1 >/tmp/l && for f in passwd shadow group gshadow; do ln -s /tmp/l /etc/$f.lock; done"),
        );
        check(c("backup_symlink").setup("mkdir /etc/victims && for f in passwd shadow group gshadow; do echo keep >/etc/victims/$f; ln -s victims/$f /etc/$f-; done"));
        check(c("backup_dir").setup("for f in passwd shadow group gshadow; do mkdir /etc/$f-; done"));
        check(c("pwd_lock_symlink").setup("rm -f /etc/.pwd.lock && ln -s /nowhere/x /etc/.pwd.lock"));
        check(c("lock_huge").setup(
            "for f in passwd shadow group gshadow; do head -c 100000 /dev/zero | tr '\\0' 9 >/etc/$f.lock; done",
        ));
        check(
            c("lock_pid_overflow")
                .setup("for f in passwd shadow group gshadow; do printf '99999999999999999999\\0' >/etc/$f.lock; done"),
        );
    }
}

#[test]
fn environment() {
    let envs: &[(&str, &[&str])] = &[
        ("ld_preload", &["LD_PRELOAD=/nowhere/x.so", "LD_LIBRARY_PATH=/nowhere"]),
        ("lang_slash", &["LANG=../../../tmp/x", "LC_ALL=/etc/passwd", "LANGUAGE=a/b", "LC_MESSAGES=/x"]),
        ("nlspath", &["NLSPATH=/tmp/%N", "IFS=x", "BASH_ENV=/tmp/x", "ENV=/tmp/x"]),
        ("huge", &[]),
        ("bad_locale", &["LC_ALL=xx_XX.NOPE", "TZ=../../etc/passwd"]),
        ("home_shell", &["HOME=/tmp", "SHELL=/tmp/evil", "MAIL=/tmp/m", "KRB_CONF=/tmp/k"]),
    ];
    for (n, vars) in envs {
        let runs: Vec<(&str, Vec<&str>, u32)> = vec![
            ("chage", vec!["-l", "dave"], 1004),
            ("passwd", vec!["-S"], 1004),
            ("chsh", vec!["-s", "/bin/sh"], 1004),
            ("chfn", vec!["-r", "5"], 1004),
            ("gpasswd", vec!["-a", "bob", "staff"], 1000),
            ("sg", vec!["users", "-c", "env | sort"], 1000),
            ("newuidmap", vec!["99999", "0", "1004", "1"], 1004),
            ("newgidmap", vec!["99999", "0", "1004", "1"], 1004),
        ];
        for (prog, args, uid) in runs {
            let mut c = suid(Case::new(&format!("hostile_env_{n}_{prog}"), prog, &args), uid)
                .pam("chsh", PERMIT)
                .pam("chfn", PERMIT)
                .mask_hashes();
            if prog == "chage" {
                c = c.installed("0:42", "2755");
            }
            for v in *vars {
                c = c.env(v);
            }
            if *n == "huge" {
                c = c.env(&format!("BIG={}", "e".repeat(100_000))).env(&format!("LANG={}", "l".repeat(5000)));
            }
            check(c);
        }
    }
}

#[test]
fn descriptors() {
    for fd in [0u32, 1, 2] {
        let runs: Vec<(&str, Vec<&str>)> = vec![
            ("chage", vec!["-l", "alice"]),
            ("chage", vec!["-M", "4", "alice"]),
            ("passwd", vec!["-S", "alice"]),
            ("passwd", vec!["-x", "4", "alice"]),
            ("chsh", vec!["-s", "/bin/false", "alice"]),
            ("chfn", vec!["-f", "\u{e9}", "alice"]),
            ("gpasswd", vec!["-d", "nobody", "staff"]),
            ("sg", vec!["users", "-c", "echo ok; echo err >&2"]),
        ];
        for (i, (prog, args)) in runs.into_iter().enumerate() {
            check(Case::new(&format!("hostile_closed{fd}_{prog}_{i}"), prog, &args).closed(fd));
        }
        // The idmap programs don't check their descriptors.
        for prog in ["newuidmap", "newgidmap"] {
            check(
                Case::new(&format!("hostile_closed{fd}_{prog}"), prog, &["@HOLDER@", "0", "1004", "1"])
                    .installed("0:0", "4755")
                    .user(1004, 1004, &[])
                    .holder(1004, 1004)
                    .closed(fd),
            );
        }
    }
    check(Case::new("hostile_closed_all_chage", "chage", &["-M", "4", "alice"]).closed(0).closed(1).closed(2));
}

#[test]
fn limits() {
    let big_shadow =
        [fixture("shadow"), (0..60).map(|i| format!("filler{i}:!:20000::::::\n")).collect::<String>().into_bytes()]
            .concat();
    for (prog, args) in writers() {
        // A rewrite bigger than the file size limit: SIGXFSZ (passwd lifts the limits).
        check(Case::new(&format!("hostile_fsize_{prog}"), prog, &args).etc("shadow", &big_shadow).pre("ulimit -f 1"));
        check(Case::new(&format!("hostile_nofile_{prog}"), prog, &args).pre("ulimit -n 5"));
        check(Case::new(&format!("hostile_disk_full_{prog}"), prog, &args).etc_free(0));
        check(Case::new(&format!("hostile_disk_almost_full_{prog}"), prog, &args).etc_free(1024));
    }
}

#[test]
fn arguments() {
    let long = "a".repeat(100_000);
    let many_members = vec!["dave"; 20000].join(",");
    let runs: Vec<(&str, Vec<&str>)> = vec![
        ("chage_long_date", vec!["-d", &long, "alice"]),
        ("chage_date_overflow", vec!["-E", "99999999999999999999", "alice"]),
        ("chage_date_bad_day", vec!["-E", "2026-02-30", "alice"]),
        ("chage_date_far", vec!["-E", "9999-12-31", "alice"]),
        ("chage_negative_big", vec!["-M", "-9223372036854775808", "alice"]),
        ("chage_long_name", vec!["-l", &long]),
        ("passwd_long_name", vec!["-S", &long]),
        ("passwd_newline_name", vec!["-S", "ali\nce"]),
        ("chsh_long_shell", vec!["-s", &long, "alice"]),
        ("chsh_newline", vec!["-s", "/bin/sh\n", "alice"]),
        ("chfn_long", vec!["-f", &long, "alice"]),
        ("chfn_all_long", vec!["-f", "f", "-r", "r", "-w", "w", "-h", &long, "alice"]),
        ("gpasswd_long_group", vec!["-r", &long]),
        ("gpasswd_colon_user", vec!["-a", "da:ve", "staff"]),
        ("gpasswd_many_members", vec!["-M", &many_members, "staff"]),
        ("sg_newline_command", vec!["users", "-c", "echo one\necho two"]),
        ("sg_long_group", vec![&long, "-c", "true"]),
        ("newgrp_long_group", vec![&long]),
    ];
    for (n, args) in runs {
        let prog = n.split('_').next().unwrap();
        check(Case::new(&format!("hostile_arg_{n}"), prog, &args));
    }
    let many: Vec<String> = (0..340).flat_map(|i| [i.to_string(), (10000 + i).to_string(), "1".to_string()]).collect();
    let mut a = vec!["@HOLDER@"];
    a.extend(many.iter().map(|s| s.as_str()));
    check(
        Case::new("hostile_arg_newuidmap_many", "newuidmap", &a)
            .installed("0:0", "4755")
            .user(1000, 1000, &[])
            .holder(1000, 1000)
            .etc("subuid", b"alice:10000:5000\n"),
    );
}

#[test]
fn terminal_input() {
    let cases: &[(&str, &str, &[&str], &[u8])] = &[
        ("chfn_huge_line", "chfn", &["alice"], &[b'x'; 20000]),
        ("chfn_nuls", "chfn", &["alice"], b"\0\0\0\nRoom\0\n\n\n\n"),
        ("chfn_control", "chfn", &["alice"], b"\x1b[2J\x07\n\x08\x08\n\n\n\n"),
        ("chsh_huge_line", "chsh", &["alice"], &[b'/'; 20000]),
        ("chage_huge", "chage", &["alice"], &[b'9'; 20000]),
        ("chage_binary", "chage", &["alice"], &[0xff, 0xfe, 0x00, 0x0a, 0x80, 0x0a, 0x0a, 0x0a, 0x0a]),
        ("passwd_stdin_huge", "passwd", &["-s", "alice"], &[b'p'; 100_000]),
        ("passwd_stdin_nul", "passwd", &["-s", "alice"], b"\0\0\0\n"),
    ];
    for (n, prog, args, input) in cases {
        check(Case::new(&format!("hostile_input_{n}"), prog, args).stdin(input));
    }
    let long = format!("send {}\\n", "y".repeat(3000));
    check(Case::new("hostile_input_gpasswd_long_password", "gpasswd", &["staff"]).pty(&[
        "expect New Password: ",
        &long,
        "expect Re-enter new password: ",
        &long,
    ]));
    check(
        Case::new("hostile_input_passwd_prefix_control", "passwd", &["-P", "@T@/img", "alice"])
            .setup("mkdir -p @T@/img/etc && cp /etc/passwd /etc/shadow /etc/login.defs @T@/img/etc/")
            .env("SOURCE_DATE_EPOCH=1795608000")
            .pty(&[
                "expect New password: ",
                "send \\x1b\\x07\\x7f\\n",
                "expect Re-enter new password: ",
                "send \\x1b\\x07\\x7f\\n",
            ]),
    );
}
