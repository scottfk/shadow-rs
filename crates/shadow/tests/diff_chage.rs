//! chage, differentially: listing, the option-driven changes, the interactive prompts,
//! the file locking and rewriting, and the error paths.

mod common;
use common::{Case, check, fixture};

/// Every fixture user, and one that doesn't exist.
const USERS: &[&str] = &["root", "bin", "alice", "bob", "carol", "noshadow", "nobody", "nosuchuser"];

#[test]
fn list_each_user() {
    for u in USERS {
        check(Case::new(&format!("chage_list_{u}"), "chage", &["-l", u]));
        check(Case::new(&format!("chage_list_iso_{u}"), "chage", &["--list", "--iso8601", u]));
    }
}

#[test]
fn list_locales() {
    for (n, lang) in [("us", "LANG=en_US.UTF-8"), ("gb", "LC_ALL=en_GB.UTF-8"), ("slash", "LANG=/tmp/x")] {
        check(Case::new(&format!("chage_list_locale_{n}"), "chage", &["-l", "alice"]).env(lang));
    }
}

#[test]
fn list_aging_edges() {
    let cases: &[(&str, &str)] = &[
        ("zero_max", "alice:x:20100:0:0:0:0:0:\n"),
        ("huge_max", "alice:x:20100:0:9223372036854775807:7:::\n"),
        ("huge_lstchg", "alice:x:9223372036854775807:0:10:7:5:9223372036854775807:\n"),
        ("int_wrap", "alice:x:4294967295:0:2147483648:7:::\n"),
        ("negative", "alice:x:-5:-1:-2:-3:-4:-6:\n"),
        ("five_fields", "alice:x:20100:0:10\n"),
        ("four_fields", "alice:x:20100:0\n"),
        ("flag", "alice:x:20100:0:10:7:::12345\n"),
        ("big_flag", "alice:x:20100:0:10:7:::18446744073709551615\n"),
        ("spaces", "alice:x: 20100: 1 : 2:3:4:5:\n"),
        ("trailing_garbage", "alice:x:20100x:0:10:7:::\n"),
        ("year_10000", "alice:x:2932897:0:0:7::2932897:\n"),
        ("dup_entries", "alice:x:20100:0:10:7:::\nalice:x:1:0:10:7:::\n"),
        ("nis", "+alice\nalice:x:20100:0:10:7:::\n"),
    ];
    for (n, shadow) in cases {
        let s = [fixture("shadow"), shadow.as_bytes().to_vec()].concat();
        let s = String::from_utf8(s).unwrap().replacen("alice:$y$", "zalice:$y$", 1);
        check(Case::new(&format!("chage_edge_{n}"), "chage", &["-l", "alice"]).etc("shadow", s.as_bytes()));
    }
}

#[test]
fn usage_errors() {
    let cases: &[(&str, &[&str])] = &[
        ("none", &[]),
        ("two_users", &["alice", "bob"]),
        ("help", &["-h"]),
        ("help_long", &["--help", "alice"]),
        ("bad_option", &["-x", "alice"]),
        ("bad_long", &["--frobnicate", "alice"]),
        ("lower_m", &["-m", "5", "alice"]),
        ("missing_arg", &["alice", "-M"]),
        ("l_with_m", &["-l", "-M", "5", "alice"]),
        ("bad_number", &["-M", "five", "alice"]),
        ("negative_number", &["-W", "-2", "alice"]),
        ("hex_number", &["-W", "0x10", "alice"]),
        ("octal_number", &["-I", "010", "alice"]),
        ("bad_date", &["-d", "2026-13-40", "alice"]),
        ("bad_date2", &["-E", "yesterday", "alice"]),
        ("abbrev_long", &["--max", "5", "alice"]),
        ("ambiguous_long", &["--i", "alice"]),
    ];
    for (n, args) in cases {
        check(Case::new(&format!("chage_usage_{n}"), "chage", args));
    }
}

#[test]
fn set_fields() {
    let cases: &[(&str, &[&str])] = &[
        ("max", &["-M", "60", "alice"]),
        ("all", &["-d", "2026-01-02", "-E", "2027-12-31", "-I", "5", "-M", "90", "-W", "10", "bob"]),
        ("clear", &["-d", "-1", "-E", "-1", "-I", "-1", "-M", "-1", "-W", "-1", "alice"]),
        ("days", &["-d", "0", "-E", "123456", "carol"]),
        ("date_leading_space", &["-d", " 2026-01-02", "alice"]),
        ("date_short_year", &["-E", "26-1-2", "alice"]),
        ("date_plus", &["-E", "+5", "alice"]),
        ("empty_date", &["-d", "", "alice"]),
        ("root", &["--maxdays", "99999", "--warndays=7", "root"]),
        ("nis_user_in_passwd", &["-M", "5", "+"]),
        ("nosuchuser", &["-M", "5", "nosuchuser"]),
    ];
    for (n, args) in cases {
        check(Case::new(&format!("chage_set_{n}"), "chage", args));
    }
}

#[test]
fn interactive() {
    let cases: &[(&str, &[u8])] = &[
        ("defaults", b"\n\n\n\n\n"),
        ("values", b"30\n2026-02-03\n5\n6\n2030-01-01\n"),
        ("trim", b"  30  \n\t2026-02-03 \n 5\n6\t\n -1 \n"),
        ("clear", b"-1\n-1\n-1\n-1\n-1\n"),
        ("bad_max", b"x\n"),
        ("bad_date", b"\nnot-a-date\n"),
        ("eof", b"30\n"),
        ("empty", b""),
        ("no_newline", b"30\n2026-02-03\n5\n6\n2030-01-01"),
        ("long_line", &[b'7'; 300]),
        ("nul", b"3\x000\n\n\n\n\n"),
        ("blank_spaces", b"   \n\n\n\n\n"),
    ];
    for (n, input) in cases {
        check(Case::new(&format!("chage_interactive_{n}"), "chage", &["alice"]).stdin(input));
    }
}

#[test]
fn as_user() {
    // chage is setgid shadow; /etc/shadow is root:shadow 0640.
    let sg = |c: Case| c.installed("0:42", "2755");
    check(sg(Case::new("chage_user_list_own", "chage", &["-l", "alice"])).user(1000, 1000, &[]));
    check(sg(Case::new("chage_user_list_other", "chage", &["-l", "bob"])).user(1000, 1000, &[]));
    check(sg(Case::new("chage_user_set", "chage", &["-M", "5", "alice"])).user(1000, 1000, &[]));
    check(sg(Case::new("chage_user_interactive", "chage", &["alice"])).user(1000, 1000, &[]));
    check(sg(Case::new("chage_user_missing", "chage", &["-l", "nosuchuser"])).user(1000, 1000, &[]));
    // Not installed setgid: the user can't read /etc/shadow.
    check(Case::new("chage_user_plain", "chage", &["-l", "alice"]).user(1000, 1000, &[]));
    // A user who's in group shadow anyway.
    check(Case::new("chage_user_group", "chage", &["-l", "alice"]).user(1000, 1000, &[42]));
}

#[test]
fn files() {
    let base = || Case::new("", "chage", &["-M", "7", "alice"]);
    let named = |n: &str, c: Case| Case { name: format!("chage_files_{n}"), ..c };
    check(named("no_shadow", base().no_etc("shadow")));
    check(named("no_passwd", base().no_etc("passwd")));
    check(named("list_no_passwd", Case::new("", "chage", &["-l", "alice"]).no_etc("passwd")));
    let no_nl = String::from_utf8(fixture("passwd")).unwrap().trim_end().to_string();
    check(named("passwd_no_newline", base().etc("passwd", no_nl.as_bytes())));
    check(named("shadow_nul", base().etc("shadow", &[fixture("shadow"), b"x\0y:z\n".to_vec()].concat())));
    check(named("shadow_symlink", base().setup("mv /etc/shadow /etc/shadow.real && ln -s shadow.real /etc/shadow")));
    check(named("shadow_dir", base().setup("rm /etc/shadow && mkdir /etc/shadow")));
    check(named("shadow_modes", base().setup("chmod 0400 /etc/shadow && chown 0:0 /etc/shadow")));
    check(named("shadow_odd_mode", base().setup("chmod 0777 /etc/shadow")));
    check(named(
        "shadow_malformed_lines",
        base().etc(
            "shadow",
            &[b"# comment\n\n".to_vec(), fixture("shadow"), b"broken\nbroken2:x\n:x:1:2:3:4:5:6:\n+\n-bob\n".to_vec()]
                .concat(),
        ),
    ));
    check(named(
        "passwd_malformed_lines",
        base().etc("passwd", &[b"x:y\n+::::::\n".to_vec(), fixture("passwd")].concat()),
    ));
    for (n, line) in [("six", "six:x:1:1::/home/six\n"), ("eight", "eight:x:1:1::/:/bin/sh:x\n")] {
        check(named(
            &format!("passwd_{n}_fields"),
            Case::new("", "chage", &["-l", n]).etc("passwd", &[fixture("passwd"), line.as_bytes().to_vec()].concat()),
        ));
    }
    check(named("dup_shadow", base().etc("shadow", &[fixture("shadow"), b"alice:x:1:2:3:4:5:6:\n".to_vec()].concat())));
    check(named("backup_exists", base().setup("echo old >/etc/shadow- && chmod 0600 /etc/shadow-")));
    check(named(
        "long_line",
        base()
            .etc("shadow", &[fixture("shadow"), format!("long:{}:::::::\n", "x".repeat(40000)).into_bytes()].concat()),
    ));
}

#[test]
fn locks() {
    let base = || Case::new("", "chage", &["-M", "7", "alice"]);
    let named = |n: &str, c: Case| Case { name: format!("chage_lock_{n}"), ..c };
    check(named("stale", base().setup("printf '99999\\0' >/etc/passwd.lock")));
    check(named("live", base().setup("printf '1\\0' >/etc/shadow.lock")));
    check(named("empty", base().setup(": >/etc/passwd.lock")));
    check(named("garbage", base().setup("echo nope >/etc/passwd.lock")));
    check(named("negative", base().setup("echo -5 >/etc/passwd.lock")));
    check(named("dir", base().setup("mkdir /etc/passwd.lock")));
    check(named("pwd_lock_dir", base().setup("mkdir /etc/.pwd.lock")));
    check(named("readonly_etc", base().setup("mount -o remount,ro /etc")));
}

#[test]
fn login_defs() {
    let base = || Case::new("", "chage", &["-l", "alice"]);
    let named = |n: &str, c: Case| Case { name: format!("chage_defs_{n}"), ..c };
    check(named("missing", base().no_etc("login.defs")));
    check(named("force_upper", base().no_etc("shadow").etc("login.defs", b"FORCE_SHADOW YES\n")));
    check(named("force_mixed", base().no_etc("shadow").etc("login.defs", b"FORCE_SHADOW yEs\n")));
    check(named("force_no", base().no_etc("shadow").etc("login.defs", b"FORCE_SHADOW yes please\n")));
    check(named(
        "unknown",
        base().etc("login.defs", b"BOGUS_KEY 1\nFORCE_SHADOW no\nCHFN_AUTH yes\nALWAYS_SET_PATH x\n"),
    ));
    check(named("dir", base().setup("rm /etc/login.defs && mkdir /etc/login.defs")));
    check(named("unreadable", base().setup("chmod 0 /etc/login.defs").user(1000, 1000, &[42])));
    check(named("quotes", base().etc("login.defs", b"  FORCE_SHADOW \"yes\" trailing\n\tUMASK\t022\n#X 1\nNOVALUE\n")));
    check(named(
        "long_line",
        base().etc("login.defs", format!("FORCE_SHADOW {}\nX{}\n", "y".repeat(2000), "z".repeat(1500)).as_bytes()),
    ));
    check(named("nul", base().etc("login.defs", b"FORCE\0_SHADOW yes\nBAD\0KEY\n")));
}

#[test]
fn root_and_prefix() {
    let image = |c: Case| {
        c.setup("mkdir -p @T@/img/etc && cp /etc/passwd /etc/shadow /etc/group /etc/login.defs @T@/img/etc/")
            .setup("sed -i 's/^alice:[^:]*:/alice:!locked:/' @T@/img/etc/shadow")
            .dump("@T@/img/etc")
    };
    check(image(Case::new("chage_prefix_list", "chage", &["-P", "@T@/img", "-l", "alice"])));
    check(image(Case::new("chage_prefix_set", "chage", &["--prefix", "@T@/img", "-M", "9", "alice"])));
    check(image(Case::new("chage_prefix_eq", "chage", &["--prefix=@T@/img", "-W", "1", "alice"])));
    check(image(Case::new("chage_prefix_slash", "chage", &["-P", "/", "-l", "alice"])));
    check(image(Case::new("chage_prefix_empty", "chage", &["-P", "", "-l", "alice"])));
    check(image(Case::new("chage_prefix_relative", "chage", &["-P", "img", "-l", "alice"])));
    check(image(Case::new("chage_prefix_twice", "chage", &["-P", "@T@/img", "-P", "@T@/img", "-l", "alice"])));
    check(image(Case::new("chage_prefix_missing_arg", "chage", &["-l", "alice", "-P"])));
    check(image(Case::new("chage_prefix_nofiles", "chage", &["-P", "@T@/nowhere", "-l", "alice"])));
    // After image(): its setup makes @T@/img.
    check(
        image(Case::new("chage_prefix_stale_lock", "chage", &["-P", "@T@/img", "-M", "1", "alice"]))
            .setup("printf '99999\\0' >@T@/img/etc/passwd.lock"),
    );
    check(image(Case::new("chage_root_list", "chage", &["-R", "@T@/img", "-l", "alice"])));
    check(image(Case::new("chage_root_set", "chage", &["--root", "@T@/img", "-M", "9", "alice"])));
    check(image(Case::new("chage_root_eq", "chage", &["--root=@T@/img", "-l", "carol"])));
    check(image(Case::new("chage_root_relative", "chage", &["-R", "img", "-l", "alice"])));
    check(image(Case::new("chage_root_missing", "chage", &["-R", "@T@/nowhere", "-l", "alice"])));
    check(image(Case::new("chage_root_twice", "chage", &["-R", "@T@/img", "--root", "@T@/img", "-l", "alice"])));
    // 4.20.5 finds --root and --prefix with getopt_long() passes over the options (it
    // used to look for the exact words): attached, abbreviated and bundled forms count,
    // the argument of another option doesn't, and getopt's complaints come once a pass.
    let opts: &[(&str, &[&str])] = &[
        ("root_attached", &["-R@T@/img", "-l", "alice"]),
        ("root_abbrev", &["--ro=@T@/img", "-l", "alice"]),
        ("root_abbrev_split", &["--roo", "@T@/img", "-M", "9", "alice"]),
        ("root_bundled", &["-lR", "@T@/img", "alice"]),
        ("root_after_login", &["-l", "alice", "-R", "@T@/img"]),
        ("root_after_dashdash", &["-l", "--", "-R", "@T@/img"]),
        ("root_as_date", &["-d", "-R", "@T@/img", "alice"]),
        ("root_missing_arg", &["-l", "alice", "-R"]),
        ("root_twice_mixed", &["-R@T@/img", "--ro", "@T@/img", "-l", "alice"]),
        ("prefix_attached", &["-P@T@/img", "-l", "alice"]),
        ("prefix_abbrev", &["--pre=@T@/img", "-W", "1", "alice"]),
        ("prefix_bundled", &["-lP@T@/img", "alice"]),
        ("prefix_as_maxdays", &["-M", "-P", "alice"]),
        ("prefix_and_root", &["-P", "@T@/img", "-R", "@T@/img", "-l", "alice"]),
        ("prefix_missing_arg_bad_option", &["-z", "-l", "alice", "-P"]),
    ];
    for (n, args) in opts {
        check(image(Case::new(&format!("chage_{n}"), "chage", args)));
    }
    check(
        image(Case::new("chage_root_posixly_correct", "chage", &["-l", "alice", "-R", "@T@/img"]))
            .env("POSIXLY_CORRECT=1"),
    );
    check(image(
        Case::new("chage_root_as_user", "chage", &["-R", "@T@/img", "-l", "alice"]).installed("0:42", "2755").user(
            1000,
            1000,
            &[],
        ),
    ));
}

/// C's update_age() copies the password of a user without a shadow entry from a
/// passwd entry that pw_update() has just freed (a heap use-after-free; SECURITY.md),
/// so the shadow file is never written and chage fails. The port writes the entry C
/// meant to: the old password moved to /etc/shadow, "x" in /etc/passwd.
fn check_no_shadow_entry(case: Case, line: &str) {
    let c_failed = |c: &common::Outcome| {
        c.status == "exit 1"
            && c.stderr.contains("failure while writing changes to")
            && c.syslog.iter().any(|l| l.contains("failure while writing"))
    };
    let line = line.to_string();
    let expect = move |c: &common::Outcome, r: &common::Outcome| {
        r.status == "exit 0"
            && r.stdout == c.stdout
            && r.stderr.is_empty()
            && r.etc_text("shadow").lines().any(|l| l == line)
            && r.etc_text("passwd") == c.etc_text("passwd").replace("tom:secret:", "tom:x:")
    };
    common::check_fixed(case, c_failed, expect);
}

#[test]
fn no_shadow_entry_fixed() {
    let passwd = [fixture("passwd"), b"tom:secret:1004:100::/home/tom:/bin/sh\n".to_vec()].concat();
    check_no_shadow_entry(Case::new("chage_fixed_option", "chage", &["-M", "30", "noshadow"]), "noshadow:x:::30::::");
    check_no_shadow_entry(
        Case::new("chage_fixed_hash_moves", "chage", &["-M", "30", "-W", "3", "tom"]).etc("passwd", &passwd),
        "tom:secret:::30:3:::",
    );
    check_no_shadow_entry(
        Case::new("chage_fixed_interactive", "chage", &["noshadow"]).stdin(b"5\n2026-01-01\n\n\n\n"),
        "noshadow:x:20454::5::::",
    );
    check_no_shadow_entry(
        Case::new("chage_fixed_forced", "chage", &["-M", "7", "alice"])
            .no_etc("shadow")
            .etc("login.defs", b"FORCE_SHADOW yes\n"),
        "alice:x:::7::::",
    );
    // A new entry goes in before the NIS entries at the end.
    let c = Case::new("chage_fixed_nis_tail", "chage", &["-M", "3", "noshadow"])
        .etc("shadow", &[fixture("shadow"), b"+@nis\n-carol\n".to_vec()].concat());
    check_no_shadow_entry(c.clone(), "noshadow:x:::3::::");
    let r = common::run(&c, "r", &common::rust_binary("chage"));
    assert!(
        r.etc_text("shadow").ends_with("nobody:!*:20000::::::\nnoshadow:x:::3::::\n+@nis\n-carol\n"),
        "{}",
        r.etc_text("shadow")
    );
}
