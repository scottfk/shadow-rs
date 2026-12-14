//! passwd changing passwords, differentially: through PAM (interactive on a pty, and
//! `--stdin`), and with `--prefix` through `new_password()` and libcrypt.
//!
//! Salts are made deterministic by tests/tools/fakerandom.c, so the hashes the C
//! program and the port write are the same; in setuid runs (where `LD_PRELOAD` is
//! ignored) they're compared as `$HASH`.

mod common;
use common::{Case, check};

const UNIX: &str = "password required pam_unix.so sha512 shadow\n";
const UNIX_YESCRYPT: &str = "password required pam_unix.so yescrypt shadow\n";
const DENY: &str = "password requisite pam_deny.so\n";
const ECHO: &str =
    "password optional pam_echo.so Changing the password of %u\npassword required pam_unix.so sha512 shadow\n";
const PERMIT: &str = "password required pam_permit.so\n";

/// The stacks: hydra's own (`/etc/pam.d/passwd`: system-auth with pam_passwdqc and
/// pam_unix) is what's there when a case doesn't replace it.
const STACKS: &[(&str, Option<&str>)] = &[
    ("hydra", None),
    ("unix", Some(UNIX)),
    ("yescrypt", Some(UNIX_YESCRYPT)),
    ("deny", Some(DENY)),
    ("echo", Some(ECHO)),
];

fn with_stack(c: Case, stack: Option<&str>) -> Case {
    match stack {
        Some(s) => c.pam("passwd", s),
        None => c,
    }
}

/// A strong enough password for pam_passwdqc's defaults.
const NEW: &str = "Correct-Horse-Battery-9";

fn new_twice(first_prompt: &str, second_prompt: &str, a: &str, b: &str) -> Vec<String> {
    vec![
        format!("expect {first_prompt}"),
        format!("send {a}\\n"),
        format!("expect {second_prompt}"),
        format!("send {b}\\n"),
    ]
}

fn pty(c: Case, script: &[String]) -> Case {
    let s: Vec<&str> = script.iter().map(|s| s.as_str()).collect();
    c.pty(&s)
}

#[test]
fn pam_interactive_root() {
    for (n, stack) in STACKS {
        // pam_deny prompts for nothing.
        let script = if *n == "deny" { Vec::new() } else { new_twice("ew password: ", "ew password: ", NEW, NEW) };
        check(pty(with_stack(Case::new(&format!("passwd_pam_root_{n}"), "passwd", &["alice"]), *stack), &script));
    }
    let mismatch = new_twice("ew password: ", "ew password: ", NEW, "Something-Else-77");
    check(pty(Case::new("passwd_pam_root_mismatch", "passwd", &["alice"]).pam("passwd", UNIX), &mismatch));
    check(pty(
        Case::new("passwd_pam_root_quiet", "passwd", &["-q", "alice"]).pam("passwd", UNIX),
        &new_twice("ew password: ", "ew password: ", NEW, NEW),
    ));
    check(pty(
        Case::new("passwd_pam_root_self", "passwd", &[]).pam("passwd", UNIX),
        &new_twice("ew password: ", "ew password: ", NEW, NEW),
    ));
    check(pty(
        Case::new("passwd_pam_root_noshadow", "passwd", &["noshadow"]).pam("passwd", UNIX),
        &new_twice("ew password: ", "ew password: ", NEW, NEW),
    ));
    check(pty(
        Case::new("passwd_pam_root_eof", "passwd", &["alice"]).pam("passwd", UNIX),
        &["expect ew password: ".into(), "eof".into()],
    ));
    // pwd_init() ignores SIGINT (and SIGQUIT, SIGTERM, ...): the program carries on
    // and takes the password typed after the ^C.
    check(pty(
        Case::new("passwd_pam_root_interrupt", "passwd", &["alice"]).pam("passwd", UNIX),
        &[
            "expect ew password: ".to_string(),
            "signal INT".into(),
            format!("send {NEW}\\n"),
            "expect ew password: ".into(),
            format!("send {NEW}\\n"),
        ],
    ));
    check(pty(Case::new("passwd_pam_root_permit", "passwd", &["alice"]).pam("passwd", PERMIT), &[]));
    check(
        Case::new("passwd_pam_root_no_tty", "passwd", &["alice"])
            .pam("passwd", UNIX)
            .stdin(b"Abc-def-123\nAbc-def-123\n"),
    );
    check(Case::new("passwd_pam_missing_service", "passwd", &["alice"]).setup("rm -rf /etc/pam.d && mkdir /etc/pam.d"));
}

#[test]
fn pam_keep_tokens() {
    // With -k (PAM_CHANGE_EXPIRED_AUTHTOK) pam_unix asks even root for the current
    // password, then changes it only when it must be changed (last change 0, or
    // between the maximum age and the end of the inactive period): otherwise "Your
    // password is not expired." alice's account itself expired (day 20500), so hers
    // is refused too; dave with a last change of 0 goes through.
    check(pty(
        Case::new("passwd_pam_keep_alice", "passwd", &["-k", "alice"]).pam("passwd", UNIX),
        &["expect Current password: ".into(), "send alice-pw1\\n".into(), "expect unchanged".into()],
    ));
    check(pty(
        Case::new("passwd_pam_keep_forced", "passwd", &["-k", "dave"])
            .pam("passwd", UNIX)
            .setup("sed -i 's/^dave:\\([^:]*\\):[0-9]*:/dave:\\1:0:/' /etc/shadow"),
        &[
            vec!["expect Current password: ".to_string(), "send dave-pw1\\n".into()],
            new_twice("ew password: ", "ew password: ", NEW, NEW),
        ]
        .concat(),
    ));
    check(pty(
        Case::new("passwd_pam_keep_root", "passwd", &["-k", "root"]).pam("passwd", UNIX),
        &["expect Current password: ".into(), "send root-pw1\\n".into(), "expect unchanged".into()],
    ));
    check(pty(
        Case::new("passwd_pam_keep_dave", "passwd", &["-k", "dave"]).pam("passwd", UNIX),
        &["expect Current password: ".into(), "send dave-pw1\\n".into(), "expect unchanged".into()],
    ));
}

#[test]
fn pam_stdin() {
    for (n, stack) in STACKS {
        check(
            with_stack(Case::new(&format!("passwd_stdin_{n}"), "passwd", &["-s", "alice"]), *stack)
                .stdin(format!("{NEW}\n").as_bytes()),
        );
    }
    let cases: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("blank", b"\n"),
        ("no_newline", b"Plain-text-pw-5"),
        ("two_lines", b"First-line-pw-1\nSecond-line-2\n"),
        ("cr", b"Carriage-pw-3\r\n"),
        ("nul", b"Nul\0Byte-pw-4\n"),
        ("long", &[b'p'; 9000]),
        ("weak", b"abc\n"),
    ];
    for (n, input) in cases {
        check(Case::new(&format!("passwd_stdin_{n}"), "passwd", &["--stdin", "alice"]).stdin(input));
        check(
            Case::new(&format!("passwd_stdin_unix_{n}"), "passwd", &["-s", "alice"]).pam("passwd", UNIX).stdin(input),
        );
    }
    check(
        Case::new("passwd_stdin_quiet", "passwd", &["-q", "-s", "alice"]).pam("passwd", ECHO).stdin(b"Quiet-pw-678\n"),
    );
    check(Case::new("passwd_stdin_self", "passwd", &["-s"]).pam("passwd", UNIX).stdin(b"Self-pw-9876\n"));
}

#[test]
fn pam_as_user() {
    // Installed setuid root, run by alice; pam_unix asks for the current password.
    let suid = |c: Case| c.installed("0:0", "4755").user(1004, 1004, &[]).mask_hashes();
    let script = |cur: &str| {
        let mut s = vec!["expect Current password: ".to_string(), format!("send {cur}\\n")];
        s.extend(new_twice("ew password: ", "ew password: ", NEW, NEW));
        s
    };
    for (n, stack) in [("hydra", None), ("unix", Some(UNIX))] {
        check(pty(suid(with_stack(Case::new(&format!("passwd_user_{n}"), "passwd", &[]), stack)), &script("dave-pw1")));
        check(pty(
            suid(with_stack(Case::new(&format!("passwd_user_{n}_wrong"), "passwd", &["dave"]), stack)),
            &["expect Current password: ".into(), "send not-my-password\\n".into(), "expect unchanged".into()],
        ));
    }
    check(pty(suid(Case::new("passwd_user_other", "passwd", &["bob"])), &[]));
    check(pty(suid(Case::new("passwd_user_quiet", "passwd", &["-q"]).pam("passwd", UNIX)), &script("dave-pw1")));
}

#[test]
fn pam_as_expired_user() {
    // alice's account expired in 2026 (day 20500).
    check(pty(
        Case::new("passwd_user_expired", "passwd", &[]).installed("0:0", "4755").user(1000, 1000, &[]).mask_hashes(),
        &["expect Current password: ".into(), "send alice-pw1\\n".into(), "expect unchanged".into()],
    ));
}

/// An image under @T@/img for `--prefix`, with `login.defs` extra lines.
fn image(c: Case, defs: &str) -> Case {
    c.setup("mkdir -p @T@/img/etc && cp /etc/passwd /etc/shadow /etc/group /etc/login.defs @T@/img/etc/")
        .setup(&format!("printf '%s' {} >>@T@/img/etc/login.defs", common::q(defs)))
        .dump("@T@/img/etc")
        .env("SOURCE_DATE_EPOCH=1795608000")
}

fn prefix_script() -> Vec<String> {
    new_twice("New password: ", "Re-enter new password: ", NEW, NEW)
}

#[test]
fn prefix_root() {
    let methods: &[(&str, &str)] = &[
        ("default", ""),
        ("sha512", "ENCRYPT_METHOD SHA512\n"),
        ("sha512_rounds", "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 6000\nSHA_CRYPT_MAX_ROUNDS 9000\n"),
        ("sha512_min_only", "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 10\n"),
        ("sha512_max_low", "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS 2000\nSHA_CRYPT_MIN_ROUNDS 3000\n"),
        ("sha256", "ENCRYPT_METHOD SHA256\n"),
        ("sha256_rounds", "ENCRYPT_METHOD SHA256\nSHA_CRYPT_MAX_ROUNDS 7777\n"),
        ("bcrypt", "ENCRYPT_METHOD BCRYPT\n"),
        ("bcrypt_rounds", "ENCRYPT_METHOD BCRYPT\nBCRYPT_MIN_ROUNDS 5\nBCRYPT_MAX_ROUNDS 6\n"),
        ("bcrypt_low", "ENCRYPT_METHOD BCRYPT\nBCRYPT_MAX_ROUNDS 3\n"),
        ("yescrypt", "ENCRYPT_METHOD YESCRYPT\n"),
        ("yescrypt_cost", "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 2\n"),
        ("yescrypt_cost_max", "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 99\n"),
        ("yescrypt_cost_bad", "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR seven\n"),
        ("md5", "ENCRYPT_METHOD MD5\n"),
        ("des", "ENCRYPT_METHOD DES\n"),
        ("lowercase", "ENCRYPT_METHOD sha256\n"),
        ("pam_keys", "PASS_MIN_LEN 30\nOBSCURE_CHECKS_ENAB yes\nPASS_CHANGE_TRIES 1\nPASS_ALWAYS_WARN yes\n"),
    ];
    for (n, defs) in methods {
        check(pty(
            image(Case::new(&format!("passwd_prefix_{n}"), "passwd", &["-P", "@T@/img", "alice"]), defs),
            &prefix_script(),
        ));
    }
    let mismatch: Vec<String> = (0..5)
        .flat_map(|i| new_twice("New password: ", "Re-enter new password: ", NEW, &format!("Other-{i}")))
        .collect();
    check(pty(image(Case::new("passwd_prefix_mismatch", "passwd", &["-P", "@T@/img", "alice"]), ""), &mismatch));
    check(pty(
        image(Case::new("passwd_prefix_mismatch_once", "passwd", &["-P", "@T@/img", "alice"]), ""),
        &[new_twice("New password: ", "Re-enter new password: ", NEW, "nope"), prefix_script()].concat(),
    ));
    // readpassphrase() returns "" at end of file, so two ^Ds set an empty password.
    check(pty(
        image(Case::new("passwd_prefix_eof", "passwd", &["-P", "@T@/img", "alice"]), ""),
        &["expect New password: ".into(), "eof".into(), "expect Re-enter new password: ".into(), "eof".into()],
    ));
    check(pty(
        image(Case::new("passwd_prefix_quiet", "passwd", &["-q", "-P", "@T@/img", "bob"]), ""),
        &prefix_script(),
    ));
    check(pty(
        image(Case::new("passwd_prefix_noshadow", "passwd", &["-P", "@T@/img", "noshadow"]), ""),
        &prefix_script(),
    ));
    check(pty(
        image(Case::new("passwd_prefix_empty", "passwd", &["-P", "@T@/img", "alice"]), ""),
        &new_twice("New password: ", "Re-enter new password: ", "", ""),
    ));
    check(pty(
        image(Case::new("passwd_prefix_long", "passwd", &["-P", "@T@/img", "alice"]), ""),
        &new_twice("New password: ", "Re-enter new password: ", &"x".repeat(300), &"x".repeat(300)),
    ));
    check(image(Case::new("passwd_prefix_no_tty", "passwd", &["-P", "@T@/img", "alice"]), "").stdin(b"x\nx\n"));
    check(
        image(Case::new("passwd_prefix_stdin", "passwd", &["-s", "-P", "@T@/img", "alice"]), "ENCRYPT_METHOD SHA256\n")
            .stdin(b"From-stdin-321\n"),
    );
    check(image(Case::new("passwd_prefix_stdin_empty", "passwd", &["-s", "-P", "@T@/img", "alice"]), "").stdin(b""));
    check(image(Case::new("passwd_prefix_keep_expired", "passwd", &["-k", "-P", "@T@/img", "root"]), "").stdin(b""));
}

#[test]
fn prefix_user() {
    // Not setuid (--prefix drops the privileges anyway), so the salts stay fixed.
    let own = |c: Case| image(c, "").setup("chown -R 1004:1004 @T@/img").user(1004, 1004, &[]);
    let mut ok = vec!["expect Old password: ".to_string(), "send dave-pw1\\n".to_string()];
    ok.extend(prefix_script());
    check(pty(own(Case::new("passwd_prefix_user", "passwd", &["-P", "@T@/img"])), &ok));
    check(pty(
        own(Case::new("passwd_prefix_user_wrong", "passwd", &["-P", "@T@/img", "dave"])),
        &["expect Old password: ".into(), "send wrong\\n".into(), "expect unchanged".into()],
    ));
    check(pty(
        own(Case::new("passwd_prefix_user_locked", "passwd", &["-P", "@T@/img", "bob"])).user(1001, 1001, &[]),
        &[],
    ));
    check(pty(
        own(Case::new("passwd_prefix_user_nopass", "passwd", &["-P", "@T@/img", "carol"]))
            .setup("chown -R 1002:1002 @T@/img")
            .user(1002, 1002, &[]),
        &prefix_script(),
    ));
    check(pty(own(Case::new("passwd_prefix_user_other", "passwd", &["-P", "@T@/img", "bob"])), &[]));
    check(pty(
        own(Case::new("passwd_prefix_user_unknown_method", "passwd", &["-P", "@T@/img"]))
            .setup("sed -i 's/^dave:[^:]*:/dave:$9$abc$def:/' @T@/img/etc/shadow"),
        &["expect Old password: ".into(), "send dave-pw1\\n".into()],
    ));
}
