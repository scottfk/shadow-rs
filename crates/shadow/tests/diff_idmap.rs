//! newuidmap and newgidmap, differentially: a process in a new user namespace (an
//! `nsholder`) gets its maps written, and what the kernel then shows of them is
//! compared along with everything else.
//!
//! The subordinate ranges are inside the sandbox's own 65536 ids, so the kernel can
//! grant what the program decides to.

mod common;
use common::{Case, check};

const SUBUID: &[u8] = b"alice:10000:5000\nalice:15000:100\n1000:20000:100\nbob:30000:100\n";
const SUBGID: &[u8] = b"alice:10000:5000\n1000:20000:100\nbob:30000:100\n";

/// As installed: setuid root, run by alice, for a process alice owns.
fn alice(name: &str, prog: &str, args: &[&str]) -> Case {
    let mut a = vec!["@HOLDER@"];
    a.extend_from_slice(args);
    Case::new(name, prog, &a)
        .installed("0:0", "4755")
        .user(1000, 1000, &[])
        .holder(1000, 1000)
        .etc("subuid", SUBUID)
        .etc("subgid", SUBGID)
}

#[test]
fn newuidmap() {
    let cases: &[(&str, &[&str])] = &[
        ("own", &["0", "1000", "1"]),
        ("subordinate", &["0", "10000", "100"]),
        ("both", &["0", "1000", "1", "1", "10000", "5000"]),
        ("too_many", &["0", "10000", "5101"]),
        ("across_two_ranges", &["0", "10000", "5050"]),
        ("by_uid_entry", &["0", "20000", "100"]),
        ("others_range", &["0", "30000", "10"]),
        ("own_two", &["0", "1000", "2"]),
        ("count_zero", &["0", "10000", "0"]),
        ("overflow", &["0", "4294967295", "1"]),
        ("count_overflow", &["0", "10000", "4294967295"]),
        ("hex", &["0x0", "0x2710", "0x10"]),
        ("negative", &["0", "-1", "1"]),
        ("garbage", &["0", "10000x", "1"]),
        ("argc_short", &["0", "1000"]),
        ("no_ranges", &[]),
        ("overlapping", &["0", "10000", "10", "5", "10000", "10"]),
    ];
    for (n, args) in cases {
        check(alice(&format!("newuidmap_{n}"), "newuidmap", args));
    }
}

#[test]
fn newgidmap() {
    let cases: &[(&str, &[&str])] = &[
        ("own", &["0", "1000", "1"]),
        ("subordinate", &["0", "10000", "100"]),
        ("both", &["0", "1000", "1", "1", "10000", "100"]),
        ("by_uid_entry", &["0", "20000", "100"]),
        ("others_range", &["0", "30000", "10"]),
        ("too_many", &["0", "10000", "5001"]),
        ("argc_short", &["0"]),
    ];
    for (n, args) in cases {
        check(alice(&format!("newgidmap_{n}"), "newgidmap", args));
    }
}

#[test]
fn targets() {
    for prog in ["newuidmap", "newgidmap"] {
        let base = |n: &str, args: &[&str]| {
            Case::new(&format!("{prog}_target_{n}"), prog, args)
                .installed("0:0", "4755")
                .user(1000, 1000, &[])
                .etc("subuid", SUBUID)
                .etc("subgid", SUBGID)
        };
        check(base("bad_pid", &["abc", "0", "1000", "1"]));
        check(base("pid_zero", &["0", "0", "1000", "1"]));
        check(base("missing_pid", &["99999", "0", "1000", "1"]));
        check(base("no_args", &[]));
        check(base("root_owned", &["@HOLDER@", "0", "1000", "1"]).holder(0, 0));
        check(base("other_user", &["@HOLDER@", "0", "1001", "1"]).holder(1000, 1000).user(1001, 1001, &[]));
        check(base("other_gid", &["@HOLDER@", "0", "1000", "1"]).holder(1000, 100));
        check(base("aux_group", &["@HOLDER@", "0", "1000", "1"]).holder(1000, 100).user(1000, 100, &[]));
        check(
            base("aux_group_granted", &["@HOLDER@", "0", "1000", "1"])
                .holder(1000, 100)
                .user(1000, 100, &[])
                .etc("login.defs", b"GRANT_AUX_GROUP_SUBIDS yes\n"),
        );
        check(base("unknown_user", &["@HOLDER@", "0", "4242", "1"]).holder(4242, 4242).user(4242, 4242, &[]));
        // Run by root, not setuid: no capabilities to give up but these.
        check(
            Case::new(&format!("{prog}_target_as_root"), prog, &["@HOLDER@", "0", "0", "1", "1", "10", "10"])
                .holder(0, 0),
        );
        // Mapping uid 0 needs CAP_SETFCAP, kept for it.
        check(Case::new(&format!("{prog}_target_as_root_own"), prog, &["@HOLDER@", "0", "0", "1"]).holder(0, 0));
    }
}

#[test]
fn subordinate_files() {
    for (prog, file) in [("newuidmap", "subuid"), ("newgidmap", "subgid")] {
        let c = |n: &str| alice(&format!("{prog}_files_{n}"), prog, &["0", "10000", "10"]);
        check(c("missing").no_etc(file));
        check(c("missing_own").no_etc(file).args_replace(&["@HOLDER@", "0", "1000", "1"]));
        check(c("empty").etc(file, b""));
        check(c("malformed").etc(
            file,
            b"# comment\nalice\nalice:x:10\nalice:10000:\n:10000:10\nalice:10000:10:extra\nalice:0x2710:0xa\n",
        ));
        check(c("long_line").etc(file, format!("alice:{}10000:5000\n", " ".repeat(1030)).as_bytes()));
        // Valid but for its length (strtoul() skips the spaces).
        check(c("long_line_ok").etc(file, format!("alice:{}10000:5000\n", " ".repeat(990)).as_bytes()));
        check(c("no_newline").etc(file, b"alice:10000:5000"));
        check(c("zero_count").etc(file, b"alice:10000:0\n"));
        check(c("max").etc(file, b"alice:4294967295:1\nalice:10000:4294957296\n"));
        check(
            c("count_off")
                .etc("login.defs", if file == "subuid" { b"SUB_UID_COUNT 0\n" } else { b"SUB_GID_COUNT 0\n" }),
        );
        check(
            c("count_off_missing")
                .no_etc(file)
                .etc("login.defs", if file == "subuid" { b"SUB_UID_COUNT 0\n" } else { b"SUB_GID_COUNT 0\n" }),
        );
        check(c("unreadable").setup(&format!("chmod 0 /etc/{file}")));
        check(c("nss_files").etc("nsswitch.conf", b"passwd: files\ngroup: files\nsubid: files\n"));
        check(c("nss_module").etc("nsswitch.conf", b"passwd: files\ngroup: files\nSUBID:   nosuchmod extra\n"));
        check(c("nss_blank").etc("nsswitch.conf", b"passwd: files\ngroup: files\nsubid:   \n"));
        check(
            c("nss_long")
                .etc("nsswitch.conf", format!("passwd: files\ngroup: files\nsubid: {}\n", "m".repeat(60)).as_bytes()),
        );
        check(c("nss_no_newline").etc("nsswitch.conf", b"passwd: files\ngroup: files\nsubid: files"));
    }
}
