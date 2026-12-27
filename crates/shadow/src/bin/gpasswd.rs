//! `src/gpasswd.c`: administer a group (its password, members and administrators).
//!
//! Installed setuid root. Root, or a group administrator listed in `/etc/gshadow`,
//! may change a group's password, add or remove a member, remove the password or
//! restrict the group; only root may set the member and administrator lists.

#![cfg_attr(not(test), no_main)]

use std::sync::Mutex;

use shadow::glibc::{Group, Sgrp};
use shadow::libshadow::agetpass::{PASS_MAX, Pass, agetpass};
use shadow::libshadow::cleanup::{add_cleanup, del_cleanup, do_cleanups};
use shadow::libshadow::defines::{
    E_BAD_ARG, E_NOPERM, E_SUCCESS, E_USAGE, LOG_ERR, LOG_INFO, LOG_WARN, SHADOW_PASSWD_STRING,
};
use shadow::libshadow::encrypt::pw_encrypt;
use shadow::libshadow::env::sanitize_env;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::groupio::{gr_close, gr_dbname, gr_locate, gr_lock, gr_open, gr_unlock, gr_update};
use shadow::libshadow::list::{add_list, comma_to_list, del_list, is_on_list};
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::nscd::nscd_flush_cache;
use shadow::libshadow::pwd_init::pwd_init;
use shadow::libshadow::root_flag::process_root_flag;
use shadow::libshadow::salt::crypt_make_salt;
use shadow::libshadow::sgroupio::{
    sgr_close, sgr_dbname, sgr_file_present, sgr_locate, sgr_lock, sgr_open, sgr_unlock, sgr_update,
};
use shadow::libshadow::shadowlog::{fprinte, log, log_get_progname, log_set_progname, syslog};
use shadow::libshadow::sssd::{SSSD_DB_GROUP, sssd_flush_cache};
use shadow::libshadow::stdio::{err, out, puts};
use shadow::msg;
use shadow::sys::{self, LongOpt};

const PROG: &str = "gpasswd";

const SHORT_OPTS: &str = "a:A:d:hM:Q:rR";
const LONG_OPTIONS: [LongOpt; 8] = [
    LongOpt { name: "add", has_arg: true, val: b'a' },
    LongOpt { name: "administrators", has_arg: true, val: b'A' },
    LongOpt { name: "delete", has_arg: true, val: b'd' },
    LongOpt { name: "help", has_arg: false, val: b'h' },
    LongOpt { name: "members", has_arg: true, val: b'M' },
    LongOpt { name: "root", has_arg: true, val: b'Q' },
    LongOpt { name: "remove-password", has_arg: false, val: b'r' },
    LongOpt { name: "restrict", has_arg: false, val: b'R' },
];
const E_GSHADOW_NOTFOUND: i32 = 17;
/// `RETRIES`.
const RETRIES: u32 = 3;

/// What the log messages and the cleanups need (C's globals).
#[derive(Debug, Default)]
struct Globals {
    aflg: bool,
    big_aflg: bool,
    dflg: bool,
    mflg: bool,
    rflg: bool,
    big_rflg: bool,
    is_shadowgrp: bool,
    group: Vec<u8>,
    user: Vec<u8>,
    members: Vec<u8>,
    admins: Vec<u8>,
    myname: Vec<u8>,
    bywho: u32,
}

static G: Mutex<Option<Globals>> = Mutex::new(None);

fn g<R>(f: impl FnOnce(&mut Globals) -> R) -> R {
    let mut l = G.lock().unwrap_or_else(|e| e.into_inner());
    f(l.get_or_insert_with(Globals::default))
}

fn amroot() -> bool {
    g(|g| g.bywho == 0)
}

/// `usage()`.
fn usage(status: i32) -> ! {
    let t = msg!(
        "Usage: ",
        PROG,
        " [option] GROUP\n\nOptions:\n",
        "  -a, --add USER                add USER to GROUP\n",
        "  -d, --delete USER             remove USER from GROUP\n",
        "  -h, --help                    display this help message and exit\n",
        "  -Q, --root CHROOT_DIR         directory to chroot into\n",
        "  -r, --remove-password         remove the GROUP's password\n",
        "  -R, --restrict                restrict access to GROUP to its members\n",
        "  -M, --members USER,...        set the list of members of GROUP\n",
        "  -A, --administrators ADMIN,...\n                                set the list of administrators for GROUP\n",
        "Except for the -A and -M options, the options cannot be combined.\n"
    );
    if status != E_SUCCESS {
        err(&t);
    } else {
        out(&t);
    }
    sys::exit(status);
}

extern "C" fn catch_signals(killed: i32) {
    sys::tty_restore();
    sys::newline_and_exit(killed);
}

/// `is_valid_user_list()`.
fn is_valid_user_list(users: &[u8]) -> bool {
    let mut ok = true;
    let mut rest: Option<&[u8]> = Some(users);
    while let Some(r) = rest {
        if r.is_empty() {
            break;
        }
        let (u, next) = match r.iter().position(|&c| c == b',') {
            Some(p) => (&r[..p], Some(&r[p + 1..])),
            None => (r, None),
        };
        if sys::getpwnam_s(u).is_none() {
            err(&msg!(PROG, ": user '", u, "' does not exist\n"));
            ok = false;
        }
        rest = next;
    }
    ok
}

/// `failure()`.
fn failure() -> ! {
    err(&msg!(PROG, ": Permission denied.\n"));
    log_gpasswd_failure(b": Permission denied");
    sys::exit(E_NOPERM);
}

/// `log_gpasswd_failure()`.
fn log_gpasswd_failure(suffix: &[u8]) {
    g(|g| {
        let (my, user, group) = (&g.myname, &g.user, &g.group);
        if g.aflg {
            syslog(LOG_ERR, &msg!(my, " failed to add user ", user, " to group ", group, suffix));
        } else if g.dflg {
            syslog(LOG_ERR, &msg!(my, " failed to remove user ", user, " from group ", group, suffix));
        } else if g.rflg {
            syslog(LOG_ERR, &msg!(my, " failed to remove password of group ", group, suffix));
        } else if g.big_rflg {
            syslog(LOG_ERR, &msg!(my, " failed to restrict access to group ", group, suffix));
        } else if g.big_aflg || g.mflg {
            if g.big_aflg {
                syslog(
                    LOG_ERR,
                    &msg!(my, " failed to set the administrators of group ", group, " to ", &g.admins, suffix),
                );
            }
            if g.mflg {
                syslog(LOG_ERR, &msg!(my, " failed to set the members of group ", group, " to ", &g.members, suffix));
            }
        } else {
            syslog(LOG_ERR, &msg!(my, " failed to change password of group ", group, suffix));
        }
    });
}

fn log_gpasswd_failure_system() {
    log_gpasswd_failure(b"");
}

/// `" in %s"` in a 1024-byte buffer.
fn in_db(name: Vec<u8>) -> Vec<u8> {
    let mut v = msg!(" in ", name);
    v.truncate(1023);
    v
}

fn log_gpasswd_failure_group() {
    log_gpasswd_failure(&in_db(gr_dbname()));
}

fn log_gpasswd_failure_gshadow() {
    log_gpasswd_failure(&in_db(sgr_dbname()));
}

/// `log_gpasswd_success()`.
fn log_gpasswd_success(suffix: &[u8]) {
    g(|g| {
        let (my, user, group) = (&g.myname, &g.user, &g.group);
        if g.aflg {
            syslog(LOG_INFO, &msg!("user ", user, " added by ", my, " to group ", group, suffix));
        } else if g.dflg {
            syslog(LOG_INFO, &msg!("user ", user, " removed by ", my, " from group ", group, suffix));
        } else if g.rflg {
            syslog(LOG_INFO, &msg!("password of group ", group, " removed by ", my, suffix));
        } else if g.big_rflg {
            syslog(LOG_INFO, &msg!("access to group ", group, " restricted by ", my, suffix));
        } else if g.big_aflg || g.mflg {
            if g.big_aflg {
                syslog(LOG_INFO, &msg!("administrators of group ", group, " set by ", my, " to ", &g.admins, suffix));
            }
            if g.mflg {
                syslog(LOG_INFO, &msg!("members of group ", group, " set by ", my, " to ", &g.members, suffix));
            }
        } else {
            syslog(LOG_INFO, &msg!("password of group ", group, " changed by ", my, suffix));
        }
    });
}

fn log_gpasswd_success_group() {
    log_gpasswd_success(&in_db(gr_dbname()));
}

/// `cleanup_unlock_group()`.
fn cleanup_unlock_group() {
    if gr_unlock() == 0 {
        log(&msg!(log_get_progname(), ": failed to unlock ", gr_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failed to unlock ", gr_dbname()));
    }
}

/// `cleanup_unlock_gshadow()`.
fn cleanup_unlock_gshadow() {
    if sgr_unlock() == 0 {
        log(&msg!(log_get_progname(), ": failed to unlock ", sgr_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failed to unlock ", sgr_dbname()));
    }
}

/// `process_flags()` and `check_flags()`.
fn process_flags(mut go: sys::Getopt) {
    while let Some((c, optarg)) = go.next() {
        let a = optarg.unwrap_or_default();
        match u8::try_from(c).unwrap_or(0) {
            b'a' => {
                g(|g| {
                    g.aflg = true;
                    g.user = a.clone();
                });
                if sys::getpwnam_s(&a).is_none() {
                    err(&msg!(PROG, ": user '", &a, "' does not exist\n"));
                    sys::exit(E_BAD_ARG);
                }
            }
            b'A' => {
                if !g(|g| g.is_shadowgrp) {
                    err(&msg!(PROG, ": shadow group passwords required for -A\n"));
                    sys::exit(E_GSHADOW_NOTFOUND);
                }
                g(|g| g.admins = a.clone());
                if !is_valid_user_list(&a) {
                    sys::exit(E_BAD_ARG);
                }
                g(|g| g.big_aflg = true);
            }
            b'd' => g(|g| {
                g.dflg = true;
                g.user = a.clone();
            }),
            b'h' => usage(E_SUCCESS),
            b'M' => {
                g(|g| g.members = a.clone());
                if !is_valid_user_list(&a) {
                    sys::exit(E_BAD_ARG);
                }
                g(|g| g.mflg = true);
            }
            b'Q' => {}
            b'r' => g(|g| g.rflg = true),
            b'R' => g(|g| g.big_rflg = true),
            _ => usage(E_USAGE),
        }
    }
    let optind = go.optind();
    let argc = go.argc();
    let group = (optind < argc).then(|| go.arg(optind));
    if let Some(gr) = &group {
        g(|g| g.group = gr.clone());
    }
    // check_flags()
    let exclusive = g(|g| [g.aflg, g.dflg, g.rflg, g.big_rflg, g.big_aflg || g.mflg].iter().filter(|&&b| b).count());
    if exclusive > 1 {
        usage(E_USAGE);
    }
    if argc != optind + 1 || group.is_none() {
        usage(E_USAGE);
    }
}

/// `open_files()`.
fn open_files() {
    if gr_lock() == 0 {
        err(&msg!(PROG, ": cannot lock ", gr_dbname(), "; try again later.\n"));
        sys::exit(E_NOPERM);
    }
    add_cleanup(cleanup_unlock_group);
    let shadowgrp = g(|g| g.is_shadowgrp);
    if shadowgrp {
        if sgr_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", sgr_dbname(), "; try again later.\n"));
            sys::exit(E_NOPERM);
        }
        add_cleanup(cleanup_unlock_gshadow);
    }
    add_cleanup(log_gpasswd_failure_system);
    if gr_open(libc::O_CREAT | libc::O_RDWR) == 0 {
        err(&msg!(PROG, ": cannot open ", gr_dbname(), "\n"));
        syslog(LOG_WARN, &msg!("cannot open ", gr_dbname()));
        sys::exit(E_NOPERM);
    }
    if shadowgrp {
        if sgr_open(libc::O_CREAT | libc::O_RDWR) == 0 {
            err(&msg!(PROG, ": cannot open ", sgr_dbname(), "\n"));
            syslog(LOG_WARN, &msg!("cannot open ", sgr_dbname()));
            sys::exit(E_NOPERM);
        }
        add_cleanup(log_gpasswd_failure_gshadow);
    }
    add_cleanup(log_gpasswd_failure_group);
    del_cleanup(log_gpasswd_failure_system);
}

/// `close_files()`.
fn close_files() {
    if gr_close() == 0 {
        err(&msg!(PROG, ": failure while writing changes to ", gr_dbname(), "\n"));
        sys::exit(E_NOPERM);
    }
    add_cleanup(log_gpasswd_success_group);
    del_cleanup(log_gpasswd_failure_group);
    cleanup_unlock_group();
    del_cleanup(cleanup_unlock_group);
    if g(|g| g.is_shadowgrp) {
        if sgr_close() == 0 {
            err(&msg!(PROG, ": failure while writing changes to ", sgr_dbname(), "\n"));
            sys::exit(E_NOPERM);
        }
        del_cleanup(log_gpasswd_failure_gshadow);
        cleanup_unlock_gshadow();
        del_cleanup(cleanup_unlock_gshadow);
    }
    log_gpasswd_success(b"");
    del_cleanup(log_gpasswd_success_group);
}

/// `get_group()`: copies of the group's entries.
fn get_group() -> (Group, Sgrp) {
    let group = g(|g| g.group.clone());
    if gr_open(libc::O_RDONLY) == 0 {
        err(&msg!(PROG, ": cannot open ", gr_dbname(), "\n"));
        syslog(LOG_WARN, &msg!("cannot open ", gr_dbname()));
        sys::exit(E_NOPERM);
    }
    let Some(mut gr) = gr_locate(&group) else {
        err(&msg!(PROG, ": group '", &group, "' does not exist in ", gr_dbname(), "\n"));
        sys::exit(E_BAD_ARG);
    };
    if gr.mem.is_none() {
        gr.mem = Some(Vec::new());
    }
    if gr_close() == 0 {
        err(&msg!(PROG, ": failure while closing read-only ", gr_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failure while closing read-only ", gr_dbname()));
        sys::exit(E_NOPERM);
    }
    let mut sg = Sgrp::default();
    if g(|g| g.is_shadowgrp) {
        if sgr_open(libc::O_RDONLY) == 0 {
            err(&msg!(PROG, ": cannot open ", sgr_dbname(), "\n"));
            syslog(LOG_WARN, &msg!("cannot open ", sgr_dbname()));
            sys::exit(E_NOPERM);
        }
        match sgr_locate(&group) {
            Some(s) => {
                sg = s;
                sg.adm.get_or_insert_with(Vec::new);
                sg.mem.get_or_insert_with(Vec::new);
            }
            None => {
                sg.namp = group.clone();
                sg.passwd = gr.passwd.clone();
                gr.passwd = Some(SHADOW_PASSWD_STRING.to_vec());
                sg.mem = gr.mem.clone();
                sg.adm = Some(Vec::new());
            }
        }
        if sgr_close() == 0 {
            err(&msg!(PROG, ": failure while closing read-only ", sgr_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failure while closing read-only ", sgr_dbname()));
            sys::exit(E_NOPERM);
        }
    }
    (gr, sg)
}

/// `check_perms()`.
fn check_perms(sg: &Sgrp) {
    let (aflg_or_m, shadowgrp, myname) = g(|g| (g.big_aflg || g.mflg, g.is_shadowgrp, g.myname.clone()));
    if !amroot() && aflg_or_m {
        failure();
    }
    if shadowgrp {
        if !amroot() && !is_on_list(sg.adm.as_deref().unwrap_or_default(), &myname) {
            failure();
        }
    } else if !amroot() {
        failure();
    }
}

/// `change_passwd()`.
fn change_passwd(gr: &mut Group, sg: &mut Sgrp) {
    let group = g(|g| g.group.clone());
    out(&msg!("Changing the password for group ", &group, "\n"));
    let mut pass = Pass::default();
    let mut retries = 0;
    while retries < RETRIES {
        let Some(cp) = agetpass(b"New Password: ") else { sys::exit(1) };
        // strtcpy_a() into PASS_MAX + 1 bytes.
        pass = Pass(cp.0[..cp.0.len().min(PASS_MAX)].to_vec());
        drop(cp);
        let Some(cp) = agetpass(b"Re-enter new password: ") else { sys::exit(1) };
        if pass.0 == cp.0 {
            break;
        }
        pass = Pass::default();
        if retries + 1 < RETRIES {
            puts(b"They don't match; try again");
        }
        retries += 1;
    }
    if retries == RETRIES {
        err(&msg!(PROG, ": Try again later\n"));
        sys::exit(1);
    }
    let salt = crypt_make_salt();
    let cp = pw_encrypt(&pass.0, &salt);
    drop(pass);
    let Some(cp) = cp else {
        fprinte(&msg!(PROG, ": failed to crypt password with salt '", &salt, "'"));
        sys::exit(1);
    };
    if g(|g| g.is_shadowgrp) {
        gr.passwd = Some(SHADOW_PASSWD_STRING.to_vec());
        sg.passwd = Some(cp);
    } else {
        gr.passwd = Some(cp);
    }
}

shadow::c_main!(main);

fn main() {
    sanitize_env();
    check_fds();
    sys::setlocale_all();
    g(|g| g.bywho = sys::getuid());
    log_set_progname(PROG);
    sys::openlog(PROG);
    sys::unbuffer_stdio();

    let argv: Vec<Vec<u8>> = {
        use std::os::unix::ffi::OsStringExt;
        std::env::args_os().map(|a| a.into_vec()).collect()
    };
    // One array for the getopt_long() passes, which permute it, as C's argv.
    let mut go = sys::Getopt::new(&argv, SHORT_OPTS, &LONG_OPTIONS);
    process_root_flag(&mut go, &LONG_OPTIONS);
    let shadowgrp = sgr_file_present();
    g(|g| g.is_shadowgrp = shadowgrp);

    let Some(pw) = get_my_pwent() else {
        err(&msg!(PROG, ": Cannot determine your user name.\n"));
        syslog(LOG_WARN, &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"));
        sys::exit(E_NOPERM);
    };
    g(|g| g.myname = pw.name.clone());
    sys::atexit(do_cleanups);

    process_flags(go);
    let (mut grent, mut sgent) = get_group();
    check_perms(&sgent);

    let (aflg, dflg, rflg, big_rflg, big_aflg, mflg, user, group, admins, members) = g(|g| {
        (
            g.aflg,
            g.dflg,
            g.rflg,
            g.big_rflg,
            g.big_aflg,
            g.mflg,
            g.user.clone(),
            g.group.clone(),
            g.admins.clone(),
            g.members.clone(),
        )
    });
    'done: {
        if rflg {
            if shadowgrp {
                grent.passwd = Some(SHADOW_PASSWD_STRING.to_vec());
                sgent.passwd = Some(Vec::new());
            } else {
                grent.passwd = Some(Vec::new());
            }
            break 'done;
        } else if big_rflg {
            if shadowgrp {
                grent.passwd = Some(SHADOW_PASSWD_STRING.to_vec());
                sgent.passwd = Some(b"!".to_vec());
            } else {
                grent.passwd = Some(b"!".to_vec());
            }
            break 'done;
        }
        if aflg {
            out(&msg!("Adding user ", &user, " to group ", &group, "\n"));
            grent.mem = Some(add_list(grent.mem.as_deref().unwrap_or_default(), &user));
            if shadowgrp {
                sgent.mem = Some(add_list(sgent.mem.as_deref().unwrap_or_default(), &user));
            }
            break 'done;
        }
        if dflg {
            out(&msg!("Removing user ", &user, " from group ", &group, "\n"));
            let mut removed = false;
            if is_on_list(grent.mem.as_deref().unwrap_or_default(), &user) {
                removed = true;
                grent.mem = Some(del_list(grent.mem.as_deref().unwrap_or_default(), &user));
            }
            if shadowgrp && is_on_list(sgent.mem.as_deref().unwrap_or_default(), &user) {
                removed = true;
                sgent.mem = Some(del_list(sgent.mem.as_deref().unwrap_or_default(), &user));
            }
            if !removed {
                err(&msg!(PROG, ": user '", &user, "' is not a member of '", &group, "'\n"));
                sys::exit(E_BAD_ARG);
            }
            break 'done;
        }
        if big_aflg {
            sgent.adm = Some(comma_to_list(&admins));
            if !mflg {
                break 'done;
            }
        }
        if mflg {
            sgent.mem = Some(comma_to_list(&members));
            grent.mem = Some(comma_to_list(&members));
            break 'done;
        }
        if !sys::isatty(0) || !sys::isatty(1) {
            err(&msg!(PROG, ": Not a tty\n"));
            sys::exit(E_NOPERM);
        }
        sys::tty_save();
        for s in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGTSTP] {
            sys::signal_handler(s, catch_signals);
        }
        change_passwd(&mut grent, &mut sgent);
    }

    if sys::setuid(0).is_err() {
        err(b"Cannot change ID to root.\n");
        syslog(LOG_ERR, b"can't setuid(0)");
        sys::closelog();
        sys::exit(E_NOPERM);
    }
    pwd_init();
    open_files();
    // update_group()
    if gr_update(&grent) == 0 {
        err(&msg!(PROG, ": failed to prepare the new ", gr_dbname(), " entry '", &grent.name, "'\n"));
        sys::exit(1);
    }
    if shadowgrp && sgr_update(&sgent) == 0 {
        err(&msg!(PROG, ": failed to prepare the new ", sgr_dbname(), " entry '", &sgent.namp, "'\n"));
        sys::exit(1);
    }
    close_files();
    nscd_flush_cache(b"group");
    sssd_flush_cache(SSSD_DB_GROUP);
    sys::exit(E_SUCCESS);
}
