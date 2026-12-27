//! `src/chsh.c`: change a user's login shell.
//!
//! Installed setuid root. A user may change their own shell, to one listed in
//! `/etc/shells`, if their current shell is listed too; root may change any.

#![cfg_attr(not(test), no_main)]

use shadow::libshadow::chkname::is_valid_user_name;
use shadow::libshadow::defines::{BUFSIZ, E_SUCCESS, E_USAGE, LOG_ERR, LOG_INFO, LOG_WARN};
use shadow::libshadow::env::sanitize_env;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::fields::{change_field, valid_field};
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::nscd::nscd_flush_cache;
use shadow::libshadow::pam_pass::check_perms_pam;
use shadow::libshadow::pwd_init::pwd_init;
use shadow::libshadow::pwio::{pw_close, pw_dbname, pw_locate, pw_lock, pw_open, pw_unlock, pw_update};
use shadow::libshadow::root_flag::process_root_flag;
use shadow::libshadow::shadowlog::{log_set_progname, syslog};
use shadow::libshadow::sssd::{SSSD_DB_PASSWD, sssd_flush_cache};
use shadow::libshadow::stdio::{err, out, puts};
use shadow::libshadow::xget::xgetpwnam;
use shadow::msg;
use shadow::sys::{self, LongOpt};

const PROG: &str = "chsh";

const SHORT_OPTS: &str = "hR:s:";
const LONG_OPTIONS: [LongOpt; 3] = [
    LongOpt { name: "help", has_arg: false, val: b'h' },
    LongOpt { name: "root", has_arg: true, val: b'R' },
    LongOpt { name: "shell", has_arg: true, val: b's' },
];

#[derive(Debug, Default)]
struct St {
    amroot: bool,
    loginsh: Vec<u8>,
    sflg: bool,
    pw_locked: bool,
}

/// `strtcpy_a()` into a `BUFSIZ` buffer.
fn bufsiz(s: &[u8]) -> Vec<u8> {
    let s = shadow::libshadow::strtok::c_str(s);
    s[..s.len().min(BUFSIZ - 1)].to_vec()
}

impl St {
    /// `fail_exit()`.
    fn fail_exit(&mut self, code: i32) -> ! {
        if self.pw_locked && pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        sys::closelog();
        sys::exit(code);
    }

    /// `update_shell()`.
    fn update_shell(&mut self, user: &[u8]) {
        if sys::setuid(0).is_err() {
            syslog(LOG_ERR, b"can't setuid(0)");
            err(b"Cannot change ID to root.\n");
            self.fail_exit(1);
        }
        pwd_init();
        if pw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", pw_dbname(), "; try again later.\n"));
            self.fail_exit(1);
        }
        self.pw_locked = true;
        if pw_open(libc::O_CREAT | libc::O_RDWR) == 0 {
            err(&msg!(PROG, ": cannot open ", pw_dbname(), "\n"));
            syslog(LOG_WARN, &msg!("cannot open ", pw_dbname()));
            self.fail_exit(1);
        }
        let Some(pw) = pw_locate(user) else {
            err(&msg!(PROG, ": user '", user, "' does not exist in ", pw_dbname(), "\n"));
            self.fail_exit(1);
        };
        let mut pwent = pw.clone();
        pwent.shell = Some(self.loginsh.clone());
        if pw_update(&pwent) == 0 {
            err(&msg!(PROG, ": failed to prepare the new ", pw_dbname(), " entry '", &pwent.name, "'\n"));
            self.fail_exit(1);
        }
        if pw_close() == 0 {
            err(&msg!(PROG, ": failure while writing changes to ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failure while writing changes to ", pw_dbname()));
            self.fail_exit(1);
        }
        if pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        self.pw_locked = false;
    }
}

/// `usage()`.
fn usage(status: i32) -> ! {
    let t = msg!(
        "Usage: ",
        PROG,
        " [options] [LOGIN]\n\nOptions:\n",
        "  -h, --help                    display this help message and exit\n",
        "  -R, --root CHROOT_DIR         directory to chroot into\n",
        "  -s, --shell SHELL             new login shell for the user account\n",
        "\n"
    );
    if status != E_SUCCESS {
        err(&t);
    } else {
        out(&t);
    }
    sys::exit(status);
}

/// `shell_is_listed()`: through `getusershell()`.
fn shell_is_listed(sh: &[u8]) -> bool {
    sys::usershells().iter().any(|s| s == sh)
}

/// `is_restricted_shell()`: not in `/etc/shells`.
fn is_restricted_shell(sh: &[u8]) -> bool {
    !shell_is_listed(sh)
}

shadow::c_main!(main);

fn main() {
    sanitize_env();
    check_fds();
    log_set_progname(PROG);
    sys::setlocale_all();

    let argv: Vec<Vec<u8>> = {
        use std::os::unix::ffi::OsStringExt;
        std::env::args_os().map(|a| a.into_vec()).collect()
    };
    // One array for the getopt_long() passes, which permute it, as C's argv.
    let mut g = sys::Getopt::new(&argv, SHORT_OPTS, &LONG_OPTIONS);
    process_root_flag(&mut g, &LONG_OPTIONS);
    let mut st = St { amroot: sys::getuid() == 0, ..Default::default() };
    sys::openlog(PROG);

    // process_flags()
    while let Some((c, optarg)) = g.next() {
        match u8::try_from(c).unwrap_or(0) {
            b'h' => usage(E_SUCCESS),
            b'R' => {}
            b's' => {
                st.sflg = true;
                st.loginsh = bufsiz(&optarg.unwrap_or_default());
            }
            _ => usage(E_USAGE),
        }
    }
    let optind = g.optind();
    let argc = g.argc();
    if argc > optind + 1 {
        usage(E_USAGE);
    }

    let (user, pw) = if optind < argc {
        let user = g.arg(optind);
        if !is_valid_user_name(&user, true) {
            err(&msg!(PROG, ": Provided user name is not a valid name\n"));
            st.fail_exit(1);
        }
        let Some(pw) = xgetpwnam(&user) else {
            err(&msg!(PROG, ": user '", &user, "' does not exist\n"));
            st.fail_exit(1);
        };
        (user, pw)
    } else {
        let Some(pw) = get_my_pwent() else {
            err(&msg!(PROG, ": Cannot determine your user name.\n"));
            syslog(
                LOG_WARN,
                &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"),
            );
            st.fail_exit(1);
        };
        (pw.name.clone(), pw)
    };

    // check_perms()
    if !st.amroot && pw.uid != sys::getuid() {
        syslog(LOG_WARN, &msg!("can't change shell for '", &pw.name, "'"));
        err(&msg!("You may not change the shell for '", &pw.name, "'.\n"));
        st.fail_exit(1);
    }
    if !st.amroot && is_restricted_shell(pw.shell.as_deref().unwrap_or_default()) {
        syslog(LOG_WARN, &msg!("can't change shell for '", &pw.name, "'"));
        err(&msg!("You may not change the shell for '", &pw.name, "'.\n"));
        st.fail_exit(1);
    }
    check_perms_pam(PROG);

    if !st.sflg {
        st.loginsh = bufsiz(pw.shell.as_deref().unwrap_or_default());
        out(&msg!("Changing the login shell for ", &user, "\n"));
        // new_fields()
        puts(b"Enter the new value, or press ENTER for the default");
        change_field(&mut st.loginsh, BUFSIZ, b"Login Shell");
    }

    let loginsh = st.loginsh.clone();
    if valid_field(Some(&loginsh), b":,=\n") != 0 {
        err(&msg!(PROG, ": Invalid entry: ", &loginsh, "\n"));
        st.fail_exit(1);
    }
    if !loginsh.is_empty()
        && (loginsh[0] != b'/' || is_restricted_shell(&loginsh) || !sys::access(&loginsh, libc::X_OK))
    {
        if st.amroot {
            err(&msg!(PROG, ": Warning: ", &loginsh, " is an invalid shell\n"));
        } else {
            err(&msg!(PROG, ": ", &loginsh, " is an invalid shell\n"));
            st.fail_exit(1);
        }
    }
    if !loginsh.is_empty() {
        if !sys::access(&loginsh, libc::F_OK) {
            err(&msg!(PROG, ": Warning: ", &loginsh, " does not exist\n"));
        } else if !sys::access(&loginsh, libc::X_OK) {
            err(&msg!(PROG, ": Warning: ", &loginsh, " is not executable\n"));
        }
    }

    st.update_shell(&user);
    syslog(LOG_INFO, &msg!("changed user '", &user, "' shell to '", &loginsh, "'"));
    nscd_flush_cache(b"passwd");
    sssd_flush_cache(SSSD_DB_PASSWD);
    sys::closelog();
    sys::exit(E_SUCCESS);
}
