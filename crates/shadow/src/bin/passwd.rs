//! `src/passwd.c`: change a user's password, or its status and aging.
//!
//! Installed setuid root. The password itself is changed through PAM, or with
//! `--prefix` directly, hashed with libcrypt.

#![cfg_attr(not(test), no_main)]

use shadow::glibc::{Passwd, Spwd};
use shadow::libshadow::agetpass::{PASS_MAX, Pass, agetpass, agetpass_stdin};
use shadow::libshadow::atoi::a2sl;
use shadow::libshadow::chkname::{is_valid_upn, is_valid_user_name};
use shadow::libshadow::defines::{LOG_ERR, LOG_INFO, LOG_WARN};
use shadow::libshadow::encrypt::pw_encrypt;
use shadow::libshadow::env::sanitize_env;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::getdef::{getdef_bool, getdef_num};
use shadow::libshadow::isexpired::isexpired;
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::nscd::nscd_flush_cache;
use shadow::libshadow::obscure::{obscure, pass_min_len};
use shadow::libshadow::pam_pass::{do_pam_passwd, do_pam_passwd_non_interactive};
use shadow::libshadow::prefix_flag::{
    prefix_endpwent, prefix_getpwent, prefix_getpwnam, prefix_getspnam, prefix_setpwent, process_prefix_flag,
};
use shadow::libshadow::pwd_init::{pwd_init, pwd_to_spwd};
use shadow::libshadow::pwio::{pw_close, pw_dbname, pw_locate, pw_lock, pw_open, pw_unlock, pw_update};
use shadow::libshadow::root_flag::process_root_flag;
use shadow::libshadow::salt::crypt_make_salt;
use shadow::libshadow::shadowio::{
    spw_close, spw_dbname, spw_file_present, spw_locate, spw_lock, spw_open, spw_unlock, spw_update,
};
use shadow::libshadow::shadowlog::fprinte;
use shadow::libshadow::shadowlog::{log_set_progname, syslog};
use shadow::libshadow::sssd::{SSSD_DB_GROUP, SSSD_DB_PASSWD, sssd_flush_cache};
use shadow::libshadow::stdio::{err, out, puts};
use shadow::libshadow::time::day_to_str;
use shadow::libshadow::{defines, gettime};
use shadow::msg;
use shadow::sys::{self, LongOpt};

const E_SUCCESS: i32 = 0;
const E_NOPERM: i32 = 1;
const E_USAGE: i32 = 2;
const E_FAILURE: i32 = 3;
const E_MISSING: i32 = 4;
const E_PWDBUSY: i32 = 5;
const E_BAD_ARG: i32 = 6;

const PROG: &str = "passwd";

const SHORT_OPTS: &str = "adehi:klqr:R:P:Suw:x:s";
const LONG_OPTIONS: [LongOpt; 16] = [
    LongOpt { name: "all", has_arg: false, val: b'a' },
    LongOpt { name: "delete", has_arg: false, val: b'd' },
    LongOpt { name: "expire", has_arg: false, val: b'e' },
    LongOpt { name: "help", has_arg: false, val: b'h' },
    LongOpt { name: "inactive", has_arg: true, val: b'i' },
    LongOpt { name: "keep-tokens", has_arg: false, val: b'k' },
    LongOpt { name: "lock", has_arg: false, val: b'l' },
    LongOpt { name: "quiet", has_arg: false, val: b'q' },
    LongOpt { name: "repository", has_arg: true, val: b'r' },
    LongOpt { name: "root", has_arg: true, val: b'R' },
    LongOpt { name: "prefix", has_arg: true, val: b'P' },
    LongOpt { name: "status", has_arg: false, val: b'S' },
    LongOpt { name: "unlock", has_arg: false, val: b'u' },
    LongOpt { name: "warndays", has_arg: true, val: b'w' },
    LongOpt { name: "maxdays", has_arg: true, val: b'x' },
    LongOpt { name: "stdin", has_arg: false, val: b's' },
];

#[derive(Debug, Default)]
struct St {
    name: Vec<u8>,
    myname: Vec<u8>,
    amroot: bool,
    aflg: bool,
    dflg: bool,
    eflg: bool,
    iflg: bool,
    kflg: bool,
    lflg: bool,
    qflg: bool,
    sflg_status: bool,
    uflg: bool,
    wflg: bool,
    xflg: bool,
    sflg: bool,
    anyflag: bool,
    age_max: i64,
    warn: i64,
    inact: i64,
    do_update_age: bool,
    do_update_pwd: bool,
    crypt_passwd: Vec<u8>,
    use_pam: bool,
    pw_locked: bool,
    spw_locked: bool,
}

/// `usage()`.
fn usage(status: i32) -> ! {
    let mut t = msg!("Usage: ", PROG, " [options] [LOGIN]\n\nOptions:\n");
    for l in [
        "  -a, --all                     report password status on all accounts\n",
        "  -d, --delete                  delete the password for the named account\n",
        "  -e, --expire                  force expire the password for the named account\n",
        "  -h, --help                    display this help message and exit\n",
        "  -k, --keep-tokens             change password only if expired\n",
        "  -i, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n",
        "  -l, --lock                    lock the password of the named account\n",
        "  -q, --quiet                   quiet mode\n",
        "  -r, --repository REPOSITORY   change password in REPOSITORY repository\n",
        "  -R, --root CHROOT_DIR         directory to chroot into\n",
        "  -P, --prefix PREFIX_DIR       directory prefix\n",
        "  -S, --status                  report password status on the named account\n",
        "  -u, --unlock                  unlock the password of the named account\n",
        "  -w, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n",
        "  -x, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n",
        "  -s, --stdin                   read new token from stdin\n",
        "\n",
    ] {
        t.extend_from_slice(l.as_bytes());
    }
    if status != E_SUCCESS {
        err(&t);
    } else {
        out(&t);
    }
    sys::exit(status);
}

impl St {
    /// `fail_exit()`.
    fn fail_exit(&mut self, status: i32) -> ! {
        if self.spw_locked && spw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", spw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", spw_dbname()));
        }
        if self.pw_locked && pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        sys::exit(status);
    }

    /// `check_password()`.
    fn check_password(&mut self, pw: &Passwd, sp: &Spwd) {
        let exp_status = isexpired(pw, Some(sp));
        if self.kflg && exp_status == 0 {
            self.fail_exit(E_SUCCESS);
        }
        if self.amroot {
            return;
        }
        if sp.pwdp.as_deref().unwrap_or_default().starts_with(b"!") || exp_status > 1 {
            err(&msg!("The password for ", &sp.namp, " cannot be changed.\n"));
            syslog(LOG_WARN, &msg!("password locked for '", &sp.namp, "'"));
            sys::closelog();
            self.fail_exit(E_NOPERM);
        }
    }

    /// `open_files()`.
    fn open_files(&mut self) {
        if pw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", pw_dbname(), "; try again later.\n"));
            sys::exit(E_PWDBUSY);
        }
        self.pw_locked = true;
        if pw_open(libc::O_CREAT | libc::O_RDWR) == 0 {
            err(&msg!(PROG, ": cannot open ", pw_dbname(), "\n"));
            syslog(LOG_WARN, &msg!("cannot open ", pw_dbname()));
            self.fail_exit(E_MISSING);
        }
        if !spw_file_present() {
            return;
        }
        if spw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", spw_dbname(), "; try again later.\n"));
            self.fail_exit(E_PWDBUSY);
        }
        self.spw_locked = true;
        if spw_open(libc::O_CREAT | libc::O_RDWR) == 0 {
            err(&msg!(PROG, ": cannot open ", spw_dbname(), "\n"));
            syslog(LOG_WARN, &msg!("cannot open ", spw_dbname()));
            self.fail_exit(E_FAILURE);
        }
    }

    /// `close_files()`.
    fn close_files(&mut self) {
        if self.spw_locked {
            if spw_close() == 0 {
                err(&msg!(PROG, ": failure while writing changes to ", spw_dbname(), "\n"));
                syslog(LOG_ERR, &msg!("failure while writing changes to ", spw_dbname()));
                self.fail_exit(E_FAILURE);
            }
            if spw_unlock() == 0 {
                err(&msg!(PROG, ": failed to unlock ", spw_dbname(), "\n"));
                syslog(LOG_ERR, &msg!("failed to unlock ", spw_dbname()));
            }
            self.spw_locked = false;
        }
        if pw_close() == 0 {
            err(&msg!(PROG, ": failure while writing changes to ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failure while writing changes to ", pw_dbname()));
            self.fail_exit(E_FAILURE);
        }
        if pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        self.pw_locked = false;
    }

    /// `new_password()`: check the old password (unless root or there is none), read
    /// the new one twice, and leave its hash in `crypt_passwd`. 0 on success, -1 not.
    fn new_password(&mut self, pw: &Passwd) -> i32 {
        let orig = if !self.amroot && !self.crypt_passwd.is_empty() {
            let Some(clear) = agetpass(b"Old password: ") else { return -1 };
            let Some(mut cipher) = pw_encrypt(&clear.0, &self.crypt_passwd) else {
                fprinte(&msg!(PROG, ": failed to crypt password with previous salt"));
                syslog(LOG_INFO, &msg!("Failed to crypt password with previous salt of user '", &pw.name, "'"));
                return -1;
            };
            if cipher != self.crypt_passwd {
                sys::zero(&mut cipher);
                syslog(LOG_WARN, &msg!("incorrect password for ", &pw.name));
                std::thread::sleep(std::time::Duration::from_secs(1));
                err(&msg!("Incorrect password for ", &pw.name, ".\n"));
                return -1;
            }
            sys::zero(&mut cipher);
            Pass(clear.0[..clear.0.len().min(PASS_MAX)].to_vec())
        } else {
            Pass::default()
        };

        if !self.qflg && !self.sflg {
            out(&msg!(
                "Enter the new password (minimum of ",
                pass_min_len().to_string(),
                " characters)\nPlease use a combination of upper and lower case letters and numbers.\n"
            ));
        }

        let pass = if self.sflg {
            let Some(cp) = agetpass_stdin() else { return -1 };
            Pass(cp.0.clone())
        } else {
            let mut warned = false;
            let mut cur = Pass::default();
            let mut i = getdef_num("PASS_CHANGE_TRIES", 5);
            while i > 0 {
                let Some(cp) = agetpass(b"New password: ") else { return -1 };
                if warned && cur.0 != cp.0 {
                    warned = false;
                }
                cur = Pass(cp.0.clone());
                if !self.amroot && !obscure(&orig.0, &cur.0) {
                    puts(b"Try again.");
                    i -= 1;
                    continue;
                }
                if self.amroot && !warned && getdef_bool("PASS_ALWAYS_WARN") && !obscure(&orig.0, &cur.0) {
                    puts(b"\nWarning: weak password (enter it again to use it anyway).");
                    warned = true;
                    i -= 1;
                    continue;
                }
                let Some(cp) = agetpass(b"Re-enter new password: ") else { return -1 };
                if cp.0 != cur.0 {
                    err(b"They don't match; try again.\n");
                } else {
                    break;
                }
                i -= 1;
            }
            if i == 0 {
                return -1;
            }
            cur
        };
        drop(orig);

        let salt = crypt_make_salt();
        let Some(cp) = pw_encrypt(&pass.0, &salt) else {
            fprinte(&msg!(PROG, ": failed to crypt password with salt '", &salt, "'"));
            return -1;
        };
        drop(pass);
        // strtcpy_a() into the 256-byte crypt_passwd.
        self.crypt_passwd = cp[..cp.len().min(255)].to_vec();
        0
    }

    /// `update_crypt_pw()`.
    fn update_crypt_pw(&mut self, cp: Vec<u8>) -> Vec<u8> {
        let mut cp = cp;
        if !self.use_pam && self.do_update_pwd {
            cp = self.crypt_passwd.clone();
        }
        if self.dflg {
            cp.clear();
        }
        if self.uflg && cp.starts_with(b"!") {
            if cp.len() == 1 {
                err(&msg!(
                    PROG,
                    ": unlocking the password would result in a passwordless account.\n\
                     You should set a password with usermod -p to unlock the password of this account.\n"
                ));
                self.fail_exit(E_FAILURE);
            }
            cp.remove(0);
        }
        if self.lflg && cp.first() != Some(&b'!') {
            cp.insert(0, b'!');
        }
        cp
    }

    /// `update_noshadow()`.
    fn update_noshadow(&mut self) {
        let Some(pw) = pw_locate(&self.name) else {
            err(&msg!(PROG, ": user '", &self.name, "' does not exist in ", pw_dbname(), "\n"));
            self.fail_exit(E_NOPERM);
        };
        self.check_password(&pw, &pwd_to_spwd(&pw));
        let mut npw = pw.clone();
        npw.passwd = Some(self.update_crypt_pw(npw.passwd.clone().unwrap_or_default()));
        if pw_update(&npw) == 0 {
            err(&msg!(PROG, ": failed to prepare the new ", pw_dbname(), " entry '", &npw.name, "'\n"));
            self.fail_exit(E_FAILURE);
        }
    }

    /// `update_shadow()`.
    fn update_shadow(&mut self) {
        let Some(pw) = pw_locate(&self.name) else {
            err(&msg!(PROG, ": user '", &self.name, "' does not exist in ", pw_dbname(), "\n"));
            self.fail_exit(E_NOPERM);
        };
        let sp = if self.spw_locked { spw_locate(&self.name) } else { None };
        let Some(sp) = sp else {
            self.update_noshadow();
            return;
        };
        self.check_password(&pw, &sp);
        let mut nsp = shadow::libshadow::commonio::Entry::dup(&sp);
        nsp.pwdp = Some(self.update_crypt_pw(nsp.pwdp.clone().unwrap_or_default()));
        if self.xflg {
            nsp.max = self.age_max;
        }
        if self.wflg {
            nsp.warn = self.warn;
        }
        if self.iflg {
            nsp.inact = self.inact;
        }
        if !self.use_pam && self.do_update_age {
            nsp.lstchg = gettime::gettime() / defines::DAY;
            if nsp.lstchg == 0 {
                nsp.lstchg = -1;
            }
        }
        if self.eflg {
            nsp.lstchg = 0;
        }
        if spw_update(&nsp) == 0 {
            err(&msg!(PROG, ": failed to prepare the new ", spw_dbname(), " entry '", &nsp.namp, "'\n"));
            self.fail_exit(E_FAILURE);
        }
    }
}

/// `pw_status()`.
fn pw_status(pass: &[u8]) -> &'static str {
    if pass.starts_with(b"*") || pass.starts_with(b"!") {
        return "L";
    }
    if pass.is_empty() {
        return "NP";
    }
    "P"
}

/// `print_status()`.
fn print_status(pw: &Passwd) {
    if let Ok(sp) = prefix_getspnam(&pw.name) {
        let date = day_to_str(80, sp.lstchg);
        out(&msg!(
            &pw.name,
            " ",
            pw_status(sp.pwdp.as_deref().unwrap_or_default()),
            " ",
            date,
            " -1 ",
            sp.max.to_string(),
            " ",
            sp.warn.to_string(),
            " ",
            sp.inact.to_string(),
            "\n"
        ));
    } else if let Some(p) = &pw.passwd {
        out(&msg!(&pw.name, " ", pw_status(p), "\n"));
    } else {
        err(&msg!(PROG, ": malformed password data obtained for user ", &pw.name, "\n"));
    }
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
    // One array for the three getopt_long() passes, which permute it, as C's argv.
    let mut g = sys::Getopt::new(&argv, SHORT_OPTS, &LONG_OPTIONS);
    process_root_flag(&mut g, &LONG_OPTIONS);
    let prefix = process_prefix_flag(&mut g, &LONG_OPTIONS);

    let mut st = St { use_pam: true, ..Default::default() };
    if !prefix.is_empty() {
        st.use_pam = false;
        st.do_update_age = true;
    }
    st.amroot = sys::getuid() == 0;
    sys::openlog(PROG);

    let num = |a: &[u8]| -> i64 {
        match a2sl(a, 0, -1, i64::MAX) {
            Ok(v) => v,
            Err(_) => {
                err(&msg!(PROG, ": invalid numeric argument '", a, "'\n"));
                usage(E_BAD_ARG);
            }
        }
    };
    while let Some((c, optarg)) = g.next() {
        let a = optarg.unwrap_or_default();
        match u8::try_from(c).unwrap_or(0) {
            b'a' => st.aflg = true,
            b'd' => {
                st.dflg = true;
                st.anyflag = true;
            }
            b'e' => {
                st.eflg = true;
                st.anyflag = true;
            }
            b'h' => usage(E_SUCCESS),
            b'i' => {
                st.inact = num(&a);
                st.iflg = true;
                st.anyflag = true;
            }
            b'k' => st.kflg = true,
            b'l' => {
                st.lflg = true;
                st.anyflag = true;
            }
            b'q' => st.qflg = true,
            b'r' => {
                if a != b"files" {
                    err(&msg!(PROG, ": repository ", &a, " not supported\n"));
                    sys::exit(E_BAD_ARG);
                }
            }
            b'R' | b'P' => {}
            b'S' => st.sflg_status = true,
            b'u' => {
                st.uflg = true;
                st.anyflag = true;
            }
            b'w' => {
                st.warn = num(&a);
                st.wflg = true;
                st.anyflag = true;
            }
            b'x' => {
                st.age_max = num(&a);
                st.xflg = true;
                st.anyflag = true;
            }
            b's' => {
                if !st.amroot {
                    err(&msg!(PROG, ": only root can use --stdin/-s option\n"));
                    usage(E_BAD_ARG);
                }
                st.sflg = true;
            }
            _ => usage(E_BAD_ARG),
        }
    }
    let optind = g.optind();
    let argc = g.argc();

    let Some(me) = get_my_pwent() else {
        err(&msg!(PROG, ": Cannot determine your user name.\n"));
        syslog(LOG_WARN, &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"));
        sys::exit(E_NOPERM);
    };
    st.myname = me.name.clone();
    if optind < argc {
        let a = g.arg(optind);
        if !is_valid_user_name(&a, true) && !is_valid_upn(&a, true) {
            err(&msg!(PROG, ": Provided user name is not a valid name\n"));
            st.fail_exit(E_NOPERM);
        }
        st.name = a;
    } else {
        st.name = st.myname.clone();
    }

    if argc > optind + 1 {
        usage(E_USAGE);
    }

    if st.aflg {
        if st.anyflag || !st.sflg_status || optind < argc {
            usage(E_USAGE);
        }
        if !st.amroot {
            err(&msg!(PROG, ": Permission denied.\n"));
            sys::exit(E_NOPERM);
        }
        prefix_setpwent();
        while let Some(pw) = prefix_getpwent() {
            print_status(&pw);
        }
        prefix_endpwent();
        sys::exit(E_SUCCESS);
    }

    if st.anyflag && optind >= argc {
        usage(E_USAGE);
    }
    if (st.sflg_status && st.kflg) || (st.anyflag && (st.sflg_status || st.kflg)) {
        usage(E_USAGE);
    }
    if st.anyflag && !st.amroot {
        err(&msg!(PROG, ": Permission denied.\n"));
        sys::exit(E_NOPERM);
    }

    let Some(pw) = prefix_getpwnam(&st.name) else {
        err(&msg!(PROG, ": user '", &st.name, "' does not exist\n"));
        sys::exit(E_NOPERM);
    };

    if !st.amroot && pw.uid != sys::getuid() {
        err(&msg!(PROG, ": You may not view or modify password information for ", &st.name, ".\n"));
        syslog(LOG_WARN, &msg!("can't view or modify password information for ", &st.name));
        sys::closelog();
        sys::exit(E_NOPERM);
    }

    if st.sflg_status {
        print_status(&pw);
        sys::exit(E_SUCCESS);
    }

    if !st.use_pam {
        let sp = match prefix_getspnam(&st.name) {
            Ok(sp) => sp,
            Err(e) if e == libc::EACCES => {
                err(&msg!(PROG, ": Permission denied.\n"));
                sys::exit(E_NOPERM);
            }
            Err(_) => pwd_to_spwd(&pw),
        };
        if !st.anyflag {
            // strtcpy_a() into the 256-byte crypt_passwd: cut to 255 bytes.
            let cp = sp.pwdp.clone().unwrap_or_default();
            st.crypt_passwd = cp[..cp.len().min(255)].to_vec();
            st.check_password(&pw, &sp);
            if !st.qflg {
                out(&msg!("Changing password for ", &st.name, "\n"));
            }
            if st.new_password(&pw) != 0 {
                err(&msg!("The password for ", &st.name, " is unchanged.\n"));
                sys::closelog();
                sys::exit(E_NOPERM);
            }
            st.do_update_pwd = true;
            st.do_update_age = true;
        }
    }

    pwd_init();

    if !st.anyflag && st.use_pam {
        if st.sflg {
            let Some(cp) = agetpass_stdin() else { sys::exit(E_FAILURE) };
            // QUIRK: the result is ignored; passwd exits 0 even when PAM failed.
            do_pam_passwd_non_interactive("passwd", &st.name, &cp.0);
        } else {
            do_pam_passwd(&st.name, st.qflg, st.kflg);
        }
        sys::exit(E_SUCCESS);
    }
    if sys::setuid(0).is_err() {
        err(b"Cannot change ID to root.\n");
        syslog(LOG_ERR, b"can't setuid(0)");
        sys::closelog();
        sys::exit(E_NOPERM);
    }
    st.open_files();
    st.update_shadow();
    st.close_files();

    nscd_flush_cache(b"passwd");
    nscd_flush_cache(b"group");
    sssd_flush_cache(SSSD_DB_PASSWD | SSSD_DB_GROUP);

    syslog(LOG_INFO, &msg!("password for '", &st.name, "' changed by '", &st.myname, "'"));
    sys::closelog();
    // A password change says nothing here (USE_PAM); the other changes do.
    if !st.qflg && st.anyflag {
        out(&msg!(PROG, ": password changed.\n"));
    }
    sys::exit(E_SUCCESS);
}
