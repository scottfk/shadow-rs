//! `src/chfn.c`: change a user's GECOS information (full name, room, phones,
//! other).
//!
//! Installed setuid root. A user may change the fields `CHFN_RESTRICT` lets them
//! change, in their own entry; root may change anything.

#![cfg_attr(not(test), no_main)]

use shadow::libshadow::chkname::is_valid_user_name;
use shadow::libshadow::defines::{BUFSIZ, E_NOPERM, E_SUCCESS, E_USAGE, LOG_ERR, LOG_INFO, LOG_WARN};
use shadow::libshadow::env::sanitize_env;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::fields::{change_field, valid_field};
use shadow::libshadow::getdef::getdef_str;
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::nscd::nscd_flush_cache;
use shadow::libshadow::pam_pass::check_perms_pam;
use shadow::libshadow::pwd_init::pwd_init;
use shadow::libshadow::pwio::{pw_close, pw_dbname, pw_locate, pw_lock, pw_open, pw_unlock, pw_update};
use shadow::libshadow::root_flag::process_root_flag;
use shadow::libshadow::shadowlog::{log_set_progname, syslog};
use shadow::libshadow::sssd::{SSSD_DB_PASSWD, sssd_flush_cache};
use shadow::libshadow::stdio::{err, out, puts};
use shadow::libshadow::strtok::c_str;
use shadow::libshadow::xget::xgetpwnam;
use shadow::msg;
use shadow::sys::{self, LongOpt};

const PROG: &str = "chfn";

const SHORT_OPTS: &str = "f:h:o:r:R:uw:";
const LONG_OPTIONS: [LongOpt; 7] = [
    LongOpt { name: "full-name", has_arg: true, val: b'f' },
    LongOpt { name: "home-phone", has_arg: true, val: b'h' },
    LongOpt { name: "other", has_arg: true, val: b'o' },
    LongOpt { name: "room", has_arg: true, val: b'r' },
    LongOpt { name: "root", has_arg: true, val: b'R' },
    LongOpt { name: "help", has_arg: false, val: b'u' },
    LongOpt { name: "work-phone", has_arg: true, val: b'w' },
];

#[derive(Debug, Default)]
struct St {
    amroot: bool,
    fullnm: Vec<u8>,
    roomno: Vec<u8>,
    workph: Vec<u8>,
    homeph: Vec<u8>,
    slop: Vec<u8>,
    fflg: bool,
    rflg: bool,
    wflg: bool,
    hflg: bool,
    oflg: bool,
    pw_locked: bool,
}

/// `strtcpy_a()` into a `BUFSIZ` buffer.
fn bufsiz(s: &[u8]) -> Vec<u8> {
    let s = c_str(s);
    s[..s.len().min(BUFSIZ - 1)].to_vec()
}

/// `usage()`.
fn usage(status: i32) -> ! {
    let t = msg!(
        "Usage: ",
        PROG,
        " [options] [LOGIN]\n\nOptions:\n",
        "  -f, --full-name FULL_NAME     change user's full name\n",
        "  -h, --home-phone HOME_PHONE   change user's home phone number\n",
        "  -o, --other OTHER_INFO        change user's other GECOS information\n",
        "  -r, --room ROOM_NUMBER        change user's room number\n",
        "  -R, --root CHROOT_DIR         directory to chroot into\n",
        "  -u, --help                    display this help message and exit\n",
        "  -w, --work-phone WORK_PHONE   change user's office phone number\n",
        "\n"
    );
    if status != E_SUCCESS {
        err(&t);
    } else {
        out(&t);
    }
    sys::exit(status);
}

impl St {
    /// `fail_exit()`.
    fn fail_exit(&mut self, code: i32) -> ! {
        if self.pw_locked && pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        self.pw_locked = false;
        sys::closelog();
        sys::exit(code);
    }

    /// `may_change_field()`: root may change anything; others what `CHFN_RESTRICT`
    /// lists ("yes" is "rwh", "no" is "frwh").
    fn may_change_field(&self, field: u8) -> bool {
        if self.amroot {
            return true;
        }
        let cp = match getdef_str("CHFN_RESTRICT") {
            None => Vec::new(),
            Some(v) if v == b"yes" => b"rwh".to_vec(),
            Some(v) if v == b"no" => b"frwh".to_vec(),
            Some(v) => v,
        };
        // strchr(): the terminating NUL matches field 0, which never comes.
        c_str(&cp).contains(&field)
    }

    /// `new_fields()`.
    fn new_fields(&mut self) {
        puts(b"Enter the new value, or press ENTER for the default");
        let fields: [(u8, &[u8]); 4] =
            [(b'f', b"Full Name"), (b'r', b"Room Number"), (b'w', b"Work Phone"), (b'h', b"Home Phone")];
        for (f, label) in fields {
            let may = self.may_change_field(f);
            let v = match f {
                b'f' => &mut self.fullnm,
                b'r' => &mut self.roomno,
                b'w' => &mut self.workph,
                _ => &mut self.homeph,
            };
            if may {
                change_field(v, BUFSIZ, label);
            } else {
                out(&msg!("\t", label, ": ", &*v, "\n"));
            }
        }
        if self.amroot {
            change_field(&mut self.slop, BUFSIZ, b"Other");
        }
    }

    /// `get_old_fields()`: the old GECOS split at commas, for the fields not given.
    fn get_old_fields(&mut self, gecos: &[u8]) {
        let old = bufsiz(gecos);
        let mut parts = old.splitn(5, |&c| c == b',');
        let mut next = || parts.next().map(|p| p.to_vec());
        let f = next();
        if !self.fflg {
            self.fullnm = f.unwrap_or_default();
        }
        let f = next();
        if !self.rflg {
            self.roomno = f.unwrap_or_default();
        }
        let f = next();
        if !self.wflg {
            self.workph = f.unwrap_or_default();
        }
        let f = next();
        if !self.hflg {
            self.homeph = f.unwrap_or_default();
        }
        let rest = next();
        if !self.oflg {
            self.slop = rest.unwrap_or_default();
        }
    }

    /// `check_fields()`.
    fn check_fields(&mut self) {
        let err_ = valid_field(Some(&self.fullnm), b":,=\n");
        if err_ > 0 {
            err(&msg!(PROG, ": name with non-ASCII characters: '", &self.fullnm, "'\n"));
        } else if err_ < 0 {
            err(&msg!(PROG, ": invalid name: '", &self.fullnm, "'\n"));
            self.fail_exit(E_NOPERM);
        }
        let err_ = valid_field(Some(&self.roomno), b":,=\n");
        if err_ > 0 {
            err(&msg!(PROG, ": room number with non-ASCII characters: '", &self.roomno, "'\n"));
        } else if err_ < 0 {
            err(&msg!(PROG, ": invalid room number: '", &self.roomno, "'\n"));
            self.fail_exit(E_NOPERM);
        }
        if valid_field(Some(&self.workph), b":,=\n") != 0 {
            err(&msg!(PROG, ": invalid work phone: '", &self.workph, "'\n"));
            self.fail_exit(E_NOPERM);
        }
        if valid_field(Some(&self.homeph), b":,=\n") != 0 {
            err(&msg!(PROG, ": invalid home phone: '", &self.homeph, "'\n"));
            self.fail_exit(E_NOPERM);
        }
        let err_ = valid_field(Some(&self.slop), b":\n");
        if err_ > 0 {
            err(&msg!(PROG, ": '", &self.slop, "' contains non-ASCII characters\n"));
        } else if err_ < 0 {
            err(&msg!(PROG, ": '", &self.slop, "' contains illegal characters\n"));
            self.fail_exit(E_NOPERM);
        }
    }

    /// `update_gecos()`.
    fn update_gecos(&mut self, user: &[u8], gecos: &[u8]) {
        if sys::setuid(0).is_err() {
            err(b"Cannot change ID to root.\n");
            syslog(LOG_ERR, b"can't setuid(0)");
            self.fail_exit(E_NOPERM);
        }
        pwd_init();
        if pw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", pw_dbname(), "; try again later.\n"));
            self.fail_exit(E_NOPERM);
        }
        self.pw_locked = true;
        if pw_open(libc::O_CREAT | libc::O_RDWR) == 0 {
            err(&msg!(PROG, ": cannot open ", pw_dbname(), "\n"));
            self.fail_exit(E_NOPERM);
        }
        let Some(pw) = pw_locate(user) else {
            err(&msg!(PROG, ": user '", user, "' does not exist in ", pw_dbname(), "\n"));
            self.fail_exit(E_NOPERM);
        };
        let mut pwent = pw.clone();
        pwent.gecos = Some(gecos.to_vec());
        if pw_update(&pwent) == 0 {
            err(&msg!(PROG, ": failed to prepare the new ", pw_dbname(), " entry '", &pwent.name, "'\n"));
            self.fail_exit(E_NOPERM);
        }
        if pw_close() == 0 {
            err(&msg!(PROG, ": failure while writing changes to ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failure while writing changes to ", pw_dbname()));
            self.fail_exit(E_NOPERM);
        }
        if pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        self.pw_locked = false;
    }
}

/// `seprintf()` into the 80-byte `new_gecos`: `None` once a piece doesn't fit.
fn seprintf(buf: Option<Vec<u8>>, piece: &[u8]) -> Option<Vec<u8>> {
    let mut b = buf?;
    if b.len() + piece.len() >= 80 {
        return None;
    }
    b.extend_from_slice(piece);
    Some(b)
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
    let denied = || -> ! {
        err(&msg!(PROG, ": Permission denied.\n"));
        sys::exit(E_NOPERM);
    };
    while let Some((c, optarg)) = g.next() {
        let a = optarg.unwrap_or_default();
        match u8::try_from(c).unwrap_or(0) {
            f @ (b'f' | b'h' | b'r' | b'w') => {
                if !st.may_change_field(f) {
                    denied();
                }
                let v = bufsiz(&a);
                match f {
                    b'f' => {
                        st.fflg = true;
                        st.fullnm = v;
                    }
                    b'h' => {
                        st.hflg = true;
                        st.homeph = v;
                    }
                    b'r' => {
                        st.rflg = true;
                        st.roomno = v;
                    }
                    _ => {
                        st.wflg = true;
                        st.workph = v;
                    }
                }
            }
            b'o' => {
                if !st.amroot {
                    denied();
                }
                st.oflg = true;
                if c_str(&a).len() > 80 {
                    err(&msg!(PROG, ": fields too long\n"));
                    sys::exit(E_NOPERM);
                }
                st.slop = bufsiz(&a);
            }
            b'R' => {}
            b'u' => usage(E_SUCCESS),
            _ => usage(E_USAGE),
        }
    }
    let optind = g.optind();
    let argc = g.argc();

    let (user, pw) = if optind < argc {
        let user = g.arg(optind);
        if !is_valid_user_name(&user, true) {
            err(&msg!(PROG, ": Provided user name is not a valid name\n"));
            st.fail_exit(E_NOPERM);
        }
        let Some(pw) = xgetpwnam(&user) else {
            err(&msg!(PROG, ": user '", &user, "' does not exist\n"));
            st.fail_exit(E_NOPERM);
        };
        (user, pw)
    } else {
        let Some(pw) = get_my_pwent() else {
            err(&msg!(PROG, ": Cannot determine your user name.\n"));
            syslog(
                LOG_WARN,
                &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"),
            );
            st.fail_exit(E_NOPERM);
        };
        (pw.name.clone(), pw)
    };

    // check_perms()
    if !st.amroot && pw.uid != sys::getuid() {
        err(&msg!(PROG, ": Permission denied.\n"));
        sys::closelog();
        sys::exit(E_NOPERM);
    }
    check_perms_pam(PROG);

    st.get_old_fields(pw.gecos.as_deref().unwrap_or_default());
    if !st.fflg && !st.rflg && !st.wflg && !st.hflg && !st.oflg {
        out(&msg!("Changing the user information for ", &user, "\n"));
        st.new_fields();
    }
    st.check_fields();

    let mut p = Some(Vec::new());
    p = seprintf(p, &st.fullnm);
    p = seprintf(p, &msg!(",", &st.roomno));
    p = seprintf(p, &msg!(",", &st.workph));
    p = seprintf(p, &msg!(",", &st.homeph));
    if !st.slop.is_empty() {
        p = seprintf(p, &msg!(",", &st.slop));
    }
    let Some(new_gecos) = p else {
        err(&msg!(PROG, ": fields too long\n"));
        st.fail_exit(E_NOPERM);
    };

    st.update_gecos(&user, &new_gecos);
    syslog(LOG_INFO, &msg!("changed user '", &user, "' information"));
    nscd_flush_cache(b"passwd");
    sssd_flush_cache(SSSD_DB_PASSWD);
    sys::closelog();
    sys::exit(E_SUCCESS);
}
