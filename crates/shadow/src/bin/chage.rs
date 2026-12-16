//! `src/chage.c`: change a user's password aging information.
//!
//! Installed setgid `shadow` (so a user can read their own aging with `-l`); only
//! root may change anything.

#![cfg_attr(not(test), no_main)]

use shadow::glibc::{Passwd, Spwd};
use shadow::libshadow::atoi::a2sl;
use shadow::libshadow::defines::*;
use shadow::libshadow::env::sanitize_env;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::fields::change_field;
use shadow::libshadow::prefix_flag::process_prefix_flag;
use shadow::libshadow::pwio::{pw_close, pw_dbname, pw_locate, pw_lock, pw_open, pw_unlock, pw_update};
use shadow::libshadow::root_flag::process_root_flag;
use shadow::libshadow::shadowio::{
    spw_close, spw_dbname, spw_file_present, spw_locate, spw_lock, spw_open, spw_unlock, spw_update,
};
use shadow::libshadow::shadowlog::{fprinte, log_set_progname, syslog};
use shadow::libshadow::stdio::{err, out, puts};
use shadow::libshadow::time::{day_to_str, day_to_time, strtoday};
use shadow::msg;
use shadow::sys::{self, LongOpt};

const PROG: &str = "chage";

const SHORT_OPTS: &str = "d:E:hiI:lM:R:P:W:";
const LONG_OPTIONS: [LongOpt; 10] = [
    LongOpt { name: "lastday", has_arg: true, val: b'd' },
    LongOpt { name: "expiredate", has_arg: true, val: b'E' },
    LongOpt { name: "help", has_arg: false, val: b'h' },
    LongOpt { name: "iso8601", has_arg: false, val: b'i' },
    LongOpt { name: "inactive", has_arg: true, val: b'I' },
    LongOpt { name: "list", has_arg: false, val: b'l' },
    LongOpt { name: "maxdays", has_arg: true, val: b'M' },
    LongOpt { name: "root", has_arg: true, val: b'R' },
    LongOpt { name: "prefix", has_arg: true, val: b'P' },
    LongOpt { name: "warndays", has_arg: true, val: b'W' },
];

#[derive(Debug, Default)]
struct Flags {
    chroot: bool,
    prefix: bool,
}

#[derive(Debug)]
struct State {
    dflg: bool,
    eflg: bool,
    iflg: bool,
    big_iflg: bool,
    lflg: bool,
    mflg: bool,
    wflg: bool,
    amroot: bool,
    pw_locked: bool,
    spw_locked: bool,
    user_name: Vec<u8>,
    maxdays: i64,
    lstchgdate: i64,
    warndays: i64,
    inactdays: i64,
    expdate: i64,
}

impl State {
    /// `fail_exit()`.
    fn fail_exit(&mut self, code: i32) -> ! {
        if self.spw_locked && spw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", spw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", spw_dbname()));
        }
        if self.pw_locked && pw_unlock() == 0 {
            err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
            syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
        }
        sys::closelog();
        sys::exit(code);
    }
}

/// `usage()`.
fn usage(status: i32) -> ! {
    let mut t = msg!("Usage: ", PROG, " [options] LOGIN\n\nOptions:\n");
    for l in [
        "  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n",
        "  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n",
        "  -h, --help                    display this help message and exit\n",
        "  -i, --iso8601                 use YYYY-MM-DD when printing dates\n",
        "  -I, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n",
        "  -l, --list                    show account aging information\n",
        "  -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n",
        "  -R, --root CHROOT_DIR         directory to chroot into\n",
        "  -P, --prefix PREFIX_DIR       directory prefix\n",
        "  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n",
        "\n",
    ] {
        t.extend_from_slice(l.as_bytes());
    }
    if status != E_SUCCESS {
        // One fprintf() and then one fputs() per line, each a write on unbuffered
        // stderr; the text is the same.
        err(&t);
    } else {
        out(&t);
    }
    sys::exit(status);
}

/// `new_fields()`: prompt for every value.
fn new_fields(st: &mut State) -> bool {
    puts(b"Enter the new value, or press ENTER for the default");
    puts(b"");

    let mut buf = st.maxdays.to_string().into_bytes();
    change_field(&mut buf, 200, b"Maximum Password Age");
    match a2sl(&buf, 0, -1, i64::MAX) {
        Ok(v) => st.maxdays = v,
        Err(_) => return false,
    }

    let mut buf = if st.lstchgdate == -1 || st.lstchgdate > i64::MAX / DAY {
        b"-1".to_vec()
    } else {
        day_to_str(200, st.lstchgdate)
    };
    change_field(&mut buf, 200, b"Last Password Change (YYYY-MM-DD)");
    if buf == b"-1" {
        st.lstchgdate = -1;
    } else {
        st.lstchgdate = strtoday(&buf);
        if st.lstchgdate <= -1 {
            return false;
        }
    }

    let mut buf = st.warndays.to_string().into_bytes();
    change_field(&mut buf, 200, b"Password Expiration Warning");
    match a2sl(&buf, 0, -1, i64::MAX) {
        Ok(v) => st.warndays = v,
        Err(_) => return false,
    }

    let mut buf = st.inactdays.to_string().into_bytes();
    change_field(&mut buf, 200, b"Password Inactive");
    match a2sl(&buf, 0, -1, i64::MAX) {
        Ok(v) => st.inactdays = v,
        Err(_) => return false,
    }

    let mut buf =
        if st.expdate == -1 || i64::MAX / DAY < st.expdate { b"-1".to_vec() } else { day_to_str(200, st.expdate) };
    change_field(&mut buf, 200, b"Account Expiration Date (YYYY-MM-DD)");
    if buf == b"-1" {
        st.expdate = -1;
    } else {
        st.expdate = strtoday(&buf);
        if st.expdate <= -1 {
            return false;
        }
    }
    true
}

/// `print_day_as_date()`.
fn print_day_as_date(st: &State, day: i64) {
    if day < 0 {
        puts(b"never");
        return;
    }
    let Some(date) = day_to_time(day) else {
        puts(b"future");
        return;
    };
    let Some(tm) = sys::gmtime(date) else {
        puts(b"future");
        return;
    };
    match sys::strftime(80, if st.iflg { "%F" } else { "%b %d, %Y" }, &tm) {
        Some(b) => puts(&b),
        None => puts(b"future"),
    }
}

/// `list_fields()`.
fn list_fields(st: &State) {
    out(b"Last password change\t\t\t\t\t: ");
    if st.lstchgdate == 0 {
        puts(b"password must be changed");
    } else {
        print_day_as_date(st, st.lstchgdate);
    }

    out(b"Password expires\t\t\t\t\t: ");
    if st.lstchgdate == 0 {
        puts(b"password must be changed");
    } else if st.lstchgdate < 0 || st.maxdays < 0 || i64::MAX - st.lstchgdate < st.maxdays {
        puts(b"never");
    } else {
        print_day_as_date(st, st.lstchgdate + st.maxdays);
    }

    out(b"Password inactive\t\t\t\t\t: ");
    if st.lstchgdate == 0 {
        puts(b"password must be changed");
    } else if st.lstchgdate < 0
        || st.inactdays < 0
        || st.maxdays < 0
        || i64::MAX - st.inactdays < st.maxdays
        || i64::MAX - st.lstchgdate < st.maxdays + st.inactdays
    {
        puts(b"never");
    } else {
        print_day_as_date(st, st.lstchgdate + st.maxdays + st.inactdays);
    }

    out(b"Account expires\t\t\t\t\t\t: ");
    print_day_as_date(st, st.expdate);

    out(&msg!("Maximum number of days between password change\t\t: ", st.maxdays.to_string(), "\n"));
    out(&msg!("Number of days of warning before password expires\t: ", st.warndays.to_string(), "\n"));
}

/// `process_flags()` and `check_flags()`: the index of the login name in the permuted
/// arguments.
fn process_flags(st: &mut State, mut g: sys::Getopt, flags: &mut Flags) -> (sys::Getopt, usize) {
    let num = |a: &[u8]| -> i64 {
        match a2sl(a, 0, -1, i64::MAX) {
            Ok(v) => v,
            Err(_) => {
                err(&msg!(PROG, ": invalid numeric argument '", a, "'\n"));
                usage(E_USAGE);
            }
        }
    };
    while let Some((c, optarg)) = g.next() {
        let a = optarg.unwrap_or_default();
        match u8::try_from(c).unwrap_or(0) {
            b'd' => {
                st.dflg = true;
                st.lstchgdate = strtoday(&a);
                if st.lstchgdate < -1 {
                    err(&msg!(PROG, ": invalid date '", &a, "'\n"));
                    usage(E_USAGE);
                }
            }
            b'E' => {
                st.eflg = true;
                st.expdate = strtoday(&a);
                if st.expdate < -1 {
                    err(&msg!(PROG, ": invalid date '", &a, "'\n"));
                    usage(E_USAGE);
                }
            }
            b'h' => usage(E_SUCCESS),
            b'i' => st.iflg = true,
            b'I' => {
                st.big_iflg = true;
                st.inactdays = num(&a);
            }
            b'l' => st.lflg = true,
            b'M' => {
                st.mflg = true;
                st.maxdays = num(&a);
            }
            b'R' => flags.chroot = true,
            b'P' => flags.prefix = true,
            b'W' => {
                st.wflg = true;
                st.warndays = num(&a);
            }
            _ => usage(E_USAGE),
        }
    }
    let optind = g.optind();
    // check_flags()
    if g.argc() != optind + 1 {
        usage(E_USAGE);
    }
    if st.lflg && (st.mflg || st.dflg || st.wflg || st.big_iflg || st.eflg) {
        err(&msg!(PROG, ": do not include \"l\" with other flags\n"));
        usage(E_USAGE);
    }
    (g, optind)
}

/// `open_files()`.
fn open_files(st: &mut State, readonly: bool) {
    if !readonly {
        if pw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", pw_dbname(), "; try again later.\n"));
            st.fail_exit(E_NOPERM);
        }
        st.pw_locked = true;
    }
    if pw_open(if readonly { libc::O_RDONLY } else { libc::O_CREAT | libc::O_RDWR }) == 0 {
        err(&msg!(PROG, ": cannot open ", pw_dbname(), "\n"));
        syslog(LOG_WARN, &msg!("cannot open ", pw_dbname()));
        st.fail_exit(E_NOPERM);
    }
    if !readonly {
        if spw_lock() == 0 {
            err(&msg!(PROG, ": cannot lock ", spw_dbname(), "; try again later.\n"));
            st.fail_exit(E_NOPERM);
        }
        st.spw_locked = true;
    }
    if spw_open(if readonly { libc::O_RDONLY } else { libc::O_CREAT | libc::O_RDWR }) == 0 {
        err(&msg!(PROG, ": cannot open ", spw_dbname(), "\n"));
        syslog(LOG_WARN, &msg!("cannot open ", spw_dbname()));
        st.fail_exit(E_NOPERM);
    }
}

/// `close_files()`.
fn close_files(st: &mut State) {
    if spw_close() == 0 {
        err(&msg!(PROG, ": failure while writing changes to ", spw_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failure while writing changes to ", spw_dbname()));
        st.fail_exit(E_NOPERM);
    }
    if pw_close() == 0 {
        err(&msg!(PROG, ": failure while writing changes to ", pw_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failure while writing changes to ", pw_dbname()));
        st.fail_exit(E_NOPERM);
    }
    if spw_unlock() == 0 {
        err(&msg!(PROG, ": failed to unlock ", spw_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failed to unlock ", spw_dbname()));
    }
    st.spw_locked = false;
    if pw_unlock() == 0 {
        err(&msg!(PROG, ": failed to unlock ", pw_dbname(), "\n"));
        syslog(LOG_ERR, &msg!("failed to unlock ", pw_dbname()));
    }
    st.pw_locked = false;
}

/// `update_age()`.
fn update_age(st: &mut State, sp: Option<&Spwd>, pw: &Passwd) {
    let mut spwent = match sp {
        None => {
            let mut pwent = pw.clone();
            let s = Spwd {
                namp: pwent.name.clone(),
                pwdp: pwent.passwd.clone(),
                lstchg: 0,
                min: 0,
                max: 0,
                warn: 0,
                inact: 0,
                expire: 0,
                flag: SHADOW_SP_FLAG_UNSET,
            };
            pwent.passwd = Some(SHADOW_PASSWD_STRING.to_vec());
            if pw_update(&pwent) == 0 {
                err(&msg!(PROG, ": failed to prepare the new ", pw_dbname(), " entry '", &pwent.name, "'\n"));
                st.fail_exit(E_NOPERM);
            }
            s
        }
        Some(sp) => sp.clone(),
    };
    spwent.max = st.maxdays;
    spwent.min = -1;
    spwent.lstchg = st.lstchgdate;
    spwent.warn = st.warndays;
    spwent.inact = st.inactdays;
    spwent.expire = st.expdate;
    if spw_update(&spwent) == 0 {
        err(&msg!(PROG, ": failed to prepare the new ", spw_dbname(), " entry '", &spwent.namp, "'\n"));
        st.fail_exit(E_NOPERM);
    }
}

/// `get_defaults()`.
fn get_defaults(st: &mut State, sp: Option<&Spwd>) {
    let (max, lst, warn, inact, exp) = match sp {
        Some(sp) => (sp.max, sp.lstchg, sp.warn, sp.inact, sp.expire),
        None => (-1, -1, -1, -1, -1),
    };
    if !st.mflg {
        st.maxdays = max;
    }
    if !st.dflg {
        st.lstchgdate = lst;
    }
    if !st.wflg {
        st.warndays = warn;
    }
    if !st.big_iflg {
        st.inactdays = inact;
    }
    if !st.eflg {
        st.expdate = exp;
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
    let _prefix = process_prefix_flag(&mut g, &LONG_OPTIONS);
    sys::openlog(PROG);

    let ruid = sys::getuid();
    let rgid = sys::getgid();
    let mut st = State {
        dflg: false,
        eflg: false,
        iflg: false,
        big_iflg: false,
        lflg: false,
        mflg: false,
        wflg: false,
        amroot: ruid == 0,
        pw_locked: false,
        spw_locked: false,
        user_name: Vec::new(),
        maxdays: 0,
        lstchgdate: 0,
        warndays: 0,
        inactdays: 0,
        expdate: 0,
    };
    let mut flags = Flags::default();
    let (g, optind) = process_flags(&mut st, g, &mut flags);

    // check_perms()
    if !st.amroot && !st.lflg {
        err(&msg!(PROG, ": Permission denied.\n"));
        st.fail_exit(E_NOPERM);
    }

    if !spw_file_present() {
        err(&msg!(PROG, ": the shadow password file is not present\n"));
        syslog(LOG_WARN, b"can't find the shadow password file");
        sys::closelog();
        sys::exit(E_SHADOW_NOTFOUND);
    }

    let lflg = st.lflg;
    open_files(&mut st, lflg);
    if st.lflg && (sys::setregid(rgid, rgid).is_err() || sys::setreuid(ruid, ruid).is_err()) {
        fprinte(&msg!(PROG, ": failed to drop privileges"));
        st.fail_exit(E_NOPERM);
    }

    let name = g.arg(optind);
    let Some(pw) = pw_locate(&name) else {
        err(&msg!(PROG, ": user '", &name, "' does not exist in ", pw_dbname(), "\n"));
        sys::closelog();
        st.fail_exit(E_NOPERM);
    };
    st.user_name = pw.name[..pw.name.len().min(BUFSIZ - 1)].to_vec();
    let user_uid = pw.uid;

    let sp = spw_locate(&name);
    get_defaults(&mut st, sp.as_ref());

    if st.lflg {
        if !st.amroot && ruid != user_uid {
            err(&msg!(PROG, ": Permission denied.\n"));
            st.fail_exit(E_NOPERM);
        }
        list_fields(&st);
        st.fail_exit(E_SUCCESS);
    }

    if !st.mflg && !st.dflg && !st.wflg && !st.big_iflg && !st.eflg {
        out(&msg!("Changing the aging information for ", &st.user_name, "\n"));
        if !new_fields(&mut st) {
            err(&msg!(PROG, ": error changing fields\n"));
            st.fail_exit(E_NOPERM);
        }
    }

    update_age(&mut st, sp.as_ref(), &pw);
    close_files(&mut st);
    syslog(LOG_INFO, &msg!("changed password expiry for ", &st.user_name));
    sys::closelog();
    sys::exit(E_SUCCESS);
}
