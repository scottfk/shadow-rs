//! `src/newgrp.c`: start a shell (`newgrp`), or a command (`sg`), with another
//! group as the real and effective group.
//!
//! Installed setuid root, as `newgrp` with `sg` a link to it; the name it's run as
//! decides which. A member of the group (or of a group with the same gid), or root,
//! gets in; anyone else needs the group's password.

#![cfg_attr(not(test), no_main)]

use shadow::glibc::Passwd;
use shadow::libshadow::agetpass::agetpass;
use shadow::libshadow::chkname::is_valid_group_name;
use shadow::libshadow::defines::{E_CMD_NOEXEC, E_CMD_NOTFOUND, LOG_CRIT, LOG_INFO, LOG_WARN};
use shadow::libshadow::encrypt::pw_encrypt;
use shadow::libshadow::fd::check_fds;
use shadow::libshadow::getdef::getdef_bool;
use shadow::libshadow::list::is_on_list;
use shadow::libshadow::myname::get_my_pwent;
use shadow::libshadow::shadowlog::{fprinte, log_set_progname, syslog};
use shadow::libshadow::stdio::err;
use shadow::msg;
use shadow::sys::{self, Gr};

/// `SHELL`, as configure found it.
const SHELL: &[u8] = b"/bin/bash";

/// `Basename()`: what follows the last `/`.
fn basename(s: &[u8]) -> &[u8] {
    match s.iter().rposition(|&c| c == b'/') {
        Some(p) => &s[p + 1..],
        None => s,
    }
}

/// `usage()`.
fn usage(is_newgrp: bool) {
    if is_newgrp {
        err(b"Usage: newgrp [-] [group]\n");
    } else {
        err(b"Usage: sg [-] group [[-c] command]\n");
    }
}

/// `failure:`: exit 1.
fn failure() -> ! {
    sys::closelog();
    sys::exit(1);
}

/// `ingroup()`.
fn ingroup(name: &[u8], gr: &Gr) -> bool {
    gr.mem.iter().any(|m| m == name)
}

/// `find_matching_group()`: `gr` if the user is in it, else the first group with its
/// gid that has the user, else `None`.
fn find_matching_group(name: &[u8], gr: Gr) -> Option<Gr> {
    if ingroup(name, &gr) {
        return Some(gr);
    }
    let gid = gr.gid;
    sys::all_groups().into_iter().find(|g| g.gid == gid && ingroup(name, g))
}

/// `check_perms()`: ask for the group password if the user needs one.
fn check_perms(grp: &Gr, pwd: &mut Passwd, groupname: &[u8], prog: &str) {
    let mut needspasswd = grp.gid != pwd.gid && !is_on_list(&grp.mem, &pwd.name);
    if let Some(sp) = sys::xgetspnam(&pwd.name) {
        pwd.passwd = sp.pwdp;
    }
    let gr_passwd = grp.passwd.clone().unwrap_or_default();
    if pwd.passwd.as_deref().unwrap_or_default().is_empty() && !gr_passwd.is_empty() {
        needspasswd = true;
    }
    if sys::getuid() != 0 && needspasswd {
        let Some(cp) = agetpass(b"Password: ") else { failure() };
        let cpasswd = pw_encrypt(&cp.0, &gr_passwd);
        drop(cp);
        let Some(cpasswd) = cpasswd else {
            fprinte(&msg!(prog, ": failed to crypt password with previous salt"));
            syslog(LOG_INFO, &msg!("Failed to crypt password with previous salt of group '", groupname, "'"));
            failure();
        };
        if gr_passwd.is_empty() || gr_passwd != cpasswd {
            syslog(LOG_INFO, &msg!("Invalid password for group '", groupname, "' from '", &pwd.name, "'"));
            std::thread::sleep(std::time::Duration::from_secs(1));
            err(b"Invalid password.\n");
            failure();
        }
    }
}

/// `syslog_sg()`: log the switch, then fork; the parent waits for the shell and logs
/// the return, the child carries on.
fn syslog_sg(name: &[u8], group: &[u8], is_newgrp: bool) {
    let loginname = sys::getlogin().unwrap_or_else(|| b"???".to_vec());
    let tty = sys::ttyname0().unwrap_or_else(|| b"???".to_vec());
    let tty = tty.strip_prefix(b"/dev/").map(|t| t.to_vec()).unwrap_or(tty);
    syslog(
        LOG_INFO,
        &msg!("user '", name, "' (login '", &loginname, "' on ", &tty, ") switched to group '", group, "'"),
    );
    for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
        sys::signal_ign(s, true);
    }
    sys::signal_ign(libc::SIGCHLD, false);
    let child = sys::fork();
    if child == -1 {
        fprinte(&msg!(if is_newgrp { "newgrp" } else { "sg" }, ": failure forking"));
        sys::exit(1);
    } else if child != 0 {
        let gid = sys::getgid();
        let grp = sys::getgrgid(gid);
        let mut cst;
        loop {
            sys::set_errno(0);
            let (pid, st) = sys::waitpid_untraced(child);
            cst = st;
            let e = sys::errno();
            if pid == child && libc::WIFSTOPPED(cst) {
                sys::kill(sys::getpid(), libc::SIGSTOP);
                sys::kill(child, libc::SIGCONT);
            }
            if !((pid == child && libc::WIFSTOPPED(cst)) || (pid != child && e == libc::EINTR)) {
                break;
            }
        }
        match grp {
            Some(g) => syslog(
                LOG_INFO,
                &msg!("user '", name, "' (login '", &loginname, "' on ", &tty, ") returned to group '", &g.name, "'"),
            ),
            None => {
                syslog(
                    LOG_INFO,
                    &msg!(
                        "user '",
                        name,
                        "' (login '",
                        &loginname,
                        "' on ",
                        &tty,
                        ") returned to group '",
                        gid.to_string(),
                        "'"
                    ),
                );
                syslog(LOG_WARN, &msg!("unknown GID '", gid.to_string(), "' used by user '", name, "'"));
            }
        }
        sys::closelog();
        sys::exit(if libc::WIFEXITED(cst) { libc::WEXITSTATUS(cst) } else { libc::WTERMSIG(cst) + 128 });
    }
    for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
        sys::signal_ign(s, false);
    }
}

/// `addenv()` into `newenvp`: a later variable of the same name replaces the earlier
/// one in its place.
fn addenv(env: &mut Vec<Vec<u8>>, s: &[u8]) {
    let Some(n) = s.iter().position(|&c| c == b'=') else { return };
    for e in env.iter_mut() {
        if e.len() >= n && e[..n] == s[..n] && (e.get(n) == Some(&b'=') || e.len() == n) {
            *e = s.to_vec();
            return;
        }
    }
    env.push(s.to_vec());
}

/// `shell()`: exec the shell (argv[0] given, or `-` and its basename); if that fails
/// but the file is readable and executable, as a script through `SHELL`. Returns the
/// error, after `perror()`.
fn shell(file: &[u8], arg: Option<&[u8]>, envp: &[Vec<u8>]) -> i32 {
    let arg0 = match arg {
        Some(a) => a.to_vec(),
        None => {
            let mut v = msg!("-", basename(file));
            v.truncate(1023);
            v
        }
    };
    let mut e = sys::exec(file, &[&arg0], envp);
    if sys::access(file, libc::R_OK | libc::X_OK) {
        e = sys::exec(SHELL, &[b"sh", b"-", file], envp);
    }
    let mut msg = msg!("Cannot execute ", file);
    msg.truncate(1023);
    sys::set_errno(e);
    sys::perror(&msg);
    e
}

shadow::c_main!(main);

fn main() {
    check_fds();
    sys::setlocale_all();

    let args: Vec<Vec<u8>> = {
        use std::os::unix::ffi::OsStringExt;
        std::env::args_os().map(|a| a.into_vec()).collect()
    };
    let is_newgrp = basename(args.first().map_or(&b""[..], |a| a)) == b"newgrp";
    let prog = if is_newgrp { "newgrp" } else { "sg" };
    log_set_progname(prog);
    sys::openlog(prog);

    let mut argv: &[Vec<u8>] = args.get(1..).unwrap_or_default();
    let environ = sys::environment();

    let Some(mut pwd) = get_my_pwent() else {
        err(&msg!(prog, ": Cannot determine your user name.\n"));
        syslog(LOG_WARN, &msg!("Cannot determine the user name of the caller (UID ", sys::getuid().to_string(), ")"));
        sys::closelog();
        sys::exit(1);
    };
    let name = pwd.name.clone();

    let mut initflag = false;
    if argv.first().is_some_and(|a| a == b"-" || a == b"-l") {
        argv = &argv[1..];
        initflag = true;
    }
    let mut command: Option<Vec<u8>> = None;
    let group: Vec<u8>;
    if !is_newgrp {
        match argv.first() {
            Some(a) if a.first() != Some(&b'-') => {
                if !is_valid_group_name(a) {
                    err(&msg!(prog, ": provided group is not a valid group name\n"));
                    failure();
                }
                group = a.clone();
                argv = &argv[1..];
            }
            _ => {
                usage(false);
                sys::closelog();
                sys::exit(1);
            }
        }
        if !argv.is_empty() {
            command = Some(if argv.len() > 1 && argv[0] == b"-c" { argv[1].clone() } else { argv[0].clone() });
        }
    } else if argv.first().is_some_and(|a| a.starts_with(b"-")) {
        usage(true);
        failure();
    } else if let Some(a) = argv.first() {
        if !is_valid_group_name(a) {
            err(&msg!(prog, ": provided group is not a valid group name\n"));
            failure();
        }
        group = a.clone();
    } else {
        match sys::xgetgrgid(pwd.gid) {
            None => {
                err(&msg!(prog, ": GID '", pwd.gid.to_string(), "' does not exist\n"));
                syslog(LOG_CRIT, &msg!("GID '", pwd.gid.to_string(), "' does not exist"));
                failure();
            }
            Some(g) => group = g.name,
        }
    }

    let Some(mut gids) = sys::getgroups() else {
        sys::perror(b"agetgroups");
        sys::exit(1);
    };

    let Some(grp0) = sys::getgrnam(&group) else {
        err(&msg!(prog, ": group '", &group, "' does not exist\n"));
        failure();
    };
    let is_member = gids.contains(&grp0.gid);
    let mut grp = grp0;
    if !is_member {
        grp = match find_matching_group(&name, grp) {
            Some(g) => g,
            None => sys::xgetgrnam(&group).expect("the group was there a moment ago"),
        };
    }
    if let Some((passwd, mem)) = sys::getsgnam(&group) {
        grp.passwd = passwd;
        grp.mem = mem;
    }
    if !is_member {
        check_perms(&grp, &mut pwd, &group, prog);
    }
    if getdef_bool("SYSLOG_SG_ENAB") {
        syslog_sg(&name, &group, is_newgrp);
    }

    let gid = grp.gid;
    if !gids.contains(&gid) {
        gids.push(gid);
    }
    if !sys::setgroups(&gids) {
        sys::perror(b"setgroups");
    }
    sys::end_all_ents();
    if !sys::setgid(gid) {
        sys::perror(b"setgid");
        sys::exit(1);
    }
    if sys::setuid(sys::getuid()).is_err() {
        sys::perror(b"setuid");
        sys::exit(1);
    }

    if let Some(command) = command {
        sys::closelog();
        let e = sys::exec(SHELL, &[b"sh", b"-c", &command], &environ);
        sys::set_errno(e);
        sys::perror(SHELL);
        sys::exit(if e == libc::ENOENT { E_CMD_NOTFOUND } else { E_CMD_NOEXEC });
    }

    let env_shell = environ.iter().find_map(|e| e.strip_prefix(b"SHELL=").map(|v| v.to_vec()));
    let progpath: Vec<u8> = match (&env_shell, &pwd.shell) {
        (Some(cp), _) if !initflag => cp.clone(),
        (_, Some(s)) if !s.is_empty() => s.clone(),
        _ => SHELL.to_vec(),
    };
    let progbase = basename(&progpath).to_vec();

    let mut newenvp: Vec<Vec<u8>> = Vec::new();
    if initflag {
        if sys::chdir(pwd.dir.as_deref().unwrap_or_default()).is_err() {
            sys::perror(b"chdir");
        }
        for e in &environ {
            if e.starts_with(b"PATH=") || e.starts_with(b"HOME=") || e.starts_with(b"SHELL=") || e.starts_with(b"TERM=")
            {
                addenv(&mut newenvp, e);
            }
        }
    } else {
        for e in &environ {
            addenv(&mut newenvp, e);
        }
    }
    let e = shell(&progpath, if initflag { None } else { Some(&progbase) }, &newenvp);
    sys::exit(if e == libc::ENOENT { E_CMD_NOTFOUND } else { E_CMD_NOEXEC });
}
