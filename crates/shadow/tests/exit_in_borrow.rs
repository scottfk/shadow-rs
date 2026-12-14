//! An `exit()` reached while a database is in use: the cleanups `exit()` runs (as
//! gpasswd's unlock the group file) have to find the database free.
//!
//! `group_open_hook()` reads `MAX_MEMBERS_PER_GROUP`, and the first read of
//! `login.defs` exits on a read error. That has to happen outside the group
//! database's borrow: inside it, the cleanup's `gr_unlock()` would panic on the
//! borrow (an abort in the release build), not exit with C's status.

use shadow::libshadow::getdef::setdef_config_file;
use shadow::libshadow::groupio::{gr_open, gr_setdbname, gr_unlock};
use shadow::sys;

fn cleanup() {
    gr_unlock();
}

#[test]
fn exit_from_the_group_open_hook_runs_the_cleanups() {
    let dir = std::env::temp_dir().join(format!("shadow-exit-in-borrow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let group = dir.join("group");
    std::fs::write(&group, "g:x:1:\n").unwrap();
    // A directory opens, then fails to read (EISDIR): def_load() exits 1.
    let defs = dir.join("login.defs");
    std::fs::create_dir_all(&defs).unwrap();

    // SAFETY: the child only runs this test's code and leaves with exit()/_exit().
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let r = std::panic::catch_unwind(|| {
            setdef_config_file(defs.as_os_str().as_encoded_bytes());
            gr_setdbname(group.as_os_str().as_encoded_bytes());
            sys::atexit(cleanup);
            gr_open(libc::O_RDONLY);
        });
        // Only reached if gr_open() returned (no exit) or something panicked.
        // SAFETY: ends the child at once.
        unsafe { libc::_exit(if r.is_err() { 99 } else { 98 }) }
    }
    let mut st = 0;
    // SAFETY: waiting for the child forked above.
    assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(libc::WIFEXITED(st), "child ended by signal {}", libc::WTERMSIG(st));
    let code = libc::WEXITSTATUS(st);
    assert_ne!(code, 99, "the cleanup panicked: exit() ran inside the group database's borrow");
    assert_ne!(code, 98, "gr_open() returned instead of exiting on the unreadable login.defs");
    assert_eq!(code, 1, "def_load()'s exit status");
}
