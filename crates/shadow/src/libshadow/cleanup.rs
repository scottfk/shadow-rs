//! `lib/cleanup.c`: the stack of cleanups `do_cleanups()` runs at `exit()`, last added
//! first, in the process that added the first one.

use std::sync::Mutex;

use crate::sys;

/// A cleanup and what tells it apart (C compares function pointers).
pub type Cleanup = fn();

/// `CLEANUP_FUNCTIONS`.
const CLEANUP_FUNCTIONS: usize = 10;

static STACK: Mutex<Vec<Cleanup>> = Mutex::new(Vec::new());
static PID: Mutex<i32> = Mutex::new(0);

/// `add_cleanup()`.
pub fn add_cleanup(f: Cleanup) {
    let mut s = STACK.lock().unwrap_or_else(|e| e.into_inner());
    // assert(NULL == cleanup_functions[CLEANUP_FUNCTIONS-2])
    assert!(s.len() < CLEANUP_FUNCTIONS - 1, "too many cleanups");
    let mut pid = PID.lock().unwrap_or_else(|e| e.into_inner());
    if *pid == 0 {
        *pid = sys::getpid();
    }
    s.push(f);
}

/// `del_cleanup()`.
pub fn del_cleanup(f: Cleanup) {
    let mut s = STACK.lock().unwrap_or_else(|e| e.into_inner());
    let i = s.iter().position(|&g| g as usize == f as usize).expect("cleanup not registered");
    s.remove(i);
}

/// `do_cleanups()`: register with [`sys::atexit`].
pub fn do_cleanups() {
    if sys::getpid() != *PID.lock().unwrap_or_else(|e| e.into_inner()) {
        return;
    }
    let s: Vec<Cleanup> = STACK.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for f in s.iter().rev() {
        f();
    }
}
