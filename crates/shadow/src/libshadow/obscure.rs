//! `lib/obscure.c`: password strength checks (with PAM, `OBSCURE_CHECKS_ENAB` and
//! `PASS_MIN_LEN` are PAM's business, so `login.defs` never sets them here).

use crate::libshadow::agetpass::Pass;
use crate::libshadow::getdef::{getdef_bool, getdef_num};
use crate::libshadow::stdio::out;
use crate::libshadow::strtok::c_str;
use crate::msg;

/// `palindrome()`.
fn palindrome(new: &[u8]) -> bool {
    new.iter().eq(new.iter().rev())
}

/// `similar()`.
fn similar(old: &[u8], new: &[u8]) -> bool {
    if new.len() >= 8 {
        return false;
    }
    let mut i = 0;
    let mut j = 0;
    while i < new.len() && i < old.len() {
        if new.contains(&old[i]) {
            j += 1;
        }
        i += 1;
    }
    i < j * 2
}

/// `strtolower()`, in the C locale's sense of letters.
fn lower(s: &[u8]) -> Vec<u8> {
    // SAFETY: tolower takes an unsigned char value.
    s.iter().map(|&c| unsafe { libc::tolower(i32::from(c)) } as u8).collect()
}

/// `password_check()`. The lowered copies of the passwords are cleared when dropped,
/// as C's `free(strzero(...))` does.
fn password_check(old: &[u8], new: &[u8]) -> Option<&'static str> {
    if new == old {
        return Some("no change");
    }
    let newmono = Pass(lower(new));
    let oldmono = Pass(lower(old));
    let mut wrapped = Pass(Vec::with_capacity(oldmono.0.len() * 2));
    wrapped.0.extend_from_slice(&oldmono.0);
    wrapped.0.extend_from_slice(&oldmono.0);
    let (newmono, oldmono, wrapped) = (&newmono.0, &oldmono.0, &wrapped.0);
    if palindrome(newmono) {
        Some("a palindrome")
    } else if oldmono == newmono {
        Some("case changes only")
    } else if similar(oldmono, newmono) {
        Some("too similar")
    } else if newmono.is_empty() || wrapped.windows(newmono.len()).any(|w| w == newmono.as_slice()) {
        Some("rotated")
    } else {
        None
    }
}

/// `pass_min_len()`.
pub fn pass_min_len() -> usize {
    let val = getdef_num("PASS_MIN_LEN", 0);
    if val == -1 { 0 } else { val as usize }
}

/// `obscure_msg()`.
fn obscure_msg(old: &[u8], new: &[u8]) -> Option<&'static str> {
    if new.len() < pass_min_len() {
        return Some("too short");
    }
    if !getdef_bool("OBSCURE_CHECKS_ENAB") {
        return None;
    }
    password_check(old, new)
}

/// `obscure()`: false (with the reason printed) for a password that won't do.
pub fn obscure(old: &[u8], new: &[u8]) -> bool {
    match obscure_msg(c_str(old), c_str(new)) {
        Some(m) => {
            out(&msg!("Bad password: ", m, ".  "));
            false
        }
        None => true,
    }
}
