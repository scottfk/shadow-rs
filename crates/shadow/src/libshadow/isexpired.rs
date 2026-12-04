//! `lib/isexpired.c`, with `lib/adds.h`'s `addsl()`.

use crate::glibc::{Passwd, Spwd};
use crate::libshadow::defines::{DAY, SHADOW_PASSWD_STRING};
use crate::sys;

/// `addsl2()`: `a + b`, saturated (errno `EOVERFLOW`).
fn addsl2(a: i64, b: i64) -> (i64, bool) {
    if a > 0 && b > i64::MAX - a {
        return (i64::MAX, true);
    }
    if a < 0 && b < i64::MIN - a {
        return (i64::MIN, true);
    }
    (a + b, false)
}

/// `addslN()`: the sum, adding the smallest and the largest first.
pub fn addsl(addend: &[i64]) -> i64 {
    let mut a = addend.to_vec();
    let mut n = a.len();
    if n == 0 {
        sys::set_errno(libc::EDOM);
        return 0;
    }
    while n > 1 {
        a[..n].sort_unstable();
        n -= 1;
        let (v, over) = addsl2(a[0], a[n]);
        a[0] = v;
        if over {
            sys::set_errno(libc::EOVERFLOW);
            return a[0];
        }
    }
    a[0]
}

/// `isexpired()`: 0 not expired, 1 password expired, 2 inactive too long, 3 account
/// expired.
pub fn isexpired(pw: &Passwd, sp: Option<&Spwd>) -> i32 {
    let now = sys::time_now() / DAY;
    let Some(sp) = sp else { return 0 };
    if sp.expire > 0 && now >= sp.expire {
        return 3;
    }
    if sp.lstchg == 0 && pw.passwd.as_deref() == Some(SHADOW_PASSWD_STRING) {
        return 1;
    }
    if sp.lstchg > 0 && sp.max >= 0 && sp.inact >= 0 && now >= addsl(&[sp.lstchg, sp.max, sp.inact]) {
        return 2;
    }
    if sp.lstchg == -1 || sp.max == -1 {
        return 0;
    }
    if now >= addsl(&[sp.lstchg, sp.max]) {
        return 1;
    }
    0
}
