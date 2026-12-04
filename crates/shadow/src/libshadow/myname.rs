//! `lib/myname.c`: `get_my_pwent()`.

use crate::glibc::Passwd;
use crate::libshadow::xget::{xgetpwnam, xgetpwuid};
use crate::sys;

/// `get_my_pwent()`: the login name's entry if its uid is the real uid, else the real
/// uid's.
pub fn get_my_pwent() -> Option<Passwd> {
    let cp = sys::getlogin();
    let ruid = sys::getuid();
    if let Some(cp) = cp
        && !cp.is_empty()
        && let Some(pw) = xgetpwnam(&cp)
        && pw.uid == ruid
    {
        return Some(pw);
    }
    xgetpwuid(ruid)
}
