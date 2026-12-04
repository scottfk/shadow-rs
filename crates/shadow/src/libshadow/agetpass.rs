//! `lib/agetpass.c`: read a password, from the terminal or from stdin.

use crate::sys;

/// `PASS_MAX`: `BUFSIZ - 1`.
pub const PASS_MAX: usize = 8192 - 1;

/// A password, cleared when dropped (`erase_pass()`).
#[derive(Debug, Default)]
pub struct Pass(pub Vec<u8>);

impl Drop for Pass {
    fn drop(&mut self) {
        sys::zero(&mut self.0);
    }
}

/// `agetpass_internal()`: through `readpassphrase()` into `PASS_MAX + 2` bytes; a
/// password that fills them is too long (`ENOBUFS`).
fn agetpass_internal(prompt: &[u8], flags: i32) -> Option<Pass> {
    let mut got = sys::readpassphrase(prompt, PASS_MAX + 2, flags)?;
    // strlen(): the password ends at the first NUL typed.
    let len = got.iter().position(|&c| c == 0).unwrap_or(got.len());
    if len == PASS_MAX + 1 {
        sys::zero(&mut got);
        sys::set_errno(libc::ENOBUFS);
        return None;
    }
    let p = Pass(got[..len].to_vec());
    sys::zero(&mut got);
    Some(p)
}

/// `agetpass(prompt)`: from the terminal, which is required.
pub fn agetpass(prompt: &[u8]) -> Option<Pass> {
    agetpass_internal(prompt, sys::RPP_REQUIRE_TTY)
}

/// `agetpass_stdin()`.
pub fn agetpass_stdin() -> Option<Pass> {
    agetpass_internal(b"", sys::RPP_STDIN)
}
