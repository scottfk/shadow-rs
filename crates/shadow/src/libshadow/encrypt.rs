//! `lib/encrypt.c`: `pw_encrypt()`.

use crate::libshadow::shadowlog::log;
use crate::msg;
use crate::sys;

/// `pw_encrypt(clear, salt)`: `crypt()`, refusing a DES-length result for a `$`
/// method (libcrypt not supporting it).
pub fn pw_encrypt(clear: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    let cp = sys::crypt_(clear, salt)?;
    if salt.starts_with(b"$") && cp.len() <= 13 {
        let method: Vec<u8> = match salt.get(1).copied().unwrap_or(0) {
            b'1' => b"MD5".to_vec(),
            b'2' => b"BCRYPT".to_vec(),
            b'5' => b"SHA256".to_vec(),
            b'6' => b"SHA512".to_vec(),
            b'y' => b"YESCRYPT".to_vec(),
            c => {
                // nummethod "$x$" with salt[1] put in.
                let mut v = b"$x$".to_vec();
                v[1] = c;
                crate::libshadow::strtok::c_str(&v).to_vec()
            }
        };
        log(&msg!("crypt method not supported by libcrypt? (", method, ")\n"));
        sys::set_errno(libc::EINVAL);
        return None;
    }
    Some(cp)
}
