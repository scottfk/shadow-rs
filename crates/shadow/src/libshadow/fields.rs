//! `lib/fields.c`.

use crate::libshadow::stdio;
use crate::libshadow::strtok::{c_str, stprspn, stpspn, strchriscntrl_c, strisprint_c, strpbrk};

/// `valid_field()`: -1 for a null field or one with an `illegal` or control
/// character, 1 for one with bytes outside ASCII, 0 otherwise.
pub fn valid_field(field: Option<&[u8]>, illegal: &[u8]) -> i32 {
    let Some(f) = field else { return -1 };
    let f = c_str(f);
    if strpbrk(f, illegal) || strchriscntrl_c(f) {
        return -1;
    }
    if f.is_empty() || strisprint_c(f) {
        return 0;
    }
    1
}

/// `change_field()`: prompt with the current value; a non-empty answer, trimmed,
/// replaces it.
pub fn change_field(buf: &mut Vec<u8>, maxsize: usize, prompt: &[u8]) {
    let mut p = b"\t".to_vec();
    p.extend_from_slice(prompt);
    p.extend_from_slice(b" [");
    p.extend_from_slice(c_str(buf));
    p.extend_from_slice(b"]: ");
    stdio::out(&p);
    stdio::flush();
    let Some(newf) = stdio::fgets(maxsize.min(200)) else { return };
    let newf = c_str(&newf).to_vec();
    let Some(nl) = newf.iter().position(|&c| c == b'\n') else { return };
    let newf = &newf[..nl];
    if !newf.is_empty() {
        let end = stprspn(newf, b" \t");
        let s = stpspn(&newf[..end], b" \t");
        *buf = newf[s..end].to_vec();
    }
}
