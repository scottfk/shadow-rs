//! `lib/chkname.c`: user, group and UPN name checks.

use crate::libshadow::defines::LOGIN_NAME_MAX;
use crate::libshadow::strtok::{c_str, strchriscntrl_c, strisdigit_c};
use crate::sys;

const DOMAIN_MAXLEN: usize = 255;
const LABEL_MAXLEN: usize = 63;

/// `is_valid_name()`.
fn is_valid_name(name: &[u8], badnames: bool) -> bool {
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.first() == Some(&b'-')
        || name.iter().any(|c| b" \"#',/:;".contains(c))
        || strchriscntrl_c(name)
        || strisdigit_c(name)
    {
        sys::set_errno(libc::EINVAL);
        return false;
    }
    if badnames {
        return true;
    }
    let ok_first = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'.';
    if !ok_first(name[0]) {
        sys::set_errno(libc::EILSEQ);
        return false;
    }
    for i in 1..name.len() {
        let c = name[i];
        let last_dollar = c == b'$' && i == name.len() - 1;
        if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' || last_dollar) {
            sys::set_errno(libc::EILSEQ);
            return false;
        }
    }
    true
}

/// `is_valid_user_name()`.
pub fn is_valid_user_name(name: &[u8], badnames: bool) -> bool {
    let name = c_str(name);
    if name.len() >= LOGIN_NAME_MAX {
        sys::set_errno(libc::EOVERFLOW);
        return false;
    }
    is_valid_name(name, badnames)
}

/// `is_valid_group_name()` (`GROUP_NAME_MAX_LENGTH` is 0 here: no limit).
pub fn is_valid_group_name(name: &[u8]) -> bool {
    is_valid_name(c_str(name), false)
}

const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// `is_valid_domain_label()`.
fn is_valid_domain_label(label: &[u8]) -> bool {
    if label.len() > LABEL_MAXLEN {
        sys::set_errno(libc::EOVERFLOW);
        return false;
    }
    // strspn(label, ALPHA) == 0, or strrcspn(label, "-") == 0 (it ends in '-').
    if !label.first().is_some_and(|c| ALPHA.contains(c)) || label.last().is_none_or(|&c| c == b'-') {
        sys::set_errno(libc::EINVAL);
        return false;
    }
    if !label.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-') {
        sys::set_errno(libc::EINVAL);
        return false;
    }
    true
}

/// `is_valid_domain_name()`.
fn is_valid_domain_name(domain: &[u8]) -> bool {
    // strcspn(domain, ".") == 0: empty, or starting with a dot.
    if domain.first().is_none_or(|&c| c == b'.') {
        sys::set_errno(libc::EINVAL);
        return false;
    }
    // strrcspn(domain, "."): the length of the trailing run without a dot.
    let no_root = domain.last() != Some(&b'.');
    if domain.len() + usize::from(no_root) > DOMAIN_MAXLEN {
        sys::set_errno(libc::EOVERFLOW);
        return false;
    }
    let labels: Vec<&[u8]> = domain.split(|&c| c == b'.').collect();
    for (i, l) in labels.iter().enumerate() {
        if i == labels.len() - 1 && l.is_empty() {
            break;
        }
        if !is_valid_domain_label(l) {
            return false;
        }
    }
    true
}

/// `is_valid_upn()`: `user@domain`.
pub fn is_valid_upn(upn: &[u8], badnames: bool) -> bool {
    let upn = c_str(upn);
    if upn.len() >= LOGIN_NAME_MAX + 1 + DOMAIN_MAXLEN {
        sys::set_errno(libc::EOVERFLOW);
        return false;
    }
    let Some(at) = upn.iter().position(|&c| c == b'@') else {
        sys::set_errno(libc::EINVAL);
        return false;
    };
    is_valid_user_name(&upn[..at], badnames) && is_valid_domain_name(&upn[at + 1..])
}
