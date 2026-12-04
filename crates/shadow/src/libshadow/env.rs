//! `lib/env.c`: `sanitize_env()`.

use crate::sys;

/// `forbid`: variables removed from the environment.
const FORBID: &[&[u8]] = &[
    b"_RLD_=",
    b"BASH_ENV=",
    b"ENV=",
    b"HOME=",
    b"IFS=",
    b"KRB_CONF=",
    b"LD_",
    b"LIBPATH=",
    b"MAIL=",
    b"NLSPATH=",
    b"PATH=",
    b"SHELL=",
    b"SHLIB_PATH=",
];

/// `noslash`: variables removed when their value has a `/`.
const NOSLASH: &[&[u8]] = &[b"LANG=", b"LANGUAGE=", b"LC_"];

/// `sanitize_env()`: two passes over `environ`, in place.
pub fn sanitize_env() {
    sys::environ_retain(|s| FORBID.iter().any(|b| s.starts_with(b)));
    sys::environ_retain(|s| NOSLASH.iter().any(|b| s.starts_with(b)) && s.contains(&b'/'));
}
