//! `lib/atoi/`: `strtoi_()`, `strtou_()`, `strtou_noneg()`, the `a2i()` family and
//! `get_uid()`/`get_gid()`/`get_pid()`. The conversions themselves are glibc's
//! `strtoimax()`/`strtoumax()`.

use crate::sys;

/// `strtoi_(s, NULL, base, min, max, &status)`: the value, clamped to `[min, max]`,
/// and the status (0, `ECANCELED`, `ERANGE` or `ENOTSUP`).
pub fn strtoi_(s: &[u8], base: i32, min: i64, max: i64) -> (i64, i32) {
    if base != 0 && !(2..=36).contains(&base) {
        return (min.max(max.min(0)), libc::EINVAL);
    }
    let e = sys::errno();
    let (n, used, err) = sys::strtoimax_(s, base);
    let s = crate::sys::cstring(s).into_bytes();
    let status = if used == 0 {
        libc::ECANCELED
    } else if err == libc::ERANGE || n < min || n > max {
        libc::ERANGE
    } else if used != s.len() {
        libc::ENOTSUP
    } else {
        0
    };
    sys::set_errno(e);
    (min.max(max.min(n)), status)
}

/// `strtou_(s, NULL, base, min, max, &status)`.
pub fn strtou_(s: &[u8], base: i32, min: u64, max: u64) -> (u64, i32) {
    if base != 0 && !(2..=36).contains(&base) {
        return (min, libc::EINVAL);
    }
    let e = sys::errno();
    let (n, used, err) = sys::strtoumax_(s, base);
    let s = crate::sys::cstring(s).into_bytes();
    let status = if used == 0 {
        libc::ECANCELED
    } else if err == libc::ERANGE || n < min || n > max {
        libc::ERANGE
    } else if used != s.len() {
        libc::ENOTSUP
    } else {
        0
    };
    sys::set_errno(e);
    (min.max(max.min(n)), status)
}

/// `strtou_noneg()`: `strtou_()`, but a negative number is out of range rather than
/// wrapped around.
pub fn strtou_noneg(s: &[u8], base: i32, min: u64, max: u64) -> (u64, i32) {
    let (v, st) = strtoi_(s, base, 0, 1);
    if v == 0 && st == libc::ERANGE {
        return (min, libc::ERANGE);
    }
    strtou_(s, base, min, max)
}

/// `a2i()` for signed types: `Ok(value)`, or `Err(status)` (errno is set to it, as
/// the macro does).
fn a2s(s: &[u8], base: i32, min: i64, max: i64) -> Result<i64, i32> {
    let (v, st) = strtoi_(s, base, min, max);
    if st != 0 {
        sys::set_errno(st);
        return Err(st);
    }
    Ok(v)
}

/// `a2i()` for unsigned types.
fn a2u(s: &[u8], base: i32, min: u64, max: u64) -> Result<u64, i32> {
    let (v, st) = strtou_noneg(s, base, min, max);
    if st != 0 {
        sys::set_errno(st);
        return Err(st);
    }
    Ok(v)
}

/// `a2sl(&n, s, NULL, base, min, max)`.
pub fn a2sl(s: &[u8], base: i32, min: i64, max: i64) -> Result<i64, i32> {
    a2s(s, base, min, max)
}

/// `a2si(&n, s, NULL, base, min, max)`.
pub fn a2si(s: &[u8], base: i32, min: i32, max: i32) -> Result<i32, i32> {
    a2s(s, base, i64::from(min), i64::from(max)).map(|v| v as i32)
}

/// `a2ui(&n, s, NULL, base, min, max)`.
pub fn a2ui(s: &[u8], base: i32, min: u32, max: u32) -> Result<u32, i32> {
    a2u(s, base, u64::from(min), u64::from(max)).map(|v| v as u32)
}

/// `str2sl(&n, s)`: base 0, the whole range of `long`.
pub fn str2sl(s: &[u8]) -> Result<i64, i32> {
    a2s(s, 0, i64::MIN, i64::MAX)
}

/// `str2ul(&n, s)`: base 0, the whole range of `unsigned long`.
pub fn str2ul(s: &[u8]) -> Result<u64, i32> {
    a2u(s, 0, 0, u64::MAX)
}

/// `get_uid()`: base 10, `0` to `(uid_t) -1`.
pub fn get_uid(s: &[u8]) -> Result<u32, i32> {
    a2u(s, 10, 0, u64::from(u32::MAX)).map(|v| v as u32)
}

/// `get_gid()`.
pub fn get_gid(s: &[u8]) -> Result<u32, i32> {
    get_uid(s)
}

/// `get_pid()`: base 10, `1` to `INT_MAX`.
pub fn get_pid(s: &[u8]) -> Result<i32, i32> {
    a2s(s, 10, 1, i64::from(i32::MAX)).map(|v| v as i32)
}
