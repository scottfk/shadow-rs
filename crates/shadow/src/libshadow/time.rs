//! `lib/strtoday.c` and `lib/time/day_to_str.h`: days since the Epoch to and from
//! text.

use crate::libshadow::atoi::str2sl;
use crate::libshadow::defines::DAY;
use crate::sys;

/// `strtoday()`: a number of days, or a `YYYY-MM-DD` date; -1 for "" and -2 for
/// anything else that doesn't parse.
pub fn strtoday(s: &[u8]) -> i64 {
    if s.is_empty() {
        return -1;
    }
    if let Ok(d) = str2sl(s) {
        return d;
    }
    let d = get_date(s);
    if d == -1 { -2 } else { d }
}

/// `get_date()`: `strptime(s, "%Y-%m-%d")` into the Epoch's `struct tm`, all of `s`
/// used.
fn get_date(s: &[u8]) -> i64 {
    let Some(mut tm) = sys::gmtime(0) else { return -1 };
    match sys::strptime(s, "%Y-%m-%d", &mut tm) {
        Some(rest) if rest.is_empty() => {}
        _ => return -1,
    }
    let t = sys::timegm(&mut tm);
    if t == -1 {
        return -1;
    }
    t / DAY
}

/// `day * DAY` as `time_t`, `None` on overflow (`__builtin_mul_overflow`).
pub fn day_to_time(day: i64) -> Option<i64> {
    day.checked_mul(DAY)
}

/// `day_to_str()`: "never", "future", or `%F`.
pub fn day_to_str(size: usize, day: i64) -> Vec<u8> {
    let cut = |s: &[u8]| s[..s.len().min(size - 1)].to_vec();
    if day < 0 {
        return cut(b"never");
    }
    let Some(date) = day_to_time(day) else { return cut(b"future") };
    let Some(tm) = sys::gmtime(date) else { return cut(b"future") };
    sys::strftime(size, "%F", &tm).unwrap_or_else(|| cut(b"future"))
}
