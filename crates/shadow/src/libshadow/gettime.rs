//! `lib/gettime.c`: the time, or `$SOURCE_DATE_EPOCH`.

use crate::libshadow::atoi::strtoi_;
use crate::libshadow::shadowlog::fprintec;
use crate::msg;
use crate::sys;

/// `gettime()`.
pub fn gettime() -> i64 {
    let fallback = sys::time_now();
    let Some(sde) = sys::secure_getenv("SOURCE_DATE_EPOCH") else { return fallback };
    let (epoch, st) = strtoi_(&sde, 10, 0, fallback);
    if st != 0 {
        fprintec(&msg!("Environment variable $SOURCE_DATE_EPOCH: a2i(\"", &sde, "\")"), st);
        return fallback;
    }
    epoch
}
