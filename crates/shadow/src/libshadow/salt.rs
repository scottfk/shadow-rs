//! `lib/salt.c` and `lib/csrand.c`: the setting `crypt()` gets for a new password,
//! from `ENCRYPT_METHOD` and its rounds, through libxcrypt's `crypt_gensalt()`.

use crate::libshadow::getdef::{getdef_long, getdef_num, getdef_str};
use crate::libshadow::shadowlog::log;
use crate::msg;
use crate::sys;

const BCRYPT_ROUNDS_DEFAULT: u64 = 13;
const B_ROUNDS_MIN: u64 = 4;
const B_ROUNDS_MAX: u64 = 31;
const SHA_ROUNDS_DEFAULT: u64 = 5000;
const SHA_ROUNDS_MIN: u64 = 1000;
const SHA_ROUNDS_MAX: u64 = 999_999_999;
const Y_COST_DEFAULT: u64 = 5;
const Y_COST_MIN: u64 = 1;
const Y_COST_MAX: u64 = 11;

/// `csrand()`: eight bytes of `getentropy()`.
fn csrand() -> u64 {
    let mut b = [0u8; 8];
    if sys::getentropy(&mut b) {
        return u64::from_ne_bytes(b);
    }
    log(b"Unable to obtain random bytes.\n");
    sys::exit(1);
}

/// `csrand_uniform()`.
fn csrand_uniform(n: u64) -> u64 {
    if n == 0 || n > u64::from(u32::MAX) {
        // csrand_uniform_slow()
        let max = n.wrapping_sub(1);
        let mask = bit_ceil_wrap(n).wrapping_sub(1);
        loop {
            let r = csrand() & mask;
            if r <= max {
                return r;
            }
        }
    }
    // csrand_uniform32(): Lemire's method.
    let n = n as u32;
    let bound = n.wrapping_neg() % n;
    loop {
        let r = u64::from(csrand() as u32);
        let mult = r * u64::from(n);
        if (mult as u32) >= bound {
            return mult >> 32;
        }
    }
}

/// `bit_ceil_wrapul()`: the smallest power of two not below `n`, 0 when there is none.
fn bit_ceil_wrap(n: u64) -> u64 {
    if n <= 1 { 1 } else { n.checked_next_power_of_two().unwrap_or(0) }
}

/// `csrand_interval(min, max)`.
fn csrand_interval(min: u64, max: u64) -> u64 {
    csrand_uniform(max.wrapping_sub(min).wrapping_add(1)).wrapping_add(min)
}

/// `SHA_get_salt_rounds()` / `BCRYPT_get_salt_rounds()` with no preference: from
/// the `*_MIN_ROUNDS`/`*_MAX_ROUNDS` keys.
fn rounds_from_defs(min_key: &str, max_key: &str, default: u64) -> u64 {
    let mut min_rounds = getdef_long(min_key, -1);
    let mut max_rounds = getdef_long(max_key, -1);
    if min_rounds == -1 && max_rounds == -1 {
        return default;
    }
    if min_rounds == -1 {
        min_rounds = max_rounds;
    }
    if max_rounds == -1 {
        max_rounds = min_rounds;
    }
    if min_rounds > max_rounds {
        max_rounds = min_rounds;
    }
    csrand_interval(min_rounds as u64, max_rounds as u64)
}

/// `crypt_make_salt(NULL, NULL)`: the method from `ENCRYPT_METHOD` (SHA512 if unset).
pub fn crypt_make_salt() -> Vec<u8> {
    let method = getdef_str("ENCRYPT_METHOD").unwrap_or_else(|| b"SHA512".to_vec());
    let sha = |c: u8| -> (Vec<u8>, u64) {
        let mut r = vec![b'$', c, b'$'];
        let rounds = rounds_from_defs("SHA_CRYPT_MIN_ROUNDS", "SHA_CRYPT_MAX_ROUNDS", SHA_ROUNDS_DEFAULT)
            .clamp(SHA_ROUNDS_MIN, SHA_ROUNDS_MAX);
        if rounds != SHA_ROUNDS_DEFAULT {
            r.extend_from_slice(format!("rounds={rounds}$").as_bytes());
        }
        (r, rounds)
    };
    let (result, rounds) = match method.as_slice() {
        b"SHA256" => sha(b'5'),
        b"BCRYPT" => {
            let rounds = rounds_from_defs("BCRYPT_MIN_ROUNDS", "BCRYPT_MAX_ROUNDS", BCRYPT_ROUNDS_DEFAULT)
                .clamp(B_ROUNDS_MIN, B_ROUNDS_MAX);
            let mut r = b"$2b$".to_vec();
            r.extend_from_slice(format!("{rounds:02}$").as_bytes());
            (r, rounds)
        }
        b"YESCRYPT" => {
            // getdef_num() is -1 to INT_MAX; -1 becomes ULONG_MAX, clamped to the max.
            let cost = (i64::from(getdef_num("YESCRYPT_COST_FACTOR", Y_COST_DEFAULT as i32)) as u64)
                .clamp(Y_COST_MIN, Y_COST_MAX);
            let mut r = b"$y$j".to_vec();
            r.push(if cost < 3 {
                0x36 + cost as u8
            } else if cost < 6 {
                0x34 + cost as u8
            } else {
                0x3b + cost as u8
            });
            r.extend_from_slice(if cost >= 3 { b"T" } else { b"5" });
            r.push(b'$');
            (r, cost)
        }
        b"SHA512" => sha(b'6'),
        _ => {
            log(&msg!("Invalid ENCRYPT_METHOD value: '", &method, "'.\nDefaulting to SHA512.\n"));
            sha(b'6')
        }
    };
    match sys::crypt_gensalt_(&result, rounds) {
        Some(s) => s,
        None => {
            log(&msg!(
                "Unable to generate a salt from setting \"",
                &result,
                "\", check your settings in ENCRYPT_METHOD and the corresponding configuration for your selected hash method.\n"
            ));
            sys::exit(1);
        }
    }
}
