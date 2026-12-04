//! `lib/string/`: the splitting and spanning helpers the parsers use.

/// `strsep(&s, delim)` over a field list: split `s` at each byte of `delim`.
fn strsep_all(s: &[u8], delim: &[u8]) -> Vec<Vec<u8>> {
    s.split(|c| delim.contains(c)).map(|f| f.to_vec()).collect()
}

/// `strsep2arr_a(s, delim, a)` with `a` of `n` elements: `Some(fields)` only when `s`
/// has exactly `n` fields.
pub fn strsep2arr_exact(s: &[u8], delim: &[u8], n: usize) -> Option<Vec<Vec<u8>>> {
    let f = strsep_all(s, delim);
    if f.len() == n { Some(f) } else { None }
}

/// `strsep2arr(s, delim, n, a)`: the fields, or `None` (`E2BIG`) when there are more
/// than `n`.
pub fn strsep2arr(s: &[u8], delim: &[u8], n: usize) -> Option<Vec<Vec<u8>>> {
    let f = strsep_all(s, delim);
    if f.len() > n { None } else { Some(f) }
}

/// `astrsep2ls(s, delim, &n)`: every field (never fails short of memory).
pub fn astrsep2ls(s: &[u8], delim: &[u8]) -> Vec<Vec<u8>> {
    strsep_all(s, delim)
}

/// `stpsep(s, delim)`: cut `s` at the first byte of `delim` (C strings end at a NUL,
/// so so does the search); `true` when one was found.
pub fn stpsep(s: &mut Vec<u8>, delim: &[u8]) -> bool {
    match s.iter().position(|c| *c == 0 || delim.contains(c)) {
        Some(p) if s[p] != 0 => {
            s.truncate(p);
            true
        }
        _ => false,
    }
}

/// `stpspn(s, accept) - s`.
pub fn stpspn(s: &[u8], accept: &[u8]) -> usize {
    s.iter().position(|c| !accept.contains(c)).unwrap_or(s.len())
}

/// `stprspn(s, accept) - s`: where the trailing run of `accept` bytes starts.
pub fn stprspn(s: &[u8], accept: &[u8]) -> usize {
    s.iter().rposition(|c| !accept.contains(c)).map_or(0, |p| p + 1)
}

/// `strpbrk(s, set) != NULL`.
pub fn strpbrk(s: &[u8], set: &[u8]) -> bool {
    s.iter().any(|c| set.contains(c))
}

/// The bytes of `CTYPE_CNTRL_C`: 0x01 to 0x1F and 0x7F.
pub fn iscntrl_c(c: u8) -> bool {
    (0x01..=0x1f).contains(&c) || c == 0x7f
}

/// `strchriscntrl_c(s)`.
pub fn strchriscntrl_c(s: &[u8]) -> bool {
    s.iter().any(|&c| iscntrl_c(c))
}

/// `strisdigit_c(s)` (true for "").
pub fn strisdigit_c(s: &[u8]) -> bool {
    s.iter().all(u8::is_ascii_digit)
}

/// `strisprint_c(s)` (true for "").
pub fn strisprint_c(s: &[u8]) -> bool {
    s.iter().all(|&c| (0x20..0x7f).contains(&c))
}

/// A C string's view of `s`: up to the first NUL.
pub fn c_str(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}
