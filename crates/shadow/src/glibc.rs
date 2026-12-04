//! The parts of glibc 2.44 that read and write the account files, which C shadow calls
//! on `FILE` streams: `putpwent()`, `putspent()`, `putgrent()`, `putsgent()`,
//! `sgetspent()`, `sgetsgent()`, and `fgetpwent()`, `fgetspent()`, `fgetgrent()` (the
//! `--prefix` lookups). The line parsers follow `nss/nss_files/files-parse.c` and the
//! `LINE_PARSER` bodies of `files-pwd.c`, `files-grp.c`, `sgetspent_r.c` and
//! `sgetsgent_r.c`; the line reader follows `nss_readline.c`.
//!
//! These take and give lines without their newline; the C string a line is to C ends
//! at its first NUL, and so does every parse here.

use crate::libshadow::strtok::c_str;
use crate::sys;

/// `struct passwd`. Only glibc's parser leaves fields null (for `+`/`-` lines).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Passwd {
    pub name: Vec<u8>,
    pub passwd: Option<Vec<u8>>,
    pub uid: u32,
    pub gid: u32,
    pub gecos: Option<Vec<u8>>,
    pub dir: Option<Vec<u8>>,
    pub shell: Option<Vec<u8>>,
}

/// `struct spwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spwd {
    pub namp: Vec<u8>,
    pub pwdp: Option<Vec<u8>>,
    pub lstchg: i64,
    pub min: i64,
    pub max: i64,
    pub warn: i64,
    pub inact: i64,
    pub expire: i64,
    pub flag: u64,
}

/// `struct group`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    pub name: Vec<u8>,
    pub passwd: Option<Vec<u8>>,
    pub gid: u32,
    pub mem: Option<Vec<Vec<u8>>>,
}

/// `struct sgrp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sgrp {
    pub namp: Vec<u8>,
    pub passwd: Option<Vec<u8>>,
    pub adm: Option<Vec<Vec<u8>>>,
    pub mem: Option<Vec<Vec<u8>>>,
}

/// `__nss_valid_field()`: no `:` or newline (null is valid).
fn valid_field(f: Option<&[u8]>) -> bool {
    f.is_none_or(|f| !c_str(f).iter().any(|c| b":\n".contains(c)))
}

/// `__nss_valid_list_field()`: no `:`, newline or `,` in any member.
fn valid_list_field(l: Option<&[Vec<u8>]>) -> bool {
    l.is_none_or(|l| l.iter().all(|m| !c_str(m).iter().any(|c| b":\n,".contains(c))))
}

/// `_S(x)`: null as "".
fn s(f: &Option<Vec<u8>>) -> &[u8] {
    f.as_deref().map_or(&b""[..], c_str)
}

/// `putpwent()`: the line it writes (with its newline), or `None` (`EINVAL`).
pub fn putpwent(p: &Passwd) -> Option<Vec<u8>> {
    if !valid_field(Some(&p.name))
        || !valid_field(p.passwd.as_deref())
        || !valid_field(p.dir.as_deref())
        || !valid_field(p.shell.as_deref())
    {
        sys::set_errno(libc::EINVAL);
        return None;
    }
    // __nss_rewrite_field(): ':' and '\n' in the GECOS field become spaces.
    let gecos: Vec<u8> = s(&p.gecos).iter().map(|&c| if c == b':' || c == b'\n' { b' ' } else { c }).collect();
    let name = c_str(&p.name);
    let mut v = Vec::new();
    v.extend_from_slice(name);
    v.push(b':');
    v.extend_from_slice(s(&p.passwd));
    v.push(b':');
    if !(name.first() == Some(&b'+') || name.first() == Some(&b'-')) {
        v.extend_from_slice(p.uid.to_string().as_bytes());
        v.push(b':');
        v.extend_from_slice(p.gid.to_string().as_bytes());
    } else {
        v.push(b':');
    }
    v.push(b':');
    v.extend_from_slice(&gecos);
    v.push(b':');
    v.extend_from_slice(s(&p.dir));
    v.push(b':');
    v.extend_from_slice(s(&p.shell));
    v.push(b'\n');
    Some(v)
}

/// `putspent()`: the line, or `None` (`EINVAL`).
pub fn putspent(p: &Spwd) -> Option<Vec<u8>> {
    if !valid_field(Some(&p.namp)) || !valid_field(p.pwdp.as_deref()) {
        sys::set_errno(libc::EINVAL);
        return None;
    }
    let mut v = Vec::new();
    v.extend_from_slice(c_str(&p.namp));
    v.push(b':');
    v.extend_from_slice(s(&p.pwdp));
    v.push(b':');
    for n in [p.lstchg, p.min, p.max, p.warn, p.inact, p.expire] {
        if n != -1 {
            v.extend_from_slice(n.to_string().as_bytes());
        }
        v.push(b':');
    }
    if p.flag != u64::MAX {
        // Printed with "%ld", as glibc does; a flag read from the file is at most
        // 0xffffffff (strtou32() clamps it), so it never comes out negative.
        v.extend_from_slice((p.flag as i64).to_string().as_bytes());
    }
    v.push(b'\n');
    Some(v)
}

fn join(l: &Option<Vec<Vec<u8>>>) -> Vec<u8> {
    let mut v = Vec::new();
    if let Some(l) = l {
        for (i, m) in l.iter().enumerate() {
            if i > 0 {
                v.push(b',');
            }
            v.extend_from_slice(c_str(m));
        }
    }
    v
}

/// `putgrent()`: the line, or `None` (`EINVAL`).
pub fn putgrent(g: &Group) -> Option<Vec<u8>> {
    if !valid_field(Some(&g.name)) || !valid_field(g.passwd.as_deref()) || !valid_list_field(g.mem.as_deref()) {
        sys::set_errno(libc::EINVAL);
        return None;
    }
    let name = c_str(&g.name);
    let mut v = Vec::new();
    v.extend_from_slice(name);
    v.push(b':');
    v.extend_from_slice(s(&g.passwd));
    v.push(b':');
    if !(name.first() == Some(&b'+') || name.first() == Some(&b'-')) {
        v.extend_from_slice(g.gid.to_string().as_bytes());
    }
    v.push(b':');
    v.extend_from_slice(&join(&g.mem));
    v.push(b'\n');
    Some(v)
}

/// `putsgent()`: the line, or `None` (`EINVAL`).
pub fn putsgent(g: &Sgrp) -> Option<Vec<u8>> {
    if !valid_field(Some(&g.namp))
        || !valid_field(g.passwd.as_deref())
        || !valid_list_field(g.adm.as_deref())
        || !valid_list_field(g.mem.as_deref())
    {
        sys::set_errno(libc::EINVAL);
        return None;
    }
    let mut v = Vec::new();
    v.extend_from_slice(c_str(&g.namp));
    v.push(b':');
    v.extend_from_slice(s(&g.passwd));
    v.push(b':');
    v.extend_from_slice(&join(&g.adm));
    v.push(b':');
    v.extend_from_slice(&join(&g.mem));
    v.push(b'\n');
    Some(v)
}

/// A line being parsed, as `files-parse.c`'s `line` pointer walks it.
#[derive(Debug)]
struct Line<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Line<'a> {
    /// `LINE_PARSER`'s start: the C string, cut at the first newline.
    fn new(line: &'a [u8]) -> Line<'a> {
        let b = c_str(line);
        let b = &b[..b.iter().position(|&c| c == b'\n').unwrap_or(b.len())];
        Line { b, pos: 0 }
    }

    fn cur(&self) -> u8 {
        self.b.get(self.pos).copied().unwrap_or(0)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.b.len()
    }

    /// `STRING_FIELD(variable, ISCOLON, 0)`.
    fn string_field(&mut self) -> Vec<u8> {
        let start = self.pos;
        while !self.at_end() && self.cur() != b':' {
            self.pos += 1;
        }
        let f = self.b[start..self.pos].to_vec();
        if !self.at_end() {
            self.pos += 1;
        }
        f
    }

    /// `strtou32()` at the current position: the value and the end.
    fn strtou32(&self) -> (u32, usize) {
        let (v, used, _) = sys::strtoul_(&self.b[self.pos..], 10);
        let v = if v > 0xffff_ffff { 0xffff_ffff } else { v as u32 };
        (v, self.pos + used)
    }

    /// `INT_FIELD(variable, ISCOLON, 0, 10, ...)`: `None` makes the parse fail.
    fn int_field(&mut self) -> Option<u32> {
        let (v, end) = self.strtou32();
        if end == self.pos {
            return None;
        }
        self.after_number(end, true).then_some(v)
    }

    /// `INT_FIELD_MAYBE_NULL(variable, terminator, 0, 10, ..., default)`: `Some(None)`
    /// is the default; `None` makes the parse fail.
    fn int_field_maybe_null(&mut self, colon: bool) -> Option<Option<u32>> {
        if self.at_end() {
            return None;
        }
        let (v, end) = self.strtou32();
        let got = (end != self.pos).then_some(v);
        self.after_number(end, colon).then_some(got)
    }

    fn after_number(&mut self, end: usize, colon: bool) -> bool {
        let c = self.b.get(end).copied().unwrap_or(0);
        if colon && c == b':' {
            self.pos = end + 1;
            true
        } else if c != 0 {
            false
        } else {
            self.pos = end;
            true
        }
    }

    /// `parse_list(&line, ..., terminator_c, ...)` with `,` between members.
    fn parse_list(&mut self, terminator: u8) -> Vec<Vec<u8>> {
        let mut list = Vec::new();
        loop {
            if self.at_end() {
                break;
            }
            if self.cur() == terminator {
                self.pos += 1;
                break;
            }
            while sys::isspace(self.cur()) && !self.at_end() {
                self.pos += 1;
            }
            let elt = self.pos;
            loop {
                let c = self.cur();
                if self.at_end() || c == terminator || c == b',' {
                    if self.pos > elt {
                        list.push(self.b[elt..self.pos].to_vec());
                    }
                    if !self.at_end() {
                        self.pos += 1;
                        if c == terminator {
                            return list;
                        }
                    }
                    break;
                }
                self.pos += 1;
            }
        }
        list
    }
}

fn nis(name: &[u8]) -> bool {
    matches!(name.first(), Some(b'+') | Some(b'-'))
}

/// The `files-pwd.c` parser.
pub fn parse_pwent(line: &[u8]) -> Option<Passwd> {
    let mut l = Line::new(line);
    let name = l.string_field();
    if l.at_end() && nis(&name) {
        return Some(Passwd { name, ..Default::default() });
    }
    let passwd = l.string_field();
    let (uid, gid) = if nis(&name) {
        (l.int_field_maybe_null(true)?.unwrap_or(0), l.int_field_maybe_null(true)?.unwrap_or(0))
    } else {
        (l.int_field()?, l.int_field()?)
    };
    let gecos = l.string_field();
    let dir = l.string_field();
    let shell = l.b[l.pos..].to_vec();
    Some(Passwd { name, passwd: Some(passwd), uid, gid, gecos: Some(gecos), dir: Some(dir), shell: Some(shell) })
}

/// `(long int) (int) n`, or `-1` for the default.
fn as_long(v: Option<u32>) -> i64 {
    v.map_or(-1, |n| i64::from(n as i32))
}

/// The `sgetspent_r.c` parser (also `fgetspent()`'s).
pub fn parse_spent(line: &[u8]) -> Option<Spwd> {
    let mut l = Line::new(line);
    let namp = l.string_field();
    if l.at_end() && nis(&namp) {
        return Some(Spwd {
            namp,
            pwdp: None,
            lstchg: 0,
            min: 0,
            max: 0,
            warn: -1,
            inact: -1,
            expire: -1,
            flag: u64::MAX,
        });
    }
    let pwdp = l.string_field();
    let lstchg = as_long(l.int_field_maybe_null(true)?);
    let min = as_long(l.int_field_maybe_null(true)?);
    let max = as_long(l.int_field_maybe_null(true)?);
    while !l.at_end() && sys::isspace(l.cur()) {
        l.pos += 1;
    }
    let mut sp = Spwd { namp, pwdp: Some(pwdp), lstchg, min, max, warn: -1, inact: -1, expire: -1, flag: u64::MAX };
    if !l.at_end() {
        sp.warn = as_long(l.int_field_maybe_null(true)?);
        sp.inact = as_long(l.int_field_maybe_null(true)?);
        sp.expire = as_long(l.int_field_maybe_null(true)?);
        if !l.at_end() {
            sp.flag = l.int_field_maybe_null(false)?.map_or(u64::MAX, u64::from);
        }
    }
    Some(sp)
}

/// `sgetspent()`.
pub fn sgetspent(line: &[u8]) -> Option<Spwd> {
    parse_spent(line)
}

/// The `files-grp.c` parser.
pub fn parse_grent(line: &[u8]) -> Option<Group> {
    let mut l = Line::new(line);
    let name = l.string_field();
    let (passwd, gid) = if l.at_end() && nis(&name) {
        (None, 0)
    } else {
        let passwd = l.string_field();
        let gid = if nis(&name) { l.int_field_maybe_null(true)?.unwrap_or(0) } else { l.int_field()? };
        (Some(passwd), gid)
    };
    let mem = l.parse_list(0);
    Some(Group { name, passwd, gid, mem: Some(mem) })
}

/// The `sgetsgent_r.c` parser.
pub fn sgetsgent(line: &[u8]) -> Option<Sgrp> {
    let mut l = Line::new(line);
    let namp = l.string_field();
    let (passwd, adm) = if l.at_end() && nis(&namp) {
        (None, None)
    } else {
        let passwd = l.string_field();
        (Some(passwd), Some(l.parse_list(b':')))
    };
    let mem = l.parse_list(0);
    Some(Sgrp { namp, passwd, adm, mem: Some(mem) })
}

/// `__nss_readline()` over the lines of a file: each line as the parsers get it, with
/// leading white space taken off and empty and `#` lines skipped.
///
/// QUIRK (glibc): the leading white space is taken off with `memmove(buf, p,
/// strlen(p))`, which doesn't move the NUL, so the old end of the line is still there
/// after the moved text. A line that ends with a newline is cut there by the parser
/// anyway; an indented last line without one gets its end repeated: `"  ab"` reads
/// as `"abab"`.
pub fn nss_lines(content: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for raw in content.split_inclusive(|&c| c == b'\n') {
        let mut buf = raw.to_vec();
        buf.push(0);
        let mut p = 0;
        while buf[p] != 0 && sys::isspace(buf[p]) {
            p += 1;
        }
        if buf[p] == 0 || buf[p] == b'#' {
            continue;
        }
        if p != 0 {
            let n = c_str(&buf[p..]).len();
            buf.copy_within(p..p + n, 0);
        }
        out.push(c_str(&buf).to_vec());
    }
    out
}

/// `fgetpwent()` over a whole file, as the `--prefix` lookups loop over it: the
/// entries that parse (malformed lines are skipped).
pub fn fgetpwents(content: &[u8]) -> impl Iterator<Item = Passwd> {
    nss_lines(content).into_iter().filter_map(|l| parse_pwent(&l))
}

/// `fgetspent()` over a whole file.
pub fn fgetspents(content: &[u8]) -> impl Iterator<Item = Spwd> {
    nss_lines(content).into_iter().filter_map(|l| parse_spent(&l))
}

/// `fgetgrent()` over a whole file.
pub fn fgetgrents(content: &[u8]) -> impl Iterator<Item = Group> {
    nss_lines(content).into_iter().filter_map(|l| parse_grent(&l))
}
