//! C's standard streams, as the programs use them: stdout buffered (by line on a
//! terminal, in blocks otherwise), stderr not, and stdin read through a buffer.
//!
//! The buffering shows when stdout and stderr go to the same terminal, and in which
//! output a child process (`nscd`) sees first, so it follows glibc's: `fflush()` and
//! `exit()` write out what's pending, a newline does on a terminal, and a full block
//! does otherwise.

use std::cell::RefCell;

use crate::sys;

/// glibc's buffer for a pipe or file (`st_blksize`, 4096 for pipes and most file
/// systems).
const BLOCK: usize = 4096;

#[derive(Debug, Default)]
struct Out {
    buf: Vec<u8>,
    /// `None` until the first write decides (glibc checks `isatty()` then).
    line: Option<bool>,
}

#[derive(Debug, Default)]
struct In {
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    error: bool,
}

thread_local! {
    static STDOUT: RefCell<Out> = RefCell::new(Out::default());
    static STDIN: RefCell<In> = RefCell::new(In::default());
}

fn write_all(fd: i32, mut b: &[u8]) {
    while !b.is_empty() {
        match sys::write(fd, b) {
            Ok(0) => return,
            Ok(n) => b = &b[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// `fputs(s, stdout)`, `printf()` with the text already formatted.
pub fn out(s: &[u8]) {
    STDOUT.with(|o| {
        let mut o = o.borrow_mut();
        let line = *o.line.get_or_insert_with(|| {
            // SAFETY: isatty takes no pointer.
            unsafe { libc::isatty(1) == 1 }
        });
        o.buf.extend_from_slice(s);
        if line {
            if let Some(p) = o.buf.iter().rposition(|&c| c == b'\n') {
                let rest = o.buf.split_off(p + 1);
                write_all(1, &o.buf);
                o.buf = rest;
            }
        } else if o.buf.len() >= BLOCK {
            let n = o.buf.len() / BLOCK * BLOCK;
            let rest = o.buf.split_off(n);
            write_all(1, &o.buf);
            o.buf = rest;
        }
    });
}

/// `puts(s)`.
pub fn puts(s: &[u8]) {
    let mut v = s.to_vec();
    v.push(b'\n');
    out(&v);
}

/// `fflush(stdout)`.
pub fn flush() {
    STDOUT.with(|o| {
        let mut o = o.borrow_mut();
        let b = std::mem::take(&mut o.buf);
        write_all(1, &b);
    });
}

/// What `exit()` flushes.
pub fn flush_all() {
    flush();
}

/// `fputs(s, stderr)`: unbuffered, one write per call.
pub fn err(s: &[u8]) {
    write_all(2, s);
}

/// `fgets(buf, size, stdin)`: up to `size - 1` bytes, through a newline. `None` at
/// end of file (or an error) with nothing read.
pub fn fgets(size: usize) -> Option<Vec<u8>> {
    STDIN.with(|i| {
        let mut i = i.borrow_mut();
        let mut line = Vec::new();
        while line.len() + 1 < size {
            if i.pos == i.buf.len() {
                if i.eof || i.error {
                    break;
                }
                let mut b = vec![0u8; BLOCK];
                match sys::read(0, &mut b) {
                    Ok(0) => {
                        i.eof = true;
                        break;
                    }
                    Ok(n) => {
                        b.truncate(n);
                        i.buf = b;
                        i.pos = 0;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        i.error = true;
                        break;
                    }
                }
            }
            let c = i.buf[i.pos];
            i.pos += 1;
            line.push(c);
            if c == b'\n' {
                break;
            }
        }
        if line.is_empty() { None } else { Some(line) }
    })
}
