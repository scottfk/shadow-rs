//! shadow-rs: the setuid and setgid tools of shadow 4.20.4, ported to Rust.
//!
//! [`libshadow`] follows upstream's `lib/`, [`glibc`] holds the parts of glibc 2.44
//! that read and write the account files (C shadow calls them through `FILE`
//! streams), and [`sys`] every call into C. The programs are in `src/bin/`.

pub mod glibc;
pub mod libshadow;
pub mod sys;
