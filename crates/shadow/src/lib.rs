//! shadow-rs: the setuid and setgid tools of shadow 4.20.4, ported to Rust.
//!
//! [`libshadow`] follows upstream's `lib/`, [`glibc`] holds the parts of glibc 2.44
//! that read and write the account files (C shadow calls them through `FILE`
//! streams), and [`sys`] every call into C. The programs are in `src/bin/`.

/// The program's entry point, as C's: `main()` is called by glibc directly, without
/// the Rust runtime's start-up. That start-up sets SIGPIPE to ignored (which the
/// programs that exec a shell or command would pass on) and reopens closed standard
/// descriptors on `/dev/null` (which would change the descriptors the program gets);
/// C does neither. Use with `#![cfg_attr(not(test), no_main)]`: `shadow::c_main!(main);`
/// (the unit-test build of a binary keeps the test harness's own `main`).
#[macro_export]
macro_rules! c_main {
    ($f:path) => {
        #[cfg(not(test))]
        #[unsafe(export_name = "main")]
        extern "C" fn c_main(_argc: core::ffi::c_int, _argv: *const *const core::ffi::c_char) -> core::ffi::c_int {
            $f();
            0
        }
    };
}

pub mod glibc;
pub mod libshadow;
pub mod sys;
