//! `lib/sgroupio.c`: `/etc/gshadow` through commonio.

use std::cell::RefCell;

use crate::glibc::{self, Sgrp};
use crate::libshadow::commonio::{CommonioDb, Entry};
use crate::libshadow::defines::SGROUP_FILE;
use crate::libshadow::fields::valid_field;

impl Entry for Sgrp {
    fn getname(&self) -> &[u8] {
        &self.namp
    }

    fn parse(line: &[u8]) -> Option<Sgrp> {
        glibc::sgetsgent(line)
    }

    /// `gshadow_put()`.
    fn put(&self) -> Option<Vec<u8>> {
        if valid_field(Some(&self.namp), b":\n") == -1 || valid_field(self.passwd.as_deref(), b":\n") == -1 {
            return None;
        }
        for l in [&self.adm, &self.mem].into_iter().flatten() {
            if l.iter().any(|m| valid_field(Some(m), b",:\n") == -1) {
                return None;
            }
        }
        glibc::putsgent(self)
    }
}

thread_local! {
    static GSHADOW_DB: RefCell<CommonioDb<Sgrp>> = RefCell::new(CommonioDb::new(SGROUP_FILE, 0o400));
}

/// Run `f` on the gshadow database.
pub fn with<R>(f: impl FnOnce(&mut CommonioDb<Sgrp>) -> R) -> R {
    GSHADOW_DB.with(|d| f(&mut d.borrow_mut()))
}

pub fn sgr_setdbname(name: &[u8]) -> i32 {
    with(|d| d.setname(name))
}

pub fn sgr_dbname() -> Vec<u8> {
    with(|d| d.filename.clone())
}
