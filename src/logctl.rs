// SPDX-License-Identifier: GPL-3.0-or-later
// mtk-dtbo-toolkit - MTK DTBO image toolchain
// Copyright (C) 2026 mtk-dtbo-toolkit contributors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! Logging verbosity control: output is concise by default; `-v` enables
//! diagnostic detail (hash dumps, offsets, per-entry sizes).

use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Enable or disable verbose detail output.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// Whether verbose detail output is enabled.
pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Print only in verbose mode (diagnostic detail).
#[macro_export]
macro_rules! vprintln {
    ($($arg:tt)*) => {
        if $crate::logctl::verbose() {
            println!($($arg)*);
        }
    };
}
