// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

pub fn host_message() -> &'static str {
    static_probe_dependency::host_message()
}

pub fn host_value(value: u32) -> u32 {
    static_probe_dependency::static_dependency_value(value)
}
