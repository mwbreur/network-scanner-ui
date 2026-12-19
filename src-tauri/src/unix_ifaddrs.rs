// Shared getifaddrs/freeifaddrs FFI for every Unix target (issue #140 cleanup).
//
// Declaring these pairs once per crate build keeps rustc from seeing them as
// duplicate foreign items with differing module-local struct types (the two
// discovery modules previously each declared their own copy, which the macOS
// advisory lane rejected under `-D warnings`). The layout below matches both
// consumers: ipv4_discover casts ifa_addr/ifa_netmask to its typed sockaddr_in
// view, ipv6_discover_bsd reads raw bytes bounded by sa_len.

#[repr(C)]
pub(crate) struct IfAddrs {
    pub ifa_next: *mut IfAddrs,
    pub ifa_name: *const std::os::raw::c_char,
    pub ifa_addr: *const std::os::raw::c_void,
    pub ifa_netmask: *const std::os::raw::c_void,
    pub ifa_dstaddr: *const std::os::raw::c_void,
    pub ifa_data: *mut std::os::raw::c_void,
}

// Rust 2024 requires `unsafe extern` for extern blocks.
unsafe extern "C" {
    pub fn getifaddrs(ifap: *mut *mut IfAddrs) -> std::os::raw::c_int;
    pub fn freeifaddrs(ifa: *mut IfAddrs);
}
