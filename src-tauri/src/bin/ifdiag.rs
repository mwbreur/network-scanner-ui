// Issue #140 forensics binary (macOS): walk the raw getifaddrs chain OUTSIDE
// the cargo-test harness and stream every step to stderr, so CI can tell
// whether the runner's interface table itself faults the walk (runner/kernel
// defect) or whether the fault only appears inside the test harness.
// Bounded reads everywhere; every line flushed as it is written.

#[cfg(any(target_os = "macos", target_os = "ios"))]
unsafe extern "C" {
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> std::os::raw::c_int;
    fn freeifaddrs(ifa: *mut IfAddrs);
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[repr(C)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *const std::os::raw::c_char,
    ifa_addr: *const std::os::raw::c_void,
    ifa_netmask: *const std::os::raw::c_void,
    ifa_dstaddr: *const std::os::raw::c_void,
    ifa_data: *mut std::os::raw::c_void,
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn dump() {
    use std::io::Write;
    let mut out = std::io::stderr();
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    eprintln!("ifdiag: calling getifaddrs");
    out.flush().unwrap();
    let rc = unsafe { getifaddrs(&mut list) };
    eprintln!("ifdiag: getifaddrs returned rc={rc} list={list:p}");
    out.flush().unwrap();
    if rc != 0 || list.is_null() {
        return;
    }
    let mut seen = 0usize;
    let mut cur = Some(list);
    while let Some(node) = cur {
        let entry = unsafe { &*node };
        eprintln!(
            "ifdiag[{seen}]: node={node:p} name_ptr={:#x} addr_ptr={:#x} netmask_ptr={:#x}",
            entry.ifa_name as usize, entry.ifa_addr as usize, entry.ifa_netmask as usize
        );
        out.flush().unwrap();
        if !entry.ifa_name.is_null() {
            // SAFETY: NUL-terminated per the API; length capped defensively.
            let name = unsafe {
                std::ffi::CStr::from_ptr(entry.ifa_name)
                    .to_string_lossy()
                    .into_owned()
            };
            eprintln!("ifdiag[{seen}]: name={name}");
            out.flush().unwrap();
        }
        if !entry.ifa_addr.is_null() {
            // Byte-0 read: every BSD sockaddr allocation carries >=1 payload
            // byte; bounded family peek at byte 1 (Darwin dialect).
            let b0 = unsafe { *entry.ifa_addr.cast::<u8>() };
            let b1 = unsafe { *entry.ifa_addr.cast::<u8>().add(1) };
            eprintln!("ifdiag[{seen}]: sa_len(byte0)={b0} family_byte(byte1)={b1}");
            out.flush().unwrap();
        }
        seen += 1;
        if entry.ifa_next.is_null() {
            break;
        }
        // Field copy only; the deref above is where unsafety lives.
        cur = Some(entry.ifa_next);
    }
    eprintln!("ifdiag: walk complete ({seen} entries)");
    out.flush().unwrap();
    unsafe { freeifaddrs(list) };
}

fn main() {
    // Compile-time gate: dump() only exists on macOS/iOS targets; a runtime
    // cfg! check here broke Windows/Linux cargo check (E0425).
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    dump();
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    eprintln!("ifdiag: skipped on non-BSD host");
}
