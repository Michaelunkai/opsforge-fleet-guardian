//! Thin, dependency-free Windows system calls.
//!
//! Only what the engine cannot get from the registry is here: the Service
//! Control Manager (service run state) and disk capacity. The FFI is declared
//! by hand so the signatures are visible in the source and do not drift with a
//! wrapper crate. Every call is fallible and every handle is closed on every
//! path, including the error ones.

use std::collections::BTreeMap;

/// Battery and wall-power state as Windows reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub on_ac: bool,
    pub battery_percent: Option<u8>,
    pub charging: bool,
}

#[cfg(windows)]
mod imp {
    use super::PowerStatus;
    use std::collections::BTreeMap;
    use std::ffi::c_void;

    type Handle = *mut c_void;

    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SC_ENUM_PROCESS_INFO: u32 = 0;
    const SERVICE_WIN32: u32 = 0x0000_0030;
    const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    const ERROR_MORE_DATA: i32 = 234;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct ServiceStatusProcess {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        checkpoint: u32,
        wait_hint: u32,
        process_id: u32,
        service_flags: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusProcessW {
        service_name: *const u16,
        display_name: *const u16,
        status: ServiceStatusProcess,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> Handle;
        fn EnumServicesStatusExW(
            sc_manager: Handle,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
        fn CloseServiceHandle(handle: Handle) -> i32;
    }

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available: *mut u64,
            total_bytes: *mut u64,
            total_free_bytes: *mut u64,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            1 => "stopped",
            2 => "start-pending",
            3 => "stop-pending",
            4 => "running",
            5 => "continue-pending",
            6 => "pause-pending",
            7 => "paused",
            _ => "unknown",
        }
    }

    fn read_wide(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: the SCM returns NUL-terminated strings inside the buffer we
        // own, so the scan cannot run past our allocation.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    /// Current run state per service, keyed by lowercased service name.
    pub fn service_states() -> Result<BTreeMap<String, String>, String> {
        let mut out = BTreeMap::new();

        // SAFETY: every pointer below is either null (allowed by the API) or
        // points at a buffer we allocated for this call. The SCM handle is
        // closed before every return.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
            if scm.is_null() || scm as isize == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "OpenSCManagerW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut needed: u32 = 0;
            let mut returned: u32 = 0;
            let mut resume: u32 = 0;
            // Size probe: expected to fail with ERROR_MORE_DATA.
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            );

            let mut buf: Vec<u8> = vec![0; needed as usize + 4096];
            let mut resume: u32 = 0;
            let mut guard = 0usize;
            loop {
                guard += 1;
                if guard > 64 {
                    CloseServiceHandle(scm);
                    return Err("service enumeration did not finish after 64 pages".to_string());
                }
                let mut page_needed: u32 = 0;
                let mut page_returned: u32 = 0;
                let ok = EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut page_needed,
                    &mut page_returned,
                    &mut resume,
                    std::ptr::null(),
                );
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(ERROR_MORE_DATA) {
                        buf.resize(page_needed as usize + 4096, 0);
                        continue;
                    }
                    CloseServiceHandle(scm);
                    return Err(format!("EnumServicesStatusExW failed: {err}"));
                }

                let entries = std::slice::from_raw_parts(
                    buf.as_ptr() as *const EnumServiceStatusProcessW,
                    page_returned as usize,
                );
                for entry in entries {
                    let name = read_wide(entry.service_name).to_lowercase();
                    if !name.is_empty() {
                        out.insert(name, state_name(entry.status.current_state).to_string());
                    }
                }

                if page_returned == 0 || resume == 0 {
                    break;
                }
                resume = 0;
            }

            CloseServiceHandle(scm);
        }

        Ok(out)
    }

    pub fn power_status() -> Result<PowerStatus, String> {
        let mut status = SystemPowerStatus {
            ac_line_status: 255,
            battery_flag: 255,
            battery_life_percent: 255,
            system_status_flag: 0,
            battery_life_time: 0,
            battery_full_life_time: 0,
        };
        let ok = unsafe { GetSystemPowerStatus(&mut status) };
        if ok == 0 {
            return Err(format!(
                "GetSystemPowerStatus failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(PowerStatus {
            on_ac: status.ac_line_status == 1,
            battery_percent: if status.battery_life_percent == 255 {
                None
            } else {
                Some(status.battery_life_percent)
            },
            charging: status.battery_flag & 0x8 != 0,
        })
    }

    /// `(free_bytes, total_bytes)` for a drive or folder.
    pub fn disk_space(path: &str) -> Result<(u64, u64), String> {
        let wide_path = wide(path);
        let mut free_available: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_path.as_ptr(),
                &mut free_available,
                &mut total,
                &mut total_free,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetDiskFreeSpaceExW({path}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok((total_free, total))
    }
}

/// Current run state per service, keyed by lowercased service name.
///
/// On platforms without the SCM the map is empty: capture then records start
/// types only and health scoring says so in its report.
#[cfg(windows)]
pub fn service_states() -> Result<BTreeMap<String, String>, String> {
    imp::service_states()
}

#[cfg(not(windows))]
pub fn service_states() -> Result<BTreeMap<String, String>, String> {
    Ok(BTreeMap::new())
}

#[cfg(windows)]
pub fn disk_space(path: &str) -> Result<(u64, u64), String> {
    imp::disk_space(path)
}

#[cfg(not(windows))]
pub fn disk_space(_path: &str) -> Result<(u64, u64), String> {
    Err("disk_space is only implemented on Windows".to_string())
}

pub fn is_windows() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
pub fn power_status() -> Result<PowerStatus, String> {
    imp::power_status()
}

#[cfg(not(windows))]
pub fn power_status() -> Result<PowerStatus, String> {
    Err("power status is only implemented on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_flag_matches_the_build() {
        assert_eq!(is_windows(), std::env::consts::OS == "windows");
    }

    #[cfg(windows)]
    #[test]
    fn service_enumeration_returns_real_services() {
        let states = service_states().expect("enumeration must not fail on Windows");
        assert!(states.len() > 20, "expected a real service table, got {}", states.len());
        // The RPC endpoint mapper is running on every healthy Windows box.
        assert_eq!(states.get("rpcss").map(|s| s.as_str()), Some("running"));
    }

    #[cfg(windows)]
    #[test]
    fn disk_space_reads_the_system_drive() {
        let (free, total) = disk_space("C:\\").expect("disk space");
        assert!(total > 0);
        assert!(free <= total);
    }
}
