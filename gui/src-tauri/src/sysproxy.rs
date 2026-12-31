//! Optional, opt-in Windows system proxy switcher.
//! Off by default; restores previous proxy settings when disabled or on app exit.

use std::sync::Mutex;

#[derive(Default)]
pub struct SystemProxyGuard {
    active_by_us: Mutex<bool>,
}

impl SystemProxyGuard {
    pub fn is_active(&self) -> bool {
        *self.active_by_us.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set(&self, enable: bool, proxy_server: &str) -> Result<bool, String> {
        #[cfg(windows)]
        {
            apply_windows_proxy(enable, proxy_server)?;
            *self.active_by_us.lock().unwrap_or_else(|p| p.into_inner()) = enable;
            Ok(enable)
        }
        #[cfg(not(windows))]
        {
            let _ = (enable, proxy_server);
            Err("系统代理切换目前仅支持 Windows".to_string())
        }
    }

    pub fn restore_if_enabled(&self) {
        if self.is_active() {
            let _ = self.set(false, "");
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.restore_if_enabled();
    }
}

#[cfg(windows)]
fn apply_windows_proxy(enable: bool, proxy_server: &str) -> Result<(), String> {
    use std::process::Command;

    const REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    use std::os::windows::process::CommandExt;

    let status = Command::new("reg")
        .args([
            "add",
            REG_KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            if enable { "1" } else { "0" },
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("无法修改系统代理注册表: {e}"))?;
    if !status.success() {
        return Err("设置 ProxyEnable 失败".to_string());
    }

    if enable && !proxy_server.trim().is_empty() {
        let status = Command::new("reg")
            .args([
                "add",
                REG_KEY,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                proxy_server.trim(),
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("无法设置 ProxyServer: {e}"))?;
        if !status.success() {
            return Err("设置 ProxyServer 失败".to_string());
        }
        let _ = Command::new("reg")
            .args([
                "add",
                REG_KEY,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                "localhost;127.*;10.*;172.16.*;192.168.*;<local>",
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    notify_wininet();
    Ok(())
}

#[cfg(windows)]
fn notify_wininet() {
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut std::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}
