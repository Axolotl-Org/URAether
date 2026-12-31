//! Process containment helper.
//! On Windows, creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
//! so downstream `aether` / `urnetwork-proxy-socks` processes never orphan.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Bool = i32;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        a: i64,
        b: i64,
        limit_flags: u32,
        c: usize,
        d: usize,
        e: u32,
        f: usize,
        g: u32,
        h: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: IoCounters,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: i32,
            info: *mut c_void,
            info_len: u32,
        ) -> Bool;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
        fn CloseHandle(handle: Handle) -> Bool;
    }

    pub struct ProcessJob {
        handle: Handle,
    }

    unsafe impl Send for ProcessJob {}
    unsafe impl Sync for ProcessJob {}

    impl ProcessJob {
        pub fn new() -> Option<Self> {
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if handle.is_null() {
                    return None;
                }
                let mut info = ExtendedLimit::default();
                info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut ExtendedLimit).cast(),
                    std::mem::size_of::<ExtendedLimit>() as u32,
                ) == 0
                {
                    CloseHandle(handle);
                    return None;
                }
                Some(Self { handle })
            }
        }

        pub fn assign_tokio_child(&self, child: &tokio::process::Child) {
            if let Some(raw) = child.raw_handle() {
                unsafe {
                    let _ = AssignProcessToJobObject(self.handle, raw.cast());
                }
            }
        }
    }

    impl Drop for ProcessJob {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct ProcessJob;

    impl ProcessJob {
        pub fn new() -> Option<Self> {
            None
        }

        pub fn assign_tokio_child(&self, _child: &tokio::process::Child) {}
    }
}

pub use imp::ProcessJob;
