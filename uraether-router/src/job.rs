//! Process containment helper.
//! On Windows, creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
//! so downstream `aether` / `urnetwork-proxy-socks` processes never orphan.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Bool = i32;

    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const ERROR_MORE_DATA: u32 = 234;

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
        fn QueryInformationJobObject(
            job: Handle,
            info_class: i32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> Bool;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
        fn GetLastError() -> u32;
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

        pub fn contains_pid(&self, pid: u32) -> bool {
            // Layout of JOBOBJECT_BASIC_PROCESS_ID_LIST:
            //   u32 NumberOfAssignedProcesses
            //   u32 NumberOfProcessIdsInList
            //   usize ProcessIdList[1] (flexible array)
            // On 64-bit Windows there is no padding before ProcessIdList (4 + 4 = 8).
            let mut capacity: usize = 64;
            for _ in 0..6 {
                let header_bytes = 8usize;
                let total_bytes = header_bytes + capacity * std::mem::size_of::<usize>();
                // Allocate as usize slice so alignment matches ULONG_PTR.
                let words = (total_bytes + std::mem::size_of::<usize>() - 1)
                    / std::mem::size_of::<usize>();
                let mut buf = vec![0usize; words];
                let mut returned: u32 = 0;
                let ok = unsafe {
                    QueryInformationJobObject(
                        self.handle,
                        JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                        buf.as_mut_ptr().cast(),
                        (words * std::mem::size_of::<usize>()) as u32,
                        &mut returned,
                    )
                };
                if ok != 0 {
                    let ptr = buf.as_ptr().cast::<u32>();
                    let assigned = unsafe { *ptr } as usize;
                    let listed = unsafe { *ptr.add(1) } as usize;
                    let list_ptr = unsafe { buf.as_ptr().cast::<u8>().add(header_bytes).cast::<usize>() };
                    let count = listed.min(capacity);
                    for i in 0..count {
                        let p = unsafe { std::ptr::read_unaligned(list_ptr.add(i)) };
                        if p == pid as usize {
                            return true;
                        }
                    }
                    if assigned <= listed {
                        return false;
                    }
                    capacity = assigned.saturating_add(16);
                } else {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_MORE_DATA {
                        let ptr = buf.as_ptr().cast::<u32>();
                        let assigned = unsafe { *ptr } as usize;
                        capacity = assigned.max(capacity * 2).saturating_add(16);
                    } else {
                        return false;
                    }
                }
            }
            false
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

        pub fn contains_pid(&self, _pid: u32) -> bool {
            false
        }
    }
}

pub use imp::ProcessJob;
