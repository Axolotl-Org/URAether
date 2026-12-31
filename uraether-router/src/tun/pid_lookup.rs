//! Windows TCP/UDP socket owner PID lookup via `iphlpapi.dll`.
//! Used to bypass traffic originating from URAether and managed child cores.

use std::net::SocketAddr;

#[cfg(windows)]
pub fn lookup_tcp_pid(local: SocketAddr) -> Option<u32> {
    let SocketAddr::V4(v4) = local else {
        return None;
    };
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    let target_ip = u32::from_ne_bytes(v4.ip().octets());
    let target_port = v4.port();

    let mut size: u32 = 0;
    let rc = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return None;
    }

    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr(),
            &mut buf_size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 || buf_size < 4 {
        return None;
    }

    let count = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let avail = (buf_size as usize).saturating_sub(4) / row_size;
    let rows_ptr = unsafe { buf.as_ptr().add(4).cast::<MibTcpRowOwnerPid>() };

    let mut fallback: Option<u32> = None;
    for i in 0..count.min(avail) {
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
        let port = u16::from_be(row.dw_local_port as u16);
        if port != target_port {
            continue;
        }
        if row.dw_local_addr == target_ip {
            return Some(row.dw_owning_pid);
        }
        if row.dw_local_addr == 0 {
            fallback = Some(row.dw_owning_pid);
        }
    }
    fallback
}

#[cfg(windows)]
pub fn lookup_udp_pid(local: SocketAddr) -> Option<u32> {
    let SocketAddr::V4(v4) = local else {
        return None;
    };
    const AF_INET: u32 = 2;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedUdpTable(
            p_udp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    let target_ip = u32::from_ne_bytes(v4.ip().octets());
    let target_port = v4.port();

    let mut size: u32 = 0;
    let rc = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return None;
    }

    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut buf_size = buf.len() as u32;
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr(),
            &mut buf_size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 || buf_size < 4 {
        return None;
    }

    let count = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
    let avail = (buf_size as usize).saturating_sub(4) / row_size;
    let rows_ptr = unsafe { buf.as_ptr().add(4).cast::<MibUdpRowOwnerPid>() };

    let mut fallback: Option<u32> = None;
    for i in 0..count.min(avail) {
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
        let port = u16::from_be(row.dw_local_port as u16);
        if port != target_port {
            continue;
        }
        if row.dw_local_addr == target_ip {
            return Some(row.dw_owning_pid);
        }
        if row.dw_local_addr == 0 {
            fallback = Some(row.dw_owning_pid);
        }
    }
    fallback
}

#[cfg(not(windows))]
pub fn lookup_tcp_pid(_local: SocketAddr) -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub fn lookup_udp_pid(_local: SocketAddr) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_lookup_safe_on_bound_socket() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        #[cfg(windows)]
        assert_eq!(lookup_tcp_pid(addr), Some(std::process::id()));
        #[cfg(not(windows))]
        assert_eq!(lookup_tcp_pid(addr), None);

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let uaddr = udp.local_addr().unwrap();
        #[cfg(windows)]
        assert_eq!(lookup_udp_pid(uaddr), Some(std::process::id()));
        #[cfg(not(windows))]
        assert_eq!(lookup_udp_pid(uaddr), None);
    }
}
