use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetBestInterface, GetExtendedTcpTable, GetExtendedUdpTable,
    GetIfEntry2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    MIB_IF_ROW2, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT,
    MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB,
    MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK,
    MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT,
    MIB_TCP_STATE_TIME_WAIT, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::types::{ConnectionEntry, InterfaceInfo, Protocol};

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = Default::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut wide: Vec<u16> = exe.to_string_lossy().encode_utf16().collect();
    wide.push(0);
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();

    unsafe {
        let hinst = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if (hinst.0 as isize) <= 32 {
            return Err(format!(
                "Failed to request administrator privileges (code {})",
                hinst.0 as isize
            ));
        }
    }
    Ok(())
}

fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { ptr.to_string().unwrap_or_default() }
}

unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let family = (*sa).sa_family;
    if family == AF_INET {
        let addr_in = &*(sa as *const SOCKADDR_IN);
        let ip = Ipv4Addr::from(addr_in.sin_addr.S_un.S_addr.to_ne_bytes());
        Some(IpAddr::V4(ip))
    } else if family == AF_INET6 {
        let addr_in6 = &*(sa as *const SOCKADDR_IN6);
        let ip = Ipv6Addr::from(addr_in6.sin6_addr.u.Byte);
        Some(IpAddr::V6(ip))
    } else {
        None
    }
}

pub fn get_best_internet_if_index() -> Option<u32> {
    unsafe {
        let mut idx = 0u32;
        let dest = u32::from_ne_bytes([1, 1, 1, 1]);
        if GetBestInterface(dest, &mut idx) == NO_ERROR.0 {
            return Some(idx);
        }
        let dest2 = u32::from_ne_bytes([8, 8, 8, 8]);
        if GetBestInterface(dest2, &mut idx) == NO_ERROR.0 {
            return Some(idx);
        }
    }
    None
}

fn classify_interface(if_type: u32, name: &str, desc: &str) -> (&'static str, bool) {
    let combined = format!("{} {}", name.to_lowercase(), desc.to_lowercase());
    let vpn_keywords = [
        "wireguard",
        "openvpn",
        "wintun",
        "tun",
        "tap",
        "vpn",
        "tailscale",
        "zerotier",
        "amnezia",
        "v2ray",
        "nekoray",
        "clash",
        "sing-box",
        "outline",
        "hamachi",
        "radmin",
        "cisco",
        "fortinet",
        "nordlynx",
        "proton",
        "warp",
        "cloudflare",
    ];
    if vpn_keywords.iter().any(|k| combined.contains(k)) || if_type == 131 || if_type == 23 {
        return ("VPN / Tunnel", true);
    }
    match if_type {
        6 => ("Ethernet", false),
        71 => ("Wi-Fi", false),
        24 => ("Loopback", false),
        53 => ("Virtual", false),
        _ => ("Network Adapter", false),
    }
}

pub fn collect_interfaces(
    prev_counters: &mut HashMap<u32, (u64, u64, Instant)>,
) -> (Option<InterfaceInfo>, Vec<InterfaceInfo>) {
    let best_if = get_best_internet_if_index();
    let now = Instant::now();
    let mut result = Vec::new();

    unsafe {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
        let mut size = 32 * 1024u32;
        let mut buf = vec![0u8; size as usize];

        let mut ret = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );

        if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
            ret = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
        }

        if ret != NO_ERROR.0 {
            return (None, result);
        }

        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            let if_index = adapter.Anonymous1.Anonymous.IfIndex;
            let if_type = adapter.IfType;

            // Skip software loopback (24) from main adapter list
            if if_type != 24 {
                let name = pwstr_to_string(adapter.FriendlyName);
                let description = pwstr_to_string(adapter.Description);
                let is_up = adapter.OperStatus == IfOperStatusUp;
                let (kind_label, is_vpn_or_tunnel) =
                    classify_interface(if_type, &name, &description);

                let mut ipv4 = Vec::new();
                let mut ipv6 = Vec::new();
                let mut ua = adapter.FirstUnicastAddress;
                while !ua.is_null() {
                    if let Some(ip) = sockaddr_to_ip((*ua).Address.lpSockaddr) {
                        match ip {
                            IpAddr::V4(v4) => ipv4.push(v4.to_string()),
                            IpAddr::V6(v6) => {
                                if !v6.is_unicast_link_local() {
                                    ipv6.push(v6.to_string());
                                }
                            }
                        }
                    }
                    ua = (*ua).Next;
                }

                let mut gateways = Vec::new();
                let mut gw = adapter.FirstGatewayAddress;
                while !gw.is_null() {
                    if let Some(ip) = sockaddr_to_ip((*gw).Address.lpSockaddr) {
                        gateways.push(ip.to_string());
                    }
                    gw = (*gw).Next;
                }

                let mut dns_servers = Vec::new();
                let mut dns = adapter.FirstDnsServerAddress;
                while !dns.is_null() {
                    if let Some(ip) = sockaddr_to_ip((*dns).Address.lpSockaddr) {
                        let s = ip.to_string();
                        if !dns_servers.contains(&s) {
                            dns_servers.push(s);
                        }
                    }
                    dns = (*dns).Next;
                }

                let mut row = MIB_IF_ROW2::default();
                row.InterfaceIndex = if_index;
                let (link_speed_mbps, rx_bytes, tx_bytes, rx_bps, tx_bps) =
                    if GetIfEntry2(&mut row) == NO_ERROR {
                        let speed_bps = row.TransmitLinkSpeed.max(row.ReceiveLinkSpeed);
                        let speed_mbps = if speed_bps == u64::MAX {
                            0
                        } else {
                            speed_bps / 1_000_000
                        };
                        let rx = row.InOctets;
                        let tx = row.OutOctets;
                        let (rx_rate, tx_rate) =
                            if let Some((prev_rx, prev_tx, prev_t)) = prev_counters.get(&if_index) {
                                let dt = now.duration_since(*prev_t).as_secs_f64();
                                if dt > 0.05 {
                                    (
                                        rx.saturating_sub(*prev_rx) as f64 / dt,
                                        tx.saturating_sub(*prev_tx) as f64 / dt,
                                    )
                                } else {
                                    (0.0, 0.0)
                                }
                            } else {
                                (0.0, 0.0)
                            };
                        prev_counters.insert(if_index, (rx, tx, now));
                        (speed_mbps, rx, tx, rx_rate, tx_rate)
                    } else {
                        (0, 0, 0, 0.0, 0.0)
                    };

                result.push(InterfaceInfo {
                    if_index,
                    name,
                    description,
                    kind_label: kind_label.to_string(),
                    is_vpn_or_tunnel,
                    is_up,
                    is_default_internet: best_if == Some(if_index),
                    ipv4,
                    ipv6,
                    gateways,
                    dns_servers,
                    link_speed_mbps,
                    rx_bps,
                    tx_bps,
                    rx_bytes,
                    tx_bytes,
                });
            }

            cur = adapter.Next;
        }
    }

    // Sort: default internet adapter first, then UP adapters, then by name
    result.sort_by(|a, b| {
        b.is_default_internet
            .cmp(&a.is_default_internet)
            .then_with(|| b.is_up.cmp(&a.is_up))
            .then_with(|| a.name.cmp(&b.name))
    });

    let active = result.iter().find(|i| i.is_default_internet).cloned();
    (active, result)
}

fn tcp_state_label(state: u32) -> &'static str {
    if state == MIB_TCP_STATE_ESTAB.0 as u32 {
        "ESTABLISHED"
    } else if state == MIB_TCP_STATE_LISTEN.0 as u32 {
        "LISTEN"
    } else if state == MIB_TCP_STATE_SYN_SENT.0 as u32 {
        "SYN_SENT"
    } else if state == MIB_TCP_STATE_SYN_RCVD.0 as u32 {
        "SYN_RCVD"
    } else if state == MIB_TCP_STATE_FIN_WAIT1.0 as u32 {
        "FIN_WAIT1"
    } else if state == MIB_TCP_STATE_FIN_WAIT2.0 as u32 {
        "FIN_WAIT2"
    } else if state == MIB_TCP_STATE_CLOSE_WAIT.0 as u32 {
        "CLOSE_WAIT"
    } else if state == MIB_TCP_STATE_CLOSING.0 as u32 {
        "CLOSING"
    } else if state == MIB_TCP_STATE_LAST_ACK.0 as u32 {
        "LAST_ACK"
    } else if state == MIB_TCP_STATE_TIME_WAIT.0 as u32 {
        "TIME_WAIT"
    } else if state == MIB_TCP_STATE_DELETE_TCB.0 as u32 {
        "DELETE_TCB"
    } else {
        "UNKNOWN"
    }
}

pub struct ProcessCache {
    entries: HashMap<u32, (String, String, Instant)>,
}

impl ProcessCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, pid: u32) -> (String, String) {
        if pid == 0 {
            return ("System Idle".to_string(), String::new());
        }
        if pid == 4 {
            return ("System".to_string(), "ntoskrnl.exe".to_string());
        }
        let now = Instant::now();
        if let Some((name, path, ts)) = self.entries.get(&pid) {
            if now.duration_since(*ts) < Duration::from_secs(15) {
                return (name.clone(), path.clone());
            }
        }

        let (name, path) = unsafe {
            match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(handle) => {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    let ok = QueryFullProcessImageNameW(
                        handle,
                        PROCESS_NAME_WIN32,
                        PWSTR(buf.as_mut_ptr()),
                        &mut len,
                    )
                    .is_ok();
                    let _ = CloseHandle(handle);
                    if ok && len > 0 {
                        let full = String::from_utf16_lossy(&buf[..len as usize]);
                        let short = std::path::Path::new(&full)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&full)
                            .to_string();
                        (short, full)
                    } else {
                        (format!("PID {pid}"), String::new())
                    }
                }
                Err(_) => (format!("PID {pid}"), String::new()),
            }
        };

        self.entries.insert(pid, (name.clone(), path.clone(), now));
        (name, path)
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, (_, _, ts)| now.duration_since(*ts) < Duration::from_secs(60));
    }
}

pub fn collect_socket_connections(proc_cache: &mut ProcessCache) -> Vec<ConnectionEntry> {
    let mut list = Vec::new();

    unsafe {
        // TCP IPv4
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize + 64];
            let mut cur_size = buf.len() as u32;
            let ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cur_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR.0 || ret == ERROR_INSUFFICIENT_BUFFER.0 {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let state = tcp_state_label(row.dwState);
                    if state == "LISTEN" {
                        continue;
                    }
                    let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
                    let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let (process_name, exe_path) = proc_cache.resolve(row.dwOwningPid);
                    list.push(ConnectionEntry {
                        pid: row.dwOwningPid,
                        process_name,
                        exe_path,
                        protocol: Protocol::Tcp,
                        local_ip,
                        local_port,
                        remote_ip: if remote_ip.is_unspecified() && remote_port == 0 {
                            None
                        } else {
                            Some(remote_ip)
                        },
                        remote_port,
                        remote_host: None,
                        remote_owner: None,
                        state: state.to_string(),
                        rx_bps: 0.0,
                        tx_bps: 0.0,
                        total_bytes: 0,
                        retransmits: 0,
                        from_etw: false,
                    });
                }
            }
        }

        // TCP IPv6
        let mut size6 = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size6,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size6 > 0 {
            let mut buf = vec![0u8; size6 as usize + 64];
            let mut cur_size = buf.len() as u32;
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cur_size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let state = tcp_state_label(row.dwState);
                    if state == "LISTEN" {
                        continue;
                    }
                    let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
                    let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let (process_name, exe_path) = proc_cache.resolve(row.dwOwningPid);
                    list.push(ConnectionEntry {
                        pid: row.dwOwningPid,
                        process_name,
                        exe_path,
                        protocol: Protocol::Tcp,
                        local_ip,
                        local_port,
                        remote_ip: if remote_ip.is_unspecified() && remote_port == 0 {
                            None
                        } else {
                            Some(remote_ip)
                        },
                        remote_port,
                        remote_host: None,
                        remote_owner: None,
                        state: state.to_string(),
                        rx_bps: 0.0,
                        tx_bps: 0.0,
                        total_bytes: 0,
                        retransmits: 0,
                        from_etw: false,
                    });
                }
            }
        }

        // UDP IPv4 bound sockets
        let mut udp_size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut udp_size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp_size > 0 {
            let mut buf = vec![0u8; udp_size as usize + 64];
            let mut cur_size = buf.len() as u32;
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cur_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let (process_name, exe_path) = proc_cache.resolve(row.dwOwningPid);
                    list.push(ConnectionEntry {
                        pid: row.dwOwningPid,
                        process_name,
                        exe_path,
                        protocol: Protocol::Udp,
                        local_ip,
                        local_port,
                        remote_ip: None,
                        remote_port: 0,
                        remote_host: None,
                        remote_owner: None,
                        state: "UDP_SOCKET".to_string(),
                        rx_bps: 0.0,
                        tx_bps: 0.0,
                        total_bytes: 0,
                        retransmits: 0,
                        from_etw: false,
                    });
                }
            }
        }

        // UDP IPv6 bound sockets
        let mut udp6_size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut udp6_size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp6_size > 0 {
            let mut buf = vec![0u8; udp6_size as usize + 64];
            let mut cur_size = buf.len() as u32;
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cur_size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let (process_name, exe_path) = proc_cache.resolve(row.dwOwningPid);
                    list.push(ConnectionEntry {
                        pid: row.dwOwningPid,
                        process_name,
                        exe_path,
                        protocol: Protocol::Udp,
                        local_ip,
                        local_port,
                        remote_ip: None,
                        remote_port: 0,
                        remote_host: None,
                        remote_owner: None,
                        state: "UDP_SOCKET".to_string(),
                        rx_bps: 0.0,
                        tx_bps: 0.0,
                        total_bytes: 0,
                        retransmits: 0,
                        from_etw: false,
                    });
                }
            }
        }
    }

    list
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unicast_link_local()
                && !v6.is_unique_local()
                && !v6.is_multicast()
                && !v6.is_unspecified()
        }
    }
}

/// Async non-blocking reverse DNS resolver using WinSock `getnameinfo`.
pub struct DnsCache {
    cache: Arc<Mutex<HashMap<IpAddr, Option<String>>>>,
    queue: Arc<Mutex<VecDeque<IpAddr>>>,
}

impl DnsCache {
    pub fn new() -> Self {
        let cache: Arc<Mutex<HashMap<IpAddr, Option<String>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let queue: Arc<Mutex<VecDeque<IpAddr>>> = Arc::new(Mutex::new(VecDeque::new()));

        let cache_bg = Arc::clone(&cache);
        let queue_bg = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("dns-resolver".into())
            .spawn(move || {
                init_winsock();
                loop {
                    let next = {
                        let mut q = queue_bg.lock().unwrap();
                        q.pop_front()
                    };
                    if let Some(ip) = next {
                        let host = reverse_dns_blocking(ip);
                        let mut c = cache_bg.lock().unwrap();
                        c.insert(ip, host);
                    } else {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                }
            })
            .ok();

        Self { cache, queue }
    }

    pub fn get_or_enqueue(&self, ip: IpAddr) -> Option<String> {
        if !is_public_ip(ip) {
            return None;
        }
        {
            let c = self.cache.lock().unwrap();
            if let Some(val) = c.get(&ip) {
                return val.clone();
            }
        }
        let mut c = self.cache.lock().unwrap();
        if !c.contains_key(&ip) {
            c.insert(ip, None);
            let mut q = self.queue.lock().unwrap();
            if q.len() < 256 {
                q.push_back(ip);
            }
        }
        None
    }
}

pub fn init_winsock() {
    use std::sync::Once;
    use windows::Win32::Networking::WinSock::{WSAStartup, WSADATA};
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe {
        let mut data = WSADATA::default();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

pub fn reverse_dns_blocking(ip: IpAddr) -> Option<String> {
    use windows::Win32::Networking::WinSock::{getnameinfo, socklen_t, IN6_ADDR, IN_ADDR};
    init_winsock();
    let mut host_buf = [0u8; 256];
    unsafe {
        let ret = match ip {
            IpAddr::V4(v4) => {
                let mut sa = SOCKADDR_IN::default();
                sa.sin_family = AF_INET;
                sa.sin_addr = IN_ADDR {
                    S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                };
                getnameinfo(
                    &sa as *const _ as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host_buf),
                    None,
                    0,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa = SOCKADDR_IN6::default();
                sa.sin6_family = AF_INET6;
                sa.sin6_addr = IN6_ADDR {
                    u: windows::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: v6.octets() },
                };
                getnameinfo(
                    &sa as *const _ as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host_buf),
                    None,
                    0,
                )
            }
        };
        if ret == 0 {
            let end = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
            let s = String::from_utf8_lossy(&host_buf[..end]).to_string();
            if !s.is_empty() && s != ip.to_string() {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_ip_classification() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn test_collect_interfaces_and_sockets() {
        let mut prev = HashMap::new();
        let (_active, interfaces) = collect_interfaces(&mut prev);
        assert!(!interfaces.is_empty(), "expected at least one network adapter");

        let mut pcache = ProcessCache::new();
        let conns = collect_socket_connections(&mut pcache);
        // Should return without crashing and populate connections list on Windows
        assert!(conns.len() < 100_000);
    }
}
