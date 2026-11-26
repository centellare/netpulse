use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

use crate::types::{FlowKey, Protocol};
use crate::win_net::is_public_ip;

const SESSION_NAME: &str = "NetPulseKernelNet";
// Microsoft-Windows-Kernel-Network {7dd42a49-5329-4832-8dfd-43d979153a88}
const KERNEL_NETWORK_GUID: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const INVALID_PROCESSTRACE_HANDLE_VAL: u64 = u64::MAX;

#[derive(Debug, Clone, Default)]
pub struct EtwFlowStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub retransmits: u64,
    pub last_seen: Option<Instant>,
    pub prev_rx_bytes: u64,
    pub prev_tx_bytes: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[repr(C)]
struct TracePropsBuf {
    props: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 64],
}

impl TracePropsBuf {
    fn new() -> Self {
        let mut buf = Self {
            props: unsafe { std::mem::zeroed() },
            logger_name: [0u16; 64],
        };
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        buf.props.Wnode.BufferSize = std::mem::size_of::<TracePropsBuf>() as u32;
        buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        buf.props.Wnode.ClientContext = 1; // QPC
        buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        buf.props.LoggerNameOffset = props_size;
        buf.props.BufferSize = 64;
        buf.props.MinimumBuffers = 4;
        buf.props.MaximumBuffers = 32;
        buf
    }
}

struct EtwContext {
    flows: Arc<Mutex<HashMap<FlowKey, EtwFlowStats>>>,
    stop_flag: Arc<AtomicBool>,
}

pub struct EtwMonitor {
    pub flows: Arc<Mutex<HashMap<FlowKey, EtwFlowStats>>>,
    pub active: bool,
    pub error: Option<String>,
    stop_flag: Arc<AtomicBool>,
    trace_handle: u64,
    session_handle: u64,
}

impl EtwMonitor {
    pub fn start(is_admin: bool) -> Self {
        let flows = Arc::new(Mutex::new(HashMap::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));

        if !is_admin {
            return Self {
                flows,
                active: false,
                error: None,
                stop_flag,
                trace_handle: INVALID_PROCESSTRACE_HANDLE_VAL,
                session_handle: 0,
            };
        }

        let mut session_name_w: Vec<u16> = SESSION_NAME.encode_utf16().collect();
        session_name_w.push(0);

        unsafe {
            // Stop any stale session with the same name
            let mut stop_buf = TracePropsBuf::new();
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(session_name_w.as_ptr()),
                &mut stop_buf.props,
                EVENT_TRACE_CONTROL_STOP,
            );

            let mut props_buf = TracePropsBuf::new();
            let mut session_handle = CONTROLTRACE_HANDLE::default();
            let err = StartTraceW(
                &mut session_handle,
                PCWSTR(session_name_w.as_ptr()),
                &mut props_buf.props,
            );

            if err != ERROR_SUCCESS && err != ERROR_ALREADY_EXISTS {
                return Self {
                    flows,
                    active: false,
                    error: Some(format!("ETW StartTraceW error: {:?}", err)),
                    stop_flag,
                    trace_handle: INVALID_PROCESSTRACE_HANDLE_VAL,
                    session_handle: 0,
                };
            }

            // Enable IPv4 (0x10) and IPv6 (0x20) network kernel events
            let en_err = EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                0x10 | 0x20,
                0,
                0,
                None,
            );
            if en_err != ERROR_SUCCESS {
                let mut sb = TracePropsBuf::new();
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR::null(),
                    &mut sb.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                return Self {
                    flows,
                    active: false,
                    error: Some(format!("ETW EnableTraceEx2 error: {:?}", en_err)),
                    stop_flag,
                    trace_handle: INVALID_PROCESSTRACE_HANDLE_VAL,
                    session_handle: 0,
                };
            }

            let ctx = Box::new(EtwContext {
                flows: Arc::clone(&flows),
                stop_flag: Arc::clone(&stop_flag),
            });
            let ctx_ptr = Box::into_raw(ctx);

            let mut logfile = EVENT_TRACE_LOGFILEW::default();
            logfile.LoggerName = PWSTR(session_name_w.as_mut_ptr());
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);
            logfile.Context = ctx_ptr as *mut std::ffi::c_void;

            let trace_handle = OpenTraceW(&mut logfile);
            if trace_handle.Value == INVALID_PROCESSTRACE_HANDLE_VAL {
                drop(Box::from_raw(ctx_ptr));
                let mut sb = TracePropsBuf::new();
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR::null(),
                    &mut sb.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                return Self {
                    flows,
                    active: false,
                    error: Some("ETW OpenTraceW failed to open session".to_string()),
                    stop_flag,
                    trace_handle: INVALID_PROCESSTRACE_HANDLE_VAL,
                    session_handle: 0,
                };
            }

            let trace_val = trace_handle.Value;
            let ctx_addr = ctx_ptr as usize;
            let stop_bg = Arc::clone(&stop_flag);
            std::thread::Builder::new()
                .name("etw-net-consumer".into())
                .spawn(move || {
                    let h = PROCESSTRACE_HANDLE { Value: trace_val };
                    let _ = ProcessTrace(&[h], None, None);
                    stop_bg.store(true, Ordering::Relaxed);
                    drop(Box::from_raw(ctx_addr as *mut EtwContext));
                })
                .ok();

            Self {
                flows,
                active: true,
                error: None,
                stop_flag,
                trace_handle: trace_val,
                session_handle: session_handle.Value,
            }
        }
    }

    /// Computes per-flow rx_bps/tx_bps over elapsed `dt` and prunes stale entries (> 45s idle).
    pub fn snapshot_and_update_rates(&self, dt_secs: f64) -> Vec<(FlowKey, EtwFlowStats)> {
        let mut guard = self.flows.lock().unwrap();
        let now = Instant::now();
        guard.retain(|_, v| {
            v.last_seen
                .map(|t| now.duration_since(t) < Duration::from_secs(45))
                .unwrap_or(false)
        });

        let mut out = Vec::with_capacity(guard.len());
        for (k, v) in guard.iter_mut() {
            if dt_secs > 0.05 {
                let d_rx = v.rx_bytes.saturating_sub(v.prev_rx_bytes) as f64;
                let d_tx = v.tx_bytes.saturating_sub(v.prev_tx_bytes) as f64;
                v.rx_bps = d_rx / dt_secs;
                v.tx_bps = d_tx / dt_secs;
                v.prev_rx_bytes = v.rx_bytes;
                v.prev_tx_bytes = v.tx_bytes;
            }
            out.push((k.clone(), v.clone()));
        }
        out
    }
}

impl Drop for EtwMonitor {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        unsafe {
            if self.trace_handle != INVALID_PROCESSTRACE_HANDLE_VAL {
                let _ = CloseTrace(PROCESSTRACE_HANDLE {
                    Value: self.trace_handle,
                });
            }
            if self.session_handle != 0 {
                let mut sb = TracePropsBuf::new();
                let _ = ControlTraceW(
                    CONTROLTRACE_HANDLE {
                        Value: self.session_handle,
                    },
                    PCWSTR::null(),
                    &mut sb.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
    }
}

unsafe extern "system" fn event_record_callback(event: *mut EVENT_RECORD) {
    if event.is_null() {
        return;
    }
    let rec = &*event;
    if rec.UserContext.is_null() {
        return;
    }
    let ctx = &*(rec.UserContext as *const EtwContext);
    if ctx.stop_flag.load(Ordering::Relaxed) {
        return;
    }

    if rec.EventHeader.ProviderId != KERNEL_NETWORK_GUID {
        return;
    }

    let id = rec.EventHeader.EventDescriptor.Id;
    // TCPv4: 10=send, 11=recv, 14=retransmit
    // TCPv6: 26=send, 27=recv, 30=retransmit
    // UDPv4: 42=send, 43=recv
    // UDPv6: 58=send, 59=recv
    let (protocol, is_v6, is_send, is_retransmit) = match id {
        10 => (Protocol::Tcp, false, true, false),
        11 => (Protocol::Tcp, false, false, false),
        14 => (Protocol::Tcp, false, true, true),
        26 => (Protocol::Tcp, true, true, false),
        27 => (Protocol::Tcp, true, false, false),
        30 => (Protocol::Tcp, true, true, true),
        42 => (Protocol::Udp, false, true, false),
        43 => (Protocol::Udp, false, false, false),
        58 => (Protocol::Udp, true, true, false),
        59 => (Protocol::Udp, true, false, false),
        _ => return,
    };

    let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
        return;
    } else {
        std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
    };

    let (pid, size_bytes, local_ip, local_port, remote_ip, remote_port) = if !is_v6 {
        if data.len() < 20 {
            return;
        }
        let pid = u32::from_ne_bytes(data[0..4].try_into().unwrap());
        let size = u32::from_ne_bytes(data[4..8].try_into().unwrap()) as u64;
        let daddr = IpAddr::V4(Ipv4Addr::new(data[8], data[9], data[10], data[11]));
        let saddr = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
        let dport = u16::from_be_bytes([data[16], data[17]]);
        let sport = u16::from_be_bytes([data[18], data[19]]);

        // In send events: saddr:sport -> daddr:dport
        // In recv events: saddr:sport is remote sender -> daddr:dport is local receiver.
        // Double-check with public IP heuristic if local/remote is swapped on some builds.
        let (lip, lport, rip, rport) = if is_send {
            (saddr, sport, daddr, dport)
        } else if is_public_ip(saddr) && !is_public_ip(daddr) {
            (daddr, dport, saddr, sport)
        } else if is_public_ip(daddr) && !is_public_ip(saddr) {
            (saddr, sport, daddr, dport)
        } else {
            (daddr, dport, saddr, sport)
        };
        (pid, size, lip, lport, rip, rport)
    } else {
        if data.len() < 44 {
            return;
        }
        let pid = u32::from_ne_bytes(data[0..4].try_into().unwrap());
        let size = u32::from_ne_bytes(data[4..8].try_into().unwrap()) as u64;
        let mut d_oct = [0u8; 16];
        d_oct.copy_from_slice(&data[8..24]);
        let mut s_oct = [0u8; 16];
        s_oct.copy_from_slice(&data[24..40]);
        let daddr = IpAddr::V6(Ipv6Addr::from(d_oct));
        let saddr = IpAddr::V6(Ipv6Addr::from(s_oct));
        let dport = u16::from_be_bytes([data[40], data[41]]);
        let sport = u16::from_be_bytes([data[42], data[43]]);

        let (lip, lport, rip, rport) = if is_send {
            (saddr, sport, daddr, dport)
        } else {
            (daddr, dport, saddr, sport)
        };
        (pid, size, lip, lport, rip, rport)
    };

    if remote_ip.is_unspecified() || remote_ip.is_loopback() {
        return;
    }

    let eff_pid = if pid == 0 {
        rec.EventHeader.ProcessId
    } else {
        pid
    };

    let key = FlowKey {
        pid: eff_pid,
        protocol,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
    };

    if let Ok(mut map) = ctx.flows.lock() {
        let entry = map.entry(key).or_default();
        if is_retransmit {
            entry.retransmits += 1;
        } else if is_send {
            entry.tx_bytes += size_bytes;
        } else {
            entry.rx_bytes += size_bytes;
        }
        entry.last_seen = Some(Instant::now());
    }
}

#[allow(dead_code)]
fn _unused(_: WIN32_ERROR) {}
