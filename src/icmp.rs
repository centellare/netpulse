use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    ICMPV6_ECHO_REPLY_LH, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT, IP_SUCCESS,
    IP_TTL_EXPIRED_TRANSIT,
};
use windows::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6};

use crate::ip_info::IpOwnerCache;
use crate::types::{PingSample, PingState, TracertHop, TracertState};
use crate::win_net::reverse_dns_blocking;

pub fn resolve_target(target: &str) -> Result<IpAddr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Enter an IP or domain".to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip);
    }
    let addrs: Vec<_> = format!("{trimmed}:0")
        .to_socket_addrs()
        .map_err(|e| format!("DNS error: {e}"))?
        .map(|sa| sa.ip())
        .collect();

    if let Some(v4) = addrs.iter().copied().find(|ip| ip.is_ipv4()) {
        return Ok(v4);
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| "Could not resolve address".to_string())
}

#[derive(Debug)]
pub struct EchoOutcome {
    pub responder: IpAddr,
    pub rtt_ms: f64,
    pub reached: bool,
}

pub fn icmp_echo_once(ip: IpAddr, ttl: u8, timeout_ms: u32) -> Result<EchoOutcome, String> {
    match ip {
        IpAddr::V4(v4) => icmp4_echo(v4, ttl, timeout_ms),
        IpAddr::V6(v6) => icmp6_echo(v6, ttl, timeout_ms),
    }
}

fn icmp4_echo(dest: Ipv4Addr, ttl: u8, timeout_ms: u32) -> Result<EchoOutcome, String> {
    unsafe {
        let handle: HANDLE =
            IcmpCreateFile().map_err(|e| format!("IcmpCreateFile failed: {e}"))?;
        if handle.is_invalid() {
            return Err("IcmpCreateFile returned an invalid handle".to_string());
        }

        let payload = *b"NetPulsePingData";
        let mut reply_buf = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];
        let opts = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        };

        let dest_u32 = u32::from_ne_bytes(dest.octets());
        let start = Instant::now();
        let count = IcmpSendEcho(
            handle,
            dest_u32,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            Some(&opts),
            reply_buf.as_mut_ptr() as *mut c_void,
            reply_buf.len() as u32,
            timeout_ms,
        );
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let _ = IcmpCloseHandle(handle);

        if count == 0 {
            return Err("Timeout".to_string());
        }

        let reply = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
        let responder = IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes()));
        if reply.Status == IP_SUCCESS {
            let rtt = if reply.RoundTripTime > 0 {
                elapsed_ms.max(0.1)
            } else {
                elapsed_ms.max(0.1)
            };
            Ok(EchoOutcome {
                responder,
                rtt_ms: rtt,
                reached: true,
            })
        } else if reply.Status == IP_TTL_EXPIRED_TRANSIT {
            Ok(EchoOutcome {
                responder,
                rtt_ms: elapsed_ms.max(0.1),
                reached: false,
            })
        } else if reply.Status == IP_REQ_TIMED_OUT {
            Err("Timeout".to_string())
        } else {
            Err(format!("ICMP status {}", reply.Status))
        }
    }
}

fn icmp6_echo(dest: Ipv6Addr, ttl: u8, timeout_ms: u32) -> Result<EchoOutcome, String> {
    unsafe {
        let handle =
            Icmp6CreateFile().map_err(|e| format!("Icmp6CreateFile failed: {e}"))?;
        if handle.is_invalid() {
            return Err("Icmp6CreateFile returned an invalid handle".to_string());
        }

        let mut src = SOCKADDR_IN6::default();
        src.sin6_family = AF_INET6;

        let mut dst = SOCKADDR_IN6::default();
        dst.sin6_family = AF_INET6;
        dst.sin6_addr = IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: dest.octets(),
            },
        };

        let payload = *b"NetPulsePingData";
        let mut reply_buf =
            vec![0u8; std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() + payload.len() + 64];
        let opts = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        };

        let start = Instant::now();
        let count = Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            &src,
            &dst,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            Some(&opts),
            reply_buf.as_mut_ptr() as *mut c_void,
            reply_buf.len() as u32,
            timeout_ms,
        );
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let _ = IcmpCloseHandle(handle);

        if count == 0 {
            return Err("Timeout".to_string());
        }

        let reply = &*(reply_buf.as_ptr() as *const ICMPV6_ECHO_REPLY_LH);
        let words = reply.Address.sin6_addr;
        let mut octets = [0u8; 16];
        for (i, w) in words.iter().enumerate() {
            let bytes = w.to_ne_bytes();
            octets[i * 2] = bytes[0];
            octets[i * 2 + 1] = bytes[1];
        }
        let responder = IpAddr::V6(Ipv6Addr::from(octets));

        if reply.Status == IP_SUCCESS {
            Ok(EchoOutcome {
                responder,
                rtt_ms: elapsed_ms.max(0.1),
                reached: true,
            })
        } else if reply.Status == IP_TTL_EXPIRED_TRANSIT {
            Ok(EchoOutcome {
                responder,
                rtt_ms: elapsed_ms.max(0.1),
                reached: false,
            })
        } else if reply.Status == IP_REQ_TIMED_OUT {
            Err("Timeout".to_string())
        } else {
            Err(format!("ICMPv6 status {}", reply.Status))
        }
    }
}

pub fn spawn_ping_worker(
    state: Arc<Mutex<PingState>>,
    ip_owners: Arc<IpOwnerCache>,
    ctx: egui::Context,
) {
    std::thread::Builder::new()
        .name("ping-worker".into())
        .spawn(move || {
            let mut last_target = String::new();
            let mut cached_ip: Option<IpAddr> = None;
            let mut seq = 0u64;

            loop {
                let (enabled, target, interval_ms) = {
                    let st = state.lock().unwrap();
                    (st.enabled, st.target.clone(), st.interval_ms)
                };

                if !enabled {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }

                if target != last_target || cached_ip.is_none() {
                    last_target = target.clone();
                    match resolve_target(&target) {
                        Ok(ip) => {
                            cached_ip = Some(ip);
                            let owner = ip_owners.get_or_enqueue(ip);
                            let mut st = state.lock().unwrap();
                            st.resolved_ip = Some(ip);
                            st.resolved_owner = owner;
                            st.last_error = None;
                        }
                        Err(e) => {
                            cached_ip = None;
                            let mut st = state.lock().unwrap();
                            st.resolved_ip = None;
                            st.resolved_owner = None;
                            st.last_error = Some(e);
                            ctx.request_repaint();
                            std::thread::sleep(Duration::from_millis(800));
                            continue;
                        }
                    }
                }

                let Some(ip) = cached_ip else {
                    continue;
                };

                seq += 1;
                let res = icmp_echo_once(ip, 64, 1500);

                {
                    let mut st = state.lock().unwrap();
                    // Check if user toggled off or changed target mid-flight
                    if !st.enabled || st.target != last_target {
                        continue;
                    }
                    if st.resolved_owner.is_none() {
                        st.resolved_owner = ip_owners.get_or_enqueue(ip);
                    }
                    st.sent += 1;
                    match res {
                        Ok(out) => {
                            st.current_ms = Some(out.rtt_ms);
                            st.last_error = None;
                            st.history.push_back(PingSample {
                                seq,
                                rtt_ms: Some(out.rtt_ms),
                                error: None,
                            });
                        }
                        Err(e) => {
                            st.lost += 1;
                            st.current_ms = None;
                            st.last_error = Some(e.clone());
                            st.history.push_back(PingSample {
                                seq,
                                rtt_ms: None,
                                error: Some(e),
                            });
                        }
                    }
                    while st.history.len() > 90 {
                        st.history.pop_front();
                    }

                    // Recompute min / avg / max / jitter from recent successful samples
                    let rtts: Vec<f64> = st.history.iter().filter_map(|s| s.rtt_ms).collect();
                    if !rtts.is_empty() {
                        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
                        let max = rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
                        let jitter = if rtts.len() >= 2 {
                            let diffs: f64 =
                                rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                            Some(diffs / (rtts.len() - 1) as f64)
                        } else {
                            Some(0.0)
                        };
                        st.min_ms = Some(min);
                        st.max_ms = Some(max);
                        st.avg_ms = Some(avg);
                        st.jitter_ms = jitter;
                    }
                }

                ctx.request_repaint();
                std::thread::sleep(Duration::from_millis(interval_ms.max(150)));
            }
        })
        .ok();
}

static TRACERT_GEN: AtomicU64 = AtomicU64::new(0);

pub fn start_tracert(
    target: String,
    state: Arc<Mutex<TracertState>>,
    ip_owners: Arc<IpOwnerCache>,
    ctx: egui::Context,
) {
    let run_id = TRACERT_GEN.fetch_add(1, Ordering::SeqCst) + 1;

    {
        let mut st = state.lock().unwrap();
        st.target = target.clone();
        st.resolved_ip = None;
        st.resolved_owner = None;
        st.running = true;
        st.finished = false;
        st.hops.clear();
        st.error = None;
    }
    ctx.request_repaint();

    std::thread::Builder::new()
        .name("tracert-worker".into())
        .spawn(move || {
            let ip = match resolve_target(&target) {
                Ok(ip) => ip,
                Err(e) => {
                    if TRACERT_GEN.load(Ordering::SeqCst) == run_id {
                        let mut st = state.lock().unwrap();
                        st.running = false;
                        st.finished = true;
                        st.error = Some(e);
                        ctx.request_repaint();
                    }
                    return;
                }
            };

            if TRACERT_GEN.load(Ordering::SeqCst) == run_id {
                let owner = ip_owners.get_or_enqueue(ip);
                let mut st = state.lock().unwrap();
                st.resolved_ip = Some(ip);
                st.resolved_owner = owner;
                ctx.request_repaint();
            }

            for ttl in 1..=30u8 {
                if TRACERT_GEN.load(Ordering::SeqCst) != run_id {
                    return;
                }

                let mut rtts = [None; 3];
                let mut hop_ip: Option<IpAddr> = None;
                let mut reached_dest = false;

                for i in 0..3 {
                    if TRACERT_GEN.load(Ordering::SeqCst) != run_id {
                        return;
                    }
                    if let Ok(out) = icmp_echo_once(ip, ttl, 900) {
                        rtts[i] = Some(out.rtt_ms);
                        if hop_ip.is_none() {
                            hop_ip = Some(out.responder);
                        }
                        if out.reached || out.responder == ip {
                            reached_dest = true;
                        }
                    }
                }

                let all_timeout = rtts.iter().all(|r| r.is_none());
                let hostname = hop_ip.and_then(reverse_dns_blocking);
                let owner = hop_ip.and_then(|hip| ip_owners.get_or_enqueue(hip));

                if TRACERT_GEN.load(Ordering::SeqCst) != run_id {
                    return;
                }

                {
                    let mut st = state.lock().unwrap();
                    st.hops.push(TracertHop {
                        hop: ttl,
                        ip: hop_ip,
                        hostname,
                        owner,
                        rtts_ms: rtts,
                        all_timeout,
                    });
                }
                ctx.request_repaint();

                if reached_dest {
                    break;
                }
            }

            if TRACERT_GEN.load(Ordering::SeqCst) == run_id {
                let mut st = state.lock().unwrap();
                st.running = false;
                st.finished = true;
                ctx.request_repaint();
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_and_icmp_loopback() {
        let ip = resolve_target("127.0.0.1").expect("parse loopback");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let res = icmp_echo_once(ip, 64, 1000).expect("loopback ICMP echo");
        assert!(res.reached);
        assert!(res.rtt_ms >= 0.0);
    }
}
