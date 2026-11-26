use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::etw::EtwMonitor;
use crate::ip_info::IpOwnerCache;
use crate::types::{ConnectionEntry, FlowKey, MonitorSnapshot, Protocol};
use crate::win_net::{
    collect_interfaces, collect_socket_connections, is_elevated, is_public_ip, DnsCache,
    ProcessCache,
};

pub fn spawn_monitor_worker(
    snapshot: Arc<Mutex<MonitorSnapshot>>,
    ip_owners: Arc<IpOwnerCache>,
    ctx: egui::Context,
) {
    std::thread::Builder::new()
        .name("net-monitor".into())
        .spawn(move || {
            let is_admin = is_elevated();
            let etw = EtwMonitor::start(is_admin);
            let mut proc_cache = ProcessCache::new();
            let dns_cache = DnsCache::new();
            let mut prev_if_counters = HashMap::new();
            let mut last_tick = Instant::now();
            let mut cycle = 0u64;

            loop {
                let now = Instant::now();
                let dt = now.duration_since(last_tick).as_secs_f64().max(0.1);
                last_tick = now;
                cycle += 1;

                if cycle % 30 == 0 {
                    proc_cache.prune();
                }

                let (active_interface, interfaces) = collect_interfaces(&mut prev_if_counters);
                let mut connections = collect_socket_connections(&mut proc_cache);

                if etw.active {
                    let etw_flows = etw.snapshot_and_update_rates(dt);

                    // Index existing TCP connections by FlowKey for exact merge
                    let mut tcp_index: HashMap<FlowKey, usize> = HashMap::new();
                    let mut udp_bound_pids: HashMap<(u32, u16), usize> = HashMap::new();

                    for (idx, c) in connections.iter().enumerate() {
                        if let Some(rip) = c.remote_ip {
                            let k = FlowKey {
                                pid: c.pid,
                                protocol: c.protocol,
                                local_ip: c.local_ip,
                                local_port: c.local_port,
                                remote_ip: rip,
                                remote_port: c.remote_port,
                            };
                            tcp_index.insert(k, idx);
                        } else if c.protocol == Protocol::Udp {
                            udp_bound_pids.insert((c.pid, c.local_port), idx);
                        }
                    }

                    let mut udp_bound_to_remove = Vec::new();

                    for (fk, st) in etw_flows {
                        if let Some(&idx) = tcp_index.get(&fk) {
                            let c = &mut connections[idx];
                            c.rx_bps = st.rx_bps;
                            c.tx_bps = st.tx_bps;
                            c.total_bytes = st.rx_bytes + st.tx_bytes;
                            c.retransmits = st.retransmits;
                            c.from_etw = true;
                        } else {
                            // If this is an active UDP flow for a bound socket, mark generic bound socket for hiding
                            if fk.protocol == Protocol::Udp {
                                if let Some(&idx) = udp_bound_pids.get(&(fk.pid, fk.local_port)) {
                                    udp_bound_to_remove.push(idx);
                                }
                            }
                            let (process_name, exe_path) = proc_cache.resolve(fk.pid);
                            connections.push(ConnectionEntry {
                                pid: fk.pid,
                                process_name,
                                exe_path,
                                protocol: fk.protocol,
                                local_ip: fk.local_ip,
                                local_port: fk.local_port,
                                remote_ip: Some(fk.remote_ip),
                                remote_port: fk.remote_port,
                                remote_host: None,
                                remote_owner: None,
                                state: if fk.protocol == Protocol::Udp {
                                    "UDP_ACTIVE".to_string()
                                } else {
                                    "TCP_ETW".to_string()
                                },
                                rx_bps: st.rx_bps,
                                tx_bps: st.tx_bps,
                                total_bytes: st.rx_bytes + st.tx_bytes,
                                retransmits: st.retransmits,
                                from_etw: true,
                            });
                        }
                    }

                    if !udp_bound_to_remove.is_empty() {
                        udp_bound_to_remove.sort_unstable();
                        udp_bound_to_remove.dedup();
                        for idx in udp_bound_to_remove.into_iter().rev() {
                            connections.remove(idx);
                        }
                    }
                }

                // Enrich remote IPs with cached reverse DNS and owner info (non-blocking)
                for c in &mut connections {
                    if let Some(rip) = c.remote_ip {
                        c.remote_host = dns_cache.get_or_enqueue(rip);
                        c.remote_owner = ip_owners.get_or_enqueue(rip);
                    }
                }

                // Sort: active traffic first, then public remote IPs, then established, then name
                connections.sort_by(|a, b| {
                    let a_rate = a.rx_bps + a.tx_bps;
                    let b_rate = b.rx_bps + b.tx_bps;
                    let a_pub = a.remote_ip.map(is_public_ip).unwrap_or(false);
                    let b_pub = b.remote_ip.map(is_public_ip).unwrap_or(false);
                    let a_active = a.state == "ESTABLISHED" || a.state == "UDP_ACTIVE";
                    let b_active = b.state == "ESTABLISHED" || b.state == "UDP_ACTIVE";

                    b_rate
                        .partial_cmp(&a_rate)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b_pub.cmp(&a_pub))
                        .then_with(|| b_active.cmp(&a_active))
                        .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                        .then_with(|| a.process_name.cmp(&b.process_name))
                });

                {
                    let mut snap = snapshot.lock().unwrap();
                    snap.is_admin = is_admin;
                    snap.etw_active = etw.active;
                    snap.etw_error = etw.error.clone();
                    snap.active_interface = active_interface;
                    snap.interfaces = interfaces;
                    snap.connections = connections;
                    snap.updated_at = Instant::now();
                }

                ctx.request_repaint();
                std::thread::sleep(Duration::from_millis(1000));
            }
        })
        .ok();
}
