use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Layout, Pos2, RichText,
    Rounding, Sense, Stroke, Vec2, ViewportCommand, WindowLevel,
};

use crate::icmp::{spawn_ping_worker, start_tracert};
use crate::ip_info::IpOwnerCache;
use crate::monitor::spawn_monitor_worker;
use crate::types::{ConnectionEntry, InterfaceInfo, MonitorSnapshot, PingState, Protocol, TracertState};
use crate::win_net::{is_public_ip, relaunch_as_admin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtoFilter {
    All,
    Tcp,
    Udp,
}

pub struct NetPulseApp {
    snapshot: Arc<Mutex<MonitorSnapshot>>,
    ping_state: Arc<Mutex<PingState>>,
    tracert_state: Arc<Mutex<TracertState>>,
    ip_owners: Arc<IpOwnerCache>,

    search: String,
    proto_filter: ProtoFilter,
    only_internet: bool,
    group_by_process: bool,
    show_all_adapters: bool,

    ping_target_input: String,
    tracert_target_input: String,

    always_on_top: bool,
    compact_mode: bool,
    status_msg: Option<String>,
}

impl NetPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_fonts_and_style(&cc.egui_ctx);

        let snapshot = Arc::new(Mutex::new(MonitorSnapshot {
            is_admin: false,
            etw_active: false,
            etw_error: None,
            active_interface: None,
            interfaces: Vec::new(),
            connections: Vec::new(),
            updated_at: Instant::now(),
        }));
        let ping_state = Arc::new(Mutex::new(PingState::default()));
        let tracert_state = Arc::new(Mutex::new(TracertState {
            target: "1.1.1.1".to_string(),
            ..Default::default()
        }));

        let ip_owners = Arc::new(IpOwnerCache::new(cc.egui_ctx.clone()));

        spawn_monitor_worker(
            Arc::clone(&snapshot),
            Arc::clone(&ip_owners),
            cc.egui_ctx.clone(),
        );
        spawn_ping_worker(
            Arc::clone(&ping_state),
            Arc::clone(&ip_owners),
            cc.egui_ctx.clone(),
        );

        Self {
            snapshot,
            ping_state,
            tracert_state,
            ip_owners,
            search: String::new(),
            proto_filter: ProtoFilter::All,
            only_internet: true,
            group_by_process: false,
            show_all_adapters: false,
            ping_target_input: "1.1.1.1".to_string(),
            tracert_target_input: "1.1.1.1".to_string(),
            always_on_top: false,
            compact_mode: false,
            status_msg: None,
        }
    }

    fn select_target(&mut self, target: String, auto_tracert: bool, ctx: &egui::Context) {
        self.ping_target_input = target.clone();
        self.tracert_target_input = target.clone();
        {
            let mut ps = self.ping_state.lock().unwrap();
            if ps.target != target {
                ps.target = target.clone();
                ps.resolved_ip = None;
                ps.resolved_owner = None;
                ps.current_ms = None;
                ps.min_ms = None;
                ps.avg_ms = None;
                ps.max_ms = None;
                ps.jitter_ms = None;
                ps.sent = 0;
                ps.lost = 0;
                ps.history.clear();
                ps.last_error = None;
            }
        }
        if auto_tracert {
            start_tracert(
                target,
                Arc::clone(&self.tracert_state),
                Arc::clone(&self.ip_owners),
                ctx.clone(),
            );
        }
    }

    fn toggle_compact(&mut self, ctx: &egui::Context) {
        self.compact_mode = !self.compact_mode;
        if self.compact_mode {
            self.always_on_top = true;
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::AlwaysOnTop));
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(410.0, 235.0)));
        } else {
            self.always_on_top = false;
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::Normal));
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(1120.0, 720.0)));
        }
    }
}

impl eframe::App for NetPulseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snap = self.snapshot.lock().unwrap().clone();

        if self.compact_mode {
            self.render_compact(ctx, &snap);
            return;
        }

        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(20, 24, 31))
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("NetPulse")
                            .size(19.0)
                            .strong()
                            .color(Color32::from_rgb(100, 210, 255)),
                    );
                    ui.label(
                        RichText::new("Network Monitor")
                            .size(13.0)
                            .color(Color32::from_rgb(150, 160, 175)),
                    );

                    ui.separator();

                    if snap.is_admin && snap.etw_active {
                        ui.label(
                            RichText::new("● ETW Active (Admin)")
                                .size(12.5)
                                .color(Color32::from_rgb(80, 220, 130)),
                        );
                    } else if snap.is_admin {
                        ui.label(
                            RichText::new(format!(
                                "● Admin (ETW: {})",
                                snap.etw_error.as_deref().unwrap_or("off")
                            ))
                            .size(12.5)
                            .color(Color32::from_rgb(240, 180, 70)),
                        );
                    } else {
                        ui.label(
                            RichText::new("○ Standard Mode")
                                .size(12.5)
                                .color(Color32::from_rgb(235, 185, 80)),
                        );
                        if ui
                            .button("Enable ETW (Admin)")
                            .on_hover_text(
                                "Relaunches NetPulse as Administrator to track game UDP servers and per-process traffic rates via Windows ETW",
                            )
                            .clicked()
                        {
                            match relaunch_as_admin() {
                                Ok(()) => ctx.send_viewport_cmd(ViewportCommand::Close),
                                Err(e) => self.status_msg = Some(e),
                            }
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Mini Overlay").clicked() {
                            self.toggle_compact(ctx);
                        }
                        if ui
                            .checkbox(&mut self.always_on_top, "Always on Top")
                            .changed()
                        {
                            let lvl = if self.always_on_top {
                                WindowLevel::AlwaysOnTop
                            } else {
                                WindowLevel::Normal
                            };
                            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(lvl));
                        }
                    });
                });

                if let Some(msg) = &self.status_msg {
                    ui.label(RichText::new(msg).color(Color32::from_rgb(255, 110, 110)));
                }
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(15, 18, 24))
                    .inner_margin(12.0),
            )
            .show(ctx, |ui| {
                // Active internet interface banner
                self.render_interface_banner(ui, &snap);

                ui.add_space(8.0);

                // Two-column main area
                let avail = ui.available_size();
                let left_w = (avail.x * 0.58).max(460.0);
                let right_w = (avail.x - left_w - 10.0).max(320.0);

                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, avail.y),
                        Layout::top_down(Align::Min),
                        |ui| {
                            self.render_connections_panel(ui, &snap, ctx);
                        },
                    );

                    ui.add_space(10.0);

                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, avail.y),
                        Layout::top_down(Align::Min),
                        |ui| {
                            self.render_ping_panel(ui, ctx);
                            ui.add_space(10.0);
                            self.render_tracert_panel(ui, ctx);
                        },
                    );
                });
            });
    }
}

impl NetPulseApp {
    fn render_compact(&mut self, ctx: &egui::Context, snap: &MonitorSnapshot) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(15, 18, 24))
                    .inner_margin(10.0),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("NetPulse")
                            .strong()
                            .color(Color32::from_rgb(100, 210, 255)),
                    );
                    if let Some(iface) = &snap.active_interface {
                        let vpn_tag = if iface.is_vpn_or_tunnel { " [VPN]" } else { "" };
                        ui.label(
                            RichText::new(format!(
                                "{}{}  ↓{} ↑{}",
                                iface.name,
                                vpn_tag,
                                format_bps(iface.rx_bps),
                                format_bps(iface.tx_bps)
                            ))
                            .size(12.0)
                            .color(Color32::from_rgb(180, 210, 230)),
                        );
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Full View").clicked() {
                            self.toggle_compact(ctx);
                        }
                    });
                });

                ui.separator();
                self.render_ping_panel_inner(ui, true);
            });
    }

    fn render_interface_banner(&mut self, ui: &mut egui::Ui, snap: &MonitorSnapshot) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Internet Interface:")
                        .strong()
                        .color(Color32::from_rgb(185, 195, 210)),
                );

                if let Some(iface) = &snap.active_interface {
                    let badge_col = if iface.is_vpn_or_tunnel {
                        Color32::from_rgb(255, 190, 75)
                    } else {
                        Color32::from_rgb(80, 220, 130)
                    };
                    ui.label(
                        RichText::new(format!("● {} ({})", iface.name, iface.kind_label))
                            .strong()
                            .color(badge_col),
                    );
                    ui.label(
                        RichText::new(format!("— {}", iface.description))
                            .size(12.0)
                            .color(Color32::from_rgb(145, 155, 170)),
                    );
                } else {
                    ui.label(
                        RichText::new("● No active internet route found")
                            .strong()
                            .color(Color32::from_rgb(245, 100, 100)),
                    );
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_label = if self.show_all_adapters {
                        "Hide Adapters"
                    } else {
                        "All Adapters"
                    };
                    if ui.small_button(format!("{btn_label} ({})", snap.interfaces.len())).clicked()
                    {
                        self.show_all_adapters = !self.show_all_adapters;
                    }
                });
            });

            if let Some(iface) = &snap.active_interface {
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    let ip_str = if iface.ipv4.is_empty() {
                        "—".to_string()
                    } else {
                        iface.ipv4.join(", ")
                    };
                    let gw_str = if iface.gateways.is_empty() {
                        "—".to_string()
                    } else {
                        iface.gateways.join(", ")
                    };
                    let dns_str = if iface.dns_servers.is_empty() {
                        "—".to_string()
                    } else {
                        iface.dns_servers.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
                    };
                    let speed_str = if iface.link_speed_mbps > 0 {
                        format!("{} Mbps", iface.link_speed_mbps)
                    } else {
                        "—".to_string()
                    };

                    ui.monospace(format!("IP: {ip_str}"));
                    ui.separator();
                    ui.monospace(format!("Gateway: {gw_str}"));
                    ui.separator();
                    ui.monospace(format!("DNS: {dns_str}"));
                    ui.separator();
                    ui.label(format!("Link: {speed_str}"));
                    ui.separator();
                    ui.label(
                        RichText::new(format!("↓ {}", format_bps(iface.rx_bps)))
                            .color(Color32::from_rgb(90, 210, 255))
                            .monospace(),
                    );
                    ui.label(
                        RichText::new(format!("↑ {}", format_bps(iface.tx_bps)))
                            .color(Color32::from_rgb(130, 230, 150))
                            .monospace(),
                    );
                });
            }

            if self.show_all_adapters {
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("all_adapters_scroll")
                    .max_height(120.0)
                    .show(ui, |ui| {
                        for iface in &snap.interfaces {
                            render_adapter_row(ui, iface);
                        }
                    });
            }
        });
    }

    fn render_connections_panel(
        &mut self,
        ui: &mut egui::Ui,
        snap: &MonitorSnapshot,
        ctx: &egui::Context,
    ) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Apps & Connections")
                        .size(14.5)
                        .strong()
                        .color(Color32::from_rgb(225, 232, 240)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("Total: {}", snap.connections.len()))
                            .size(12.0)
                            .color(Color32::from_rgb(140, 150, 165)),
                    );
                });
            });

            ui.add_space(4.0);

            // Filter bar
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search: game, .exe, IP, owner...")
                        .desired_width(210.0),
                );
                if !self.search.is_empty() && ui.small_button("✕").clicked() {
                    self.search.clear();
                }

                ui.selectable_value(&mut self.proto_filter, ProtoFilter::All, "All");
                ui.selectable_value(&mut self.proto_filter, ProtoFilter::Tcp, "TCP");
                ui.selectable_value(&mut self.proto_filter, ProtoFilter::Udp, "UDP");

                ui.checkbox(&mut self.only_internet, "Internet only");
                ui.checkbox(&mut self.group_by_process, "Group by app");
            });

            if !snap.etw_active {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(
                        "Tip: in Standard Mode, unconnected game UDP sockets may not show remote server IPs. Click \"Enable ETW (Admin)\" for full UDP & bandwidth tracking.",
                    )
                    .size(11.5)
                    .color(Color32::from_rgb(175, 165, 120)),
                );
            }

            ui.separator();

            let q = self.search.trim().to_lowercase();
            let filtered: Vec<&ConnectionEntry> = snap
                .connections
                .iter()
                .filter(|c| match self.proto_filter {
                    ProtoFilter::All => true,
                    ProtoFilter::Tcp => c.protocol == Protocol::Tcp,
                    ProtoFilter::Udp => c.protocol == Protocol::Udp,
                })
                .filter(|c| {
                    if !self.only_internet {
                        return true;
                    }
                    match c.remote_ip {
                        Some(ip) => is_public_ip(ip),
                        None => c.protocol == Protocol::Udp && !snap.etw_active,
                    }
                })
                .filter(|c| {
                    if q.is_empty() {
                        return true;
                    }
                    let ip_s = c
                        .remote_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_default()
                        .to_lowercase();
                    let host_s = c
                        .remote_host
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase();
                    let owner_s = c
                        .remote_owner
                        .as_ref()
                        .map(|o| o.detail_label().to_lowercase())
                        .unwrap_or_default();
                    c.process_name.to_lowercase().contains(&q)
                        || ip_s.contains(&q)
                        || host_s.contains(&q)
                        || owner_s.contains(&q)
                        || c.remote_port.to_string().contains(&q)
                        || c.local_port.to_string().contains(&q)
                })
                .collect();

            let mut action_ping: Option<String> = None;
            let mut action_tracert: Option<String> = None;

            egui::ScrollArea::vertical()
                .id_salt("connections_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.group_by_process {
                        let mut by_proc: BTreeMap<(String, u32), Vec<&ConnectionEntry>> =
                            BTreeMap::new();
                        for c in &filtered {
                            by_proc
                                .entry((c.process_name.clone(), c.pid))
                                .or_default()
                                .push(*c);
                        }
                        let mut groups: Vec<_> = by_proc.into_iter().collect();
                        groups.sort_by(|a, b| {
                            let ra: f64 = a.1.iter().map(|c| c.rx_bps + c.tx_bps).sum();
                            let rb: f64 = b.1.iter().map(|c| c.rx_bps + c.tx_bps).sum();
                            rb.partial_cmp(&ra)
                                .unwrap_or(std::cmp::Ordering::Equal)
                                .then_with(|| b.1.len().cmp(&a.1.len()))
                        });

                        for ((pname, pid), rows) in groups {
                            let total_rx: f64 = rows.iter().map(|r| r.rx_bps).sum();
                            let total_tx: f64 = rows.iter().map(|r| r.tx_bps).sum();
                            let header = if snap.etw_active && (total_rx > 1.0 || total_tx > 1.0) {
                                format!(
                                    "{pname} (PID {pid}) — {} conn. | ↓{} ↑{}",
                                    rows.len(),
                                    format_bps(total_rx),
                                    format_bps(total_tx)
                                )
                            } else {
                                format!("{pname} (PID {pid}) — {} conn.", rows.len())
                            };
                            egui::CollapsingHeader::new(RichText::new(header).strong())
                                .default_open(rows.len() <= 4)
                                .show(ui, |ui| {
                                    for c in rows {
                                        render_connection_row(
                                            ui,
                                            c,
                                            snap.etw_active,
                                            &mut action_ping,
                                            &mut action_tracert,
                                        );
                                    }
                                });
                        }
                    } else {
                        for c in filtered.iter().take(250) {
                            render_connection_row(
                                ui,
                                c,
                                snap.etw_active,
                                &mut action_ping,
                                &mut action_tracert,
                            );
                        }
                        if filtered.len() > 250 {
                            ui.label(
                                RichText::new(format!(
                                    "Showing first 250 of {} entries — refine search",
                                    filtered.len()
                                ))
                                .size(11.5)
                                .color(Color32::from_rgb(140, 150, 165)),
                            );
                        }
                    }
                });

            if let Some(target) = action_ping {
                self.select_target(target, false, ctx);
                let mut ps = self.ping_state.lock().unwrap();
                ps.enabled = true;
            }
            if let Some(target) = action_tracert {
                self.select_target(target, true, ctx);
            }
        });
    }

    fn render_ping_panel(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        card_frame().show(ui, |ui| {
            self.render_ping_panel_inner(ui, false);
        });
    }

    fn render_ping_panel_inner(&mut self, ui: &mut egui::Ui, compact: bool) {
        let mut ps = self.ping_state.lock().unwrap();

        ui.horizontal(|ui| {
            if !compact {
                ui.label(
                    RichText::new("Ping Monitor")
                        .size(14.5)
                        .strong()
                        .color(Color32::from_rgb(225, 232, 240)),
                );
            }

            ui.add(
                egui::TextEdit::singleline(&mut self.ping_target_input)
                    .hint_text("IP or domain")
                    .desired_width(if compact { 135.0 } else { 155.0 }),
            );
            if self.ping_target_input.trim() != ps.target {
                if ui.small_button("Apply").clicked() {
                    let t = self.ping_target_input.trim().to_string();
                    if !t.is_empty() {
                        ps.target = t;
                        ps.resolved_ip = None;
                        ps.resolved_owner = None;
                        ps.current_ms = None;
                        ps.min_ms = None;
                        ps.avg_ms = None;
                        ps.max_ms = None;
                        ps.jitter_ms = None;
                        ps.sent = 0;
                        ps.lost = 0;
                        ps.history.clear();
                        ps.last_error = None;
                    }
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mut on = ps.enabled;
                if toggle_switch(ui, &mut on).changed() {
                    ps.enabled = on;
                    let t = self.ping_target_input.trim().to_string();
                    if !t.is_empty() && t != ps.target {
                        ps.target = t;
                        ps.resolved_ip = None;
                        ps.resolved_owner = None;
                        ps.sent = 0;
                        ps.lost = 0;
                        ps.history.clear();
                    }
                }
                ui.label(
                    RichText::new(if ps.enabled { "ON" } else { "OFF" })
                        .strong()
                        .color(if ps.enabled {
                            Color32::from_rgb(80, 220, 130)
                        } else {
                            Color32::from_rgb(150, 155, 165)
                        }),
                );
            });
        });

        if !compact {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Interval:")
                        .size(12.0)
                        .color(Color32::from_rgb(150, 160, 175)),
                );
                for (ms, label) in [(250, "250ms"), (500, "500ms"), (1000, "1s")] {
                    ui.selectable_value(&mut ps.interval_ms, ms, label);
                }
                let shown_ip = ps
                    .resolved_ip
                    .or_else(|| self.ping_target_input.trim().parse().ok());
                if let Some(ip) = shown_ip {
                    if ps.resolved_owner.is_none() {
                        ps.resolved_owner = self.ip_owners.get_or_enqueue(ip);
                    }
                    let text = match &ps.resolved_owner {
                        Some(o) => format!("({ip} · {})", o.short_label()),
                        None => format!("({ip})"),
                    };
                    let lbl = ui.add(
                        egui::Label::new(
                            RichText::new(text)
                                .size(11.5)
                                .monospace()
                                .color(Color32::from_rgb(130, 210, 175)),
                        )
                        .truncate(),
                    );
                    if let Some(o) = &ps.resolved_owner {
                        lbl.on_hover_text(o.detail_label());
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Reset").clicked() {
                        ps.current_ms = None;
                        ps.min_ms = None;
                        ps.avg_ms = None;
                        ps.max_ms = None;
                        ps.jitter_ms = None;
                        ps.sent = 0;
                        ps.lost = 0;
                        ps.history.clear();
                        ps.last_error = None;
                    }
                });
            });
        }

        ui.add_space(4.0);

        let loss_pct = if ps.sent > 0 {
            (ps.lost as f64 / ps.sent as f64) * 100.0
        } else {
            0.0
        };

        ui.horizontal(|ui| {
            let (cur_text, cur_color) = match (&ps.current_ms, &ps.last_error, ps.enabled) {
                (Some(ms), _, _) => {
                    let col = if *ms < 45.0 {
                        Color32::from_rgb(80, 225, 130)
                    } else if *ms < 95.0 {
                        Color32::from_rgb(245, 200, 70)
                    } else {
                        Color32::from_rgb(245, 95, 95)
                    };
                    (format!("{ms:.1} ms"), col)
                }
                (None, Some(err), true) => (err.clone(), Color32::from_rgb(245, 90, 90)),
                _ => ("— ms".to_string(), Color32::from_rgb(140, 150, 165)),
            };

            ui.label(
                RichText::new(cur_text)
                    .size(if compact { 20.0 } else { 22.0 })
                    .strong()
                    .color(cur_color),
            );

            ui.separator();

            ui.vertical(|ui| {
                let min_s = ps.min_ms.map(|v| format!("{v:.0}")).unwrap_or("-".into());
                let avg_s = ps.avg_ms.map(|v| format!("{v:.1}")).unwrap_or("-".into());
                let max_s = ps.max_ms.map(|v| format!("{v:.0}")).unwrap_or("-".into());
                let jit_s = ps
                    .jitter_ms
                    .map(|v| format!("{v:.1} ms"))
                    .unwrap_or("-".into());
                ui.label(
                    RichText::new(format!("Min/Avg/Max: {min_s} / {avg_s} / {max_s} ms"))
                        .size(12.0),
                );
                let loss_col = if ps.lost > 0 {
                    Color32::from_rgb(255, 110, 110)
                } else {
                    Color32::from_rgb(160, 175, 190)
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Jitter: {jit_s}")).size(12.0));
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Loss: {}/{} ({:.1}%)",
                            ps.lost, ps.sent, loss_pct
                        ))
                        .size(12.0)
                        .color(loss_col),
                    );
                });
            });
        });

        ui.add_space(4.0);
        draw_ping_chart(ui, &ps, if compact { 62.0 } else { 88.0 });
    }

    fn render_tracert_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut tr = {
            let mut guard = self.tracert_state.lock().unwrap();
            if let Some(ip) = guard.resolved_ip {
                if guard.resolved_owner.is_none() {
                    guard.resolved_owner = self.ip_owners.get_or_enqueue(ip);
                }
            }
            for hop in &mut guard.hops {
                if hop.owner.is_none() {
                    if let Some(ip) = hop.ip {
                        hop.owner = self.ip_owners.get_or_enqueue(ip);
                    }
                }
            }
            guard.clone()
        };

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Tracert (Route Path)")
                        .size(14.5)
                        .strong()
                        .color(Color32::from_rgb(225, 232, 240)),
                );
                if tr.running {
                    ui.spinner();
                    ui.label(
                        RichText::new("Tracing...")
                            .size(12.0)
                            .color(Color32::from_rgb(100, 210, 255)),
                    );
                }
            });

            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.tracert_target_input)
                        .hint_text("Server IP or domain")
                        .desired_width(165.0),
                );
                if ui.button("Run Tracert").clicked() {
                    let target = self.tracert_target_input.trim().to_string();
                    if !target.is_empty() {
                        start_tracert(
                            target,
                            Arc::clone(&self.tracert_state),
                            Arc::clone(&self.ip_owners),
                            ctx.clone(),
                        );
                    }
                }
                if let Some(ip) = tr.resolved_ip {
                    let dest_text = match &tr.resolved_owner {
                        Some(o) => format!("→ {ip} · {}", o.short_label()),
                        None => format!("→ {ip}"),
                    };
                    let lbl = ui.add(
                        egui::Label::new(
                            RichText::new(dest_text)
                                .size(11.5)
                                .monospace()
                                .color(Color32::from_rgb(130, 210, 175)),
                        )
                        .truncate(),
                    );
                    if let Some(o) = &tr.resolved_owner {
                        lbl.on_hover_text(o.detail_label());
                    }
                }
            });

            if let Some(err) = &tr.error {
                ui.label(RichText::new(err).color(Color32::from_rgb(245, 95, 95)));
            }

            ui.separator();

            egui::ScrollArea::both()
                .id_salt("tracert_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if tr.hops.is_empty() && !tr.running {
                        ui.label(
                            RichText::new(
                                "Click \"Run Tracert\" or click Tracert on any connection on the left.",
                            )
                            .size(12.0)
                            .color(Color32::from_rgb(135, 145, 160)),
                        );
                        return;
                    }

                    let _ = &mut tr;
                    egui::Grid::new("tracert_grid")
                        .num_columns(6)
                        .spacing([8.0, 4.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.label(RichText::new("#").strong().size(12.0));
                            ui.label(RichText::new("Hop (IP / Host)").strong().size(12.0));
                            ui.label(RichText::new("Owner / ISP").strong().size(12.0));
                            ui.label(RichText::new("1").strong().size(12.0));
                            ui.label(RichText::new("2").strong().size(12.0));
                            ui.label(RichText::new("3").strong().size(12.0));
                            ui.end_row();

                            for hop in &tr.hops {
                                ui.monospace(format!("{:>2}", hop.hop));

                                let node_label = match (&hop.ip, &hop.hostname) {
                                    (Some(ip), Some(host)) => format!("{ip} ({host})"),
                                    (Some(ip), None) => ip.to_string(),
                                    (None, _) => "* (timeout)".to_string(),
                                };
                                let node_color = if hop.all_timeout {
                                    Color32::from_rgb(220, 140, 90)
                                } else {
                                    Color32::from_rgb(215, 222, 232)
                                };
                                ui.allocate_ui_with_layout(
                                    Vec2::new(170.0, 16.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&node_label)
                                                    .size(11.5)
                                                    .monospace()
                                                    .color(node_color),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&node_label);
                                    },
                                );

                                ui.allocate_ui_with_layout(
                                    Vec2::new(140.0, 16.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| match &hop.owner {
                                        Some(o) => {
                                            let col = if o.is_local {
                                                Color32::from_rgb(140, 155, 175)
                                            } else {
                                                Color32::from_rgb(130, 210, 175)
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(o.short_label())
                                                        .size(11.5)
                                                        .color(col),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(o.detail_label());
                                        }
                                        None => {
                                            ui.label(
                                                RichText::new(if hop.ip.is_some() { "..." } else { "—" })
                                                    .size(11.5)
                                                    .color(Color32::from_rgb(115, 125, 140)),
                                            );
                                        }
                                    },
                                );

                                for rtt in hop.rtts_ms {
                                    match rtt {
                                        Some(ms) => {
                                            ui.monospace(format!("{ms:.0}ms"));
                                        }
                                        None => {
                                            ui.label(
                                                RichText::new("*")
                                                    .monospace()
                                                    .color(Color32::from_rgb(220, 100, 100)),
                                            );
                                        }
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
        });
    }
}

fn render_adapter_row(ui: &mut egui::Ui, iface: &InterfaceInfo) {
    ui.horizontal(|ui| {
        let dot = if iface.is_default_internet {
            RichText::new("★").color(Color32::from_rgb(80, 220, 130))
        } else if iface.is_up {
            RichText::new("●").color(Color32::from_rgb(110, 170, 220))
        } else {
            RichText::new("○").color(Color32::from_rgb(100, 105, 115))
        };
        ui.label(dot);
        ui.label(RichText::new(&iface.name).strong().size(12.0));
        ui.label(
            RichText::new(format!("[{}]", iface.kind_label))
                .size(11.5)
                .color(if iface.is_vpn_or_tunnel {
                    Color32::from_rgb(255, 190, 75)
                } else {
                    Color32::from_rgb(140, 150, 165)
                }),
        );
        if !iface.ipv4.is_empty() {
            ui.monospace(iface.ipv4.join(","));
        }
        if iface.is_up {
            ui.label(
                RichText::new(format!(
                    "↓{} ↑{}",
                    format_bps(iface.rx_bps),
                    format_bps(iface.tx_bps)
                ))
                .size(11.5)
                .monospace()
                .color(Color32::from_rgb(140, 190, 220)),
            );
        }
    });
}

fn render_connection_row(
    ui: &mut egui::Ui,
    c: &ConnectionEntry,
    etw_active: bool,
    action_ping: &mut Option<String>,
    action_tracert: &mut Option<String>,
) {
    let remote_str = match c.remote_ip {
        Some(ip) => {
            if let Some(host) = &c.remote_host {
                format!("{ip}:{} ({host})", c.remote_port)
            } else if c.remote_port > 0 {
                format!("{ip}:{}", c.remote_port)
            } else {
                ip.to_string()
            }
        }
        None => format!("local port :{}", c.local_port),
    };

    egui::Frame::none()
        .fill(Color32::from_rgb(22, 26, 34))
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(8.0, 5.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let proto_col = match c.protocol {
                    Protocol::Tcp => Color32::from_rgb(100, 190, 255),
                    Protocol::Udp => Color32::from_rgb(250, 185, 85),
                };
                ui.label(
                    RichText::new(c.protocol.as_str())
                        .size(11.5)
                        .strong()
                        .monospace()
                        .color(proto_col),
                );

                ui.label(
                    RichText::new(&c.process_name)
                        .strong()
                        .size(12.5)
                        .color(Color32::from_rgb(228, 234, 242)),
                )
                .on_hover_text(if c.exe_path.is_empty() {
                    format!("PID: {}", c.pid)
                } else {
                    format!("PID: {}\n{}", c.pid, c.exe_path)
                });

                ui.label(
                    RichText::new("→")
                        .size(12.0)
                        .color(Color32::from_rgb(120, 130, 145)),
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(rip) = c.remote_ip {
                        if ui.small_button("Tracert").clicked() {
                            *action_tracert = Some(rip.to_string());
                        }
                        if ui.small_button("Ping").clicked() {
                            *action_ping = Some(rip.to_string());
                        }
                    }

                    if etw_active && (c.rx_bps > 0.5 || c.tx_bps > 0.5 || c.total_bytes > 0) {
                        ui.label(
                            RichText::new(format!(
                                "↓{} ↑{}",
                                format_bps(c.rx_bps),
                                format_bps(c.tx_bps)
                            ))
                            .size(11.5)
                            .monospace()
                            .color(Color32::from_rgb(120, 220, 160)),
                        );
                    } else {
                        ui.label(
                            RichText::new(&c.state)
                                .size(11.0)
                                .color(Color32::from_rgb(130, 140, 155)),
                        );
                    }

                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        let addr_text = match &c.remote_owner {
                            Some(o) => format!("{remote_str}  ·  {}", o.short_label()),
                            None => remote_str.clone(),
                        };
                        let addr_lbl = ui.add(
                            egui::Label::new(
                                RichText::new(addr_text)
                                    .size(12.0)
                                    .monospace()
                                    .color(Color32::from_rgb(185, 215, 240)),
                            )
                            .truncate(),
                        );
                        if let Some(o) = &c.remote_owner {
                            addr_lbl.on_hover_text(o.detail_label());
                        }
                    });
                });
            });
        });
    ui.add_space(3.0);
}

fn draw_ping_chart(ui: &mut egui::Ui, ps: &PingState, height: f32) {
    let width = ui.available_width().max(100.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(5.0), Color32::from_rgb(12, 15, 20));
    painter.rect_stroke(
        rect,
        Rounding::same(5.0),
        Stroke::new(1.0_f32, Color32::from_rgb(40, 48, 60)),
    );

    if ps.history.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            if ps.enabled {
                "Waiting for reply..."
            } else {
                "Turn on Ping toggle to start chart"
            },
            egui::FontId::proportional(12.0),
            Color32::from_rgb(120, 130, 145),
        );
        return;
    }

    let max_val = ps
        .history
        .iter()
        .filter_map(|s| s.rtt_ms)
        .fold(50.0_f64, f64::max)
        .max(20.0);

    let inner = rect.shrink2(Vec2::new(6.0, 6.0));
    let n = ps.history.len().max(1);
    let slot_w = (inner.width() / 90.0).max(2.0);
    let start_x = inner.right() - (n as f32 * slot_w);

    let mut prev_pt: Option<Pos2> = None;

    for (i, sample) in ps.history.iter().enumerate() {
        let x = start_x + (i as f32 + 0.5) * slot_w;
        match sample.rtt_ms {
            Some(ms) => {
                let norm = (ms / max_val).clamp(0.0, 1.0) as f32;
                let y = inner.bottom() - norm * inner.height();
                let pt = Pos2::new(x, y);
                let col = if ms < 45.0 {
                    Color32::from_rgb(80, 225, 130)
                } else if ms < 95.0 {
                    Color32::from_rgb(245, 200, 70)
                } else {
                    Color32::from_rgb(245, 95, 95)
                };
                if let Some(p0) = prev_pt {
                    painter.line_segment([p0, pt], Stroke::new(1.8_f32, Color32::from_rgb(90, 200, 250)));
                }
                painter.circle_filled(pt, 2.0, col);
                prev_pt = Some(pt);
            }
            None => {
                // Draw red vertical drop marker for packet loss
                painter.line_segment(
                    [Pos2::new(x, inner.top()), Pos2::new(x, inner.bottom())],
                    Stroke::new(2.0_f32, Color32::from_rgb(235, 65, 65)),
                );
                prev_pt = None;
            }
        }
    }

    painter.text(
        Pos2::new(inner.left() + 2.0, inner.top()),
        egui::Align2::LEFT_TOP,
        format!("{max_val:.0} ms"),
        egui::FontId::monospace(10.0),
        Color32::from_rgb(125, 135, 150),
    );
}

fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired_size = ui.spacing().interact_size.y * Vec2::new(2.1, 1.1);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool(response.id, *on);
        let radius = 0.5 * rect.height();
        let bg = if *on {
            Color32::from_rgb(55, 175, 110)
        } else {
            Color32::from_rgb(60, 68, 82)
        };
        ui.painter().rect_filled(rect, Rounding::same(radius), bg);
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = Pos2::new(circle_x, rect.center().y);
        ui.painter()
            .circle_filled(center, 0.78 * radius, Color32::WHITE);
    }
    response
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgb(20, 24, 32))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 46, 60)))
        .rounding(Rounding::same(8.0))
        .inner_margin(10.0)
}

fn format_bps(bps: f64) -> String {
    if bps < 1024.0 {
        format!("{bps:.0} B/s")
    } else if bps < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{:.2} MB/s", bps / (1024.0 * 1024.0))
    }
}

fn configure_fonts_and_style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    // Load native Windows fonts so Cyrillic renders crisply without embedding font binaries
    let prop_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    for path in prop_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_ui".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "win_ui".to_owned());
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        r"C:\Windows\Fonts\cour.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "win_mono".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.window_rounding = Rounding::same(8.0);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(32, 38, 48);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(45, 54, 68);
    visuals.widgets.active.bg_fill = Color32::from_rgb(58, 72, 92);
    ctx.set_visuals(visuals);
}
