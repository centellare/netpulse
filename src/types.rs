use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct IpOwnerInfo {
    pub owner: String,
    pub isp: String,
    pub country: String,
    pub asn: String,
    pub is_local: bool,
}

impl IpOwnerInfo {
    pub fn short_label(&self) -> String {
        if self.is_local || self.country.is_empty() {
            self.owner.clone()
        } else {
            format!("{} [{}]", self.owner, self.country)
        }
    }

    pub fn detail_label(&self) -> String {
        let mut parts = Vec::new();
        if !self.owner.is_empty() {
            parts.push(self.owner.clone());
        }
        if !self.isp.is_empty() && !self.isp.eq_ignore_ascii_case(&self.owner) {
            parts.push(format!("ISP: {}", self.isp));
        }
        if !self.asn.is_empty() {
            parts.push(self.asn.clone());
        }
        if !self.country.is_empty() {
            parts.push(self.country.clone());
        }
        parts.join(" · ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct InterfaceInfo {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub kind_label: String,
    pub is_vpn_or_tunnel: bool,
    pub is_up: bool,
    pub is_default_internet: bool,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub link_speed_mbps: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub pid: u32,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone)]
pub struct ConnectionEntry {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: u16,
    pub remote_host: Option<String>,
    pub remote_owner: Option<IpOwnerInfo>,
    pub state: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub total_bytes: u64,
    pub retransmits: u64,
    pub from_etw: bool,
}

#[derive(Debug, Clone)]
pub struct MonitorSnapshot {
    pub is_admin: bool,
    pub etw_active: bool,
    pub etw_error: Option<String>,
    pub active_interface: Option<InterfaceInfo>,
    pub interfaces: Vec<InterfaceInfo>,
    pub connections: Vec<ConnectionEntry>,
    pub updated_at: Instant,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PingSample {
    pub seq: u64,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PingState {
    pub target: String,
    pub resolved_ip: Option<IpAddr>,
    pub resolved_owner: Option<IpOwnerInfo>,
    pub enabled: bool,
    pub interval_ms: u64,
    pub current_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub sent: u64,
    pub lost: u64,
    pub history: VecDeque<PingSample>,
    pub last_error: Option<String>,
}

impl Default for PingState {
    fn default() -> Self {
        Self {
            target: "1.1.1.1".to_string(),
            resolved_ip: None,
            resolved_owner: None,
            enabled: false,
            interval_ms: 500,
            current_ms: None,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            jitter_ms: None,
            sent: 0,
            lost: 0,
            history: VecDeque::with_capacity(90),
            last_error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TracertHop {
    pub hop: u8,
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
    pub owner: Option<IpOwnerInfo>,
    pub rtts_ms: [Option<f64>; 3],
    pub all_timeout: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TracertState {
    pub target: String,
    pub resolved_ip: Option<IpAddr>,
    pub resolved_owner: Option<IpOwnerInfo>,
    pub running: bool,
    pub finished: bool,
    pub hops: Vec<TracertHop>,
    pub error: Option<String>,
}
