use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use windows::core::{w, PCWSTR};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::types::IpOwnerInfo;

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn winhttp_request(
    host: &str,
    port: u16,
    https: bool,
    method: &str,
    path: &str,
    headers: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    unsafe {
        let session = WinHttpOpen(
            w!("NetPulse/1.0"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }
        let session = WinHttpHandle(session);
        let _ = WinHttpSetTimeouts(session.0, 2500, 2500, 2500, 3500);

        let host_w = to_wide(host);
        let conn = WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), port, 0);
        if conn.is_null() {
            return Err("WinHttpConnect failed".to_string());
        }
        let conn = WinHttpHandle(conn);

        let method_w = to_wide(method);
        let path_w = to_wide(path);
        let flags = if https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let req = WinHttpOpenRequest(
            conn.0,
            PCWSTR(method_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        );
        if req.is_null() {
            return Err("WinHttpOpenRequest failed".to_string());
        }
        let req = WinHttpHandle(req);

        let hdr_w = headers.map(|h| h.encode_utf16().collect::<Vec<u16>>());
        let (opt_ptr, opt_len) = match body {
            Some(b) if !b.is_empty() => (Some(b.as_ptr() as *const c_void), b.len() as u32),
            _ => (None, 0),
        };

        WinHttpSendRequest(
            req.0,
            hdr_w.as_deref(),
            opt_ptr,
            opt_len,
            opt_len,
            0,
        )
        .map_err(|e| format!("WinHttpSendRequest: {e}"))?;

        WinHttpReceiveResponse(req.0, std::ptr::null_mut())
            .map_err(|e| format!("WinHttpReceiveResponse: {e}"))?;

        let mut status_code = 0u32;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status_code as *mut _ as *mut c_void),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .map_err(|e| format!("WinHttpQueryHeaders: {e}"))?;

        if status_code != 200 {
            return Err(format!("HTTP {status_code}"));
        }

        let mut out = Vec::new();
        loop {
            let mut avail = 0u32;
            WinHttpQueryDataAvailable(req.0, &mut avail)
                .map_err(|e| format!("WinHttpQueryDataAvailable: {e}"))?;
            if avail == 0 {
                break;
            }
            let mut chunk = vec![0u8; avail as usize];
            let mut read = 0u32;
            WinHttpReadData(req.0, chunk.as_mut_ptr() as *mut c_void, avail, &mut read)
                .map_err(|e| format!("WinHttpReadData: {e}"))?;
            if read == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..read as usize]);
            if out.len() > 512 * 1024 {
                break;
            }
        }
        Ok(out)
    }
}

pub fn classify_special_ip(ip: IpAddr) -> Option<IpOwnerInfo> {
    let label = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() {
                Some("Localhost")
            } else if v4.is_private() {
                Some("Local Network (LAN)")
            } else if v4.is_link_local() {
                Some("Link-Local")
            } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
                Some("Carrier-Grade NAT (CGNAT)")
            } else if v4.is_multicast() || v4.is_broadcast() {
                Some("Multicast / Broadcast")
            } else if v4.is_unspecified() {
                Some("Unspecified")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                Some("Localhost")
            } else if v6.is_unique_local() {
                Some("Local Network (ULA)")
            } else if v6.is_unicast_link_local() {
                Some("Link-Local IPv6")
            } else if v6.is_multicast() {
                Some("Multicast IPv6")
            } else if v6.is_unspecified() {
                Some("Unspecified")
            } else {
                None
            }
        }
    }?;

    Some(IpOwnerInfo {
        owner: label.to_string(),
        isp: String::new(),
        country: String::new(),
        asn: String::new(),
        is_local: true,
    })
}

#[derive(Deserialize)]
struct IpApiBatchItem {
    query: Option<String>,
    status: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    as_field: Option<String>,
}

#[derive(Deserialize)]
struct IpWhoisResp {
    success: Option<bool>,
    country_code: Option<String>,
    connection: Option<IpWhoisConn>,
}

#[derive(Deserialize)]
struct IpWhoisConn {
    asn: Option<u64>,
    org: Option<String>,
    isp: Option<String>,
}

fn build_owner_info(org: &str, isp: &str, country: &str, as_str: &str) -> Option<IpOwnerInfo> {
    let org = org.trim();
    let isp = isp.trim();
    let country = country.trim();
    let as_str = as_str.trim();

    let (asn, as_name) = if let Some(first_space) = as_str.find(' ') {
        (&as_str[..first_space], as_str[first_space + 1..].trim())
    } else if as_str.starts_with("AS") {
        (as_str, "")
    } else {
        ("", as_str)
    };

    let owner = if !org.is_empty() {
        org
    } else if !isp.is_empty() {
        isp
    } else if !as_name.is_empty() {
        as_name
    } else if !asn.is_empty() {
        asn
    } else {
        return None;
    };

    Some(IpOwnerInfo {
        owner: owner.to_string(),
        isp: isp.to_string(),
        country: country.to_string(),
        asn: asn.to_string(),
        is_local: false,
    })
}

fn parse_ip_api_batch(bytes: &[u8]) -> Result<HashMap<IpAddr, IpOwnerInfo>, String> {
    let items: Vec<IpApiBatchItem> =
        serde_json::from_slice(bytes).map_err(|e| format!("json batch: {e}"))?;
    let mut map = HashMap::new();
    for item in items {
        if item.status.as_deref() != Some("success") {
            continue;
        }
        let Some(q) = item.query.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        if let Some(info) = build_owner_info(
            item.org.as_deref().unwrap_or(""),
            item.isp.as_deref().unwrap_or(""),
            item.country_code.as_deref().unwrap_or(""),
            item.as_field.as_deref().unwrap_or(""),
        ) {
            map.insert(q, info);
        }
    }
    Ok(map)
}

fn parse_ipwhois(bytes: &[u8]) -> Result<Option<IpOwnerInfo>, String> {
    let item: IpWhoisResp =
        serde_json::from_slice(bytes).map_err(|e| format!("json ipwhois: {e}"))?;
    if item.success != Some(true) {
        return Ok(None);
    }
    let conn = item.connection.as_ref();
    let asn = conn
        .and_then(|c| c.asn)
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();
    Ok(build_owner_info(
        conn.and_then(|c| c.org.as_deref()).unwrap_or(""),
        conn.and_then(|c| c.isp.as_deref()).unwrap_or(""),
        item.country_code.as_deref().unwrap_or(""),
        &asn,
    ))
}

fn fetch_owners_batch(ips: &[IpAddr]) -> HashMap<IpAddr, IpOwnerInfo> {
    if ips.is_empty() {
        return HashMap::new();
    }

    let query_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
    if let Ok(body) = serde_json::to_vec(&query_list) {
        if let Ok(resp) = winhttp_request(
            "ip-api.com",
            80,
            false,
            "POST",
            "/batch?fields=query,status,countryCode,isp,org,as",
            Some("Content-Type: application/json\r\n"),
            Some(&body),
        ) {
            if let Ok(parsed) = parse_ip_api_batch(&resp) {
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }

    // Fallback to HTTPS ipwho.is individually (limit to a small burst)
    let mut fallback = HashMap::new();
    for ip in ips.iter().take(12) {
        let path = format!("/{ip}");
        if let Ok(resp) = winhttp_request("ipwho.is", 443, true, "GET", &path, None, None) {
            if let Ok(Some(info)) = parse_ipwhois(&resp) {
                fallback.insert(*ip, info);
            }
        }
    }
    fallback
}

pub struct IpOwnerCache {
    cache: Arc<Mutex<HashMap<IpAddr, Option<IpOwnerInfo>>>>,
    requested: Arc<Mutex<HashSet<IpAddr>>>,
    queue: Arc<Mutex<VecDeque<IpAddr>>>,
}

impl IpOwnerCache {
    pub fn new(ctx: egui::Context) -> Self {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let requested = Arc::new(Mutex::new(HashSet::new()));
        let queue = Arc::new(Mutex::new(VecDeque::new()));

        let cache_bg = Arc::clone(&cache);
        let queue_bg = Arc::clone(&queue);

        std::thread::Builder::new()
            .name("ip-owner-lookup".into())
            .spawn(move || loop {
                let mut batch = Vec::new();
                {
                    let mut q = queue_bg.lock().unwrap();
                    while batch.len() < 80 {
                        if let Some(ip) = q.pop_front() {
                            batch.push(ip);
                        } else {
                            break;
                        }
                    }
                }

                if batch.is_empty() {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }

                let resolved = fetch_owners_batch(&batch);
                {
                    let mut c = cache_bg.lock().unwrap();
                    for ip in batch {
                        c.insert(ip, resolved.get(&ip).cloned());
                    }
                }
                ctx.request_repaint();
                std::thread::sleep(Duration::from_millis(350));
            })
            .ok();

        Self {
            cache,
            requested,
            queue,
        }
    }

    pub fn get_or_enqueue(&self, ip: IpAddr) -> Option<IpOwnerInfo> {
        if let Some(local) = classify_special_ip(ip) {
            return Some(local);
        }
        {
            let c = self.cache.lock().unwrap();
            if let Some(val) = c.get(&ip) {
                return val.clone();
            }
        }
        let mut req = self.requested.lock().unwrap();
        if req.insert(ip) {
            let mut q = self.queue.lock().unwrap();
            if q.len() < 512 {
                q.push_back(ip);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_special_ip_labels() {
        let lan = classify_special_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))).unwrap();
        assert!(lan.is_local);
        assert!(lan.owner.contains("LAN"));

        let cgnat = classify_special_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 10, 5))).unwrap();
        assert!(cgnat.is_local);
        assert!(cgnat.owner.contains("CGNAT"));

        assert!(classify_special_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).is_none());
    }

    #[test]
    fn test_parse_ip_api_batch() {
        let sample = br#"[{"query":"1.1.1.1","status":"success","countryCode":"AU","isp":"Cloudflare, Inc","org":"APNIC and Cloudflare","as":"AS13335 Cloudflare, Inc."}]"#;
        let map = parse_ip_api_batch(sample).unwrap();
        let info = map.get(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).unwrap();
        assert_eq!(info.country, "AU");
        assert_eq!(info.asn, "AS13335");
        assert!(info.owner.contains("Cloudflare"));
    }

    #[test]
    fn test_parse_ipwhois() {
        let sample = br#"{"success":true,"country_code":"DE","connection":{"asn":32590,"org":"Valve Corporation","isp":"Valve Corporation"}}"#;
        let info = parse_ipwhois(sample).unwrap().unwrap();
        assert_eq!(info.owner, "Valve Corporation");
        assert_eq!(info.country, "DE");
        assert_eq!(info.asn, "AS32590");
    }
}
