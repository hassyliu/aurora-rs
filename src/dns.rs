//! 域名解析（与旧版顺序一致）：自定义 DNS 服务器 → Cloudflare DoH → 阿里 DoH → 系统解析 → IPv6(DoH)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde::Deserialize;

pub fn is_ipv6(s: &str) -> bool {
    s.parse::<std::net::Ipv6Addr>().is_ok()
}

pub fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// IPv6 地址加方括号，用于拼接 host:port
pub fn bracket(addr: &str) -> String {
    if is_ipv6(addr) { format!("[{addr}]") } else { addr.to_string() }
}

/// 去掉地址两端的方括号
pub fn unbracket(addr: &str) -> &str {
    let a = addr.trim();
    if a.len() >= 2 && a.starts_with('[') && a.ends_with(']') { &a[1..a.len() - 1] } else { a }
}

pub async fn resolve(hostname: &str, custom_dns: Option<&str>) -> Option<String> {
    resolve_all(hostname, custom_dns).await.into_iter().next()
}

/// 解析出全部地址（取第一个有结果的来源），首选地址排在最前
pub async fn resolve_all(hostname: &str, custom_dns: Option<&str>) -> Vec<String> {
    let host = unbracket(hostname).trim().to_string();
    if host.is_empty() {
        return vec![];
    }
    if is_ip(&host) {
        return vec![host];
    }
    if let Some(server) = custom_dns {
        let ips = udp_query_a(&host, server).await.unwrap_or_default();
        if !ips.is_empty() {
            return ips;
        }
    }
    for provider in ["cloudflare", "aliyun"] {
        let ips = doh(&host, provider, "A").await;
        if !ips.is_empty() {
            return ips;
        }
    }
    if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
        let (v4, v6): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs.partition(|a| a.is_ipv4());
        let pick = if v4.is_empty() { v6 } else { v4 };
        if !pick.is_empty() {
            return pick.iter().map(|a| a.ip().to_string()).collect();
        }
    }
    for provider in ["cloudflare", "aliyun"] {
        let ips = doh(&host, provider, "AAAA").await;
        if !ips.is_empty() {
            return ips;
        }
    }
    vec![]
}

#[derive(Deserialize)]
struct DohResp {
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

async fn doh(host: &str, provider: &str, rtype: &str) -> Vec<String> {
    let base = match provider {
        "cloudflare" => "https://cloudflare-dns.com/dns-query",
        _ => "https://dns.alidns.com/resolve",
    };
    let want: u16 = if rtype == "A" { 1 } else { 28 };
    let url = format!("{base}?name={}&type={rtype}", url::form_urlencoded::byte_serialize(host.as_bytes()).collect::<String>());
    tokio::task::spawn_blocking(move || {
        let agent: ureq::Agent =
            ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(3))).build().into();
        let mut resp = agent.get(&url).header("accept", "application/dns-json").call().ok()?;
        let body: DohResp = resp.body_mut().read_json().ok()?;
        // 只要匹配类型的记录（跳过 CNAME）；倒序使首选地址与旧版取 Answer[-1] 一致
        Some(body.answer.into_iter().rev().filter(|a| a.rtype == want && is_ip(&a.data)).map(|a| a.data).collect::<Vec<_>>())
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// 最小实现的 DNS A 记录 UDP 查询
async fn udp_query_a(host: &str, server: &str) -> Option<Vec<String>> {
    let server = server.trim();
    let addr: SocketAddr = server
        .parse()
        .ok()
        .or_else(|| server.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))?;
    let id: u16 = rand::random();
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]); // RD=1, QDCOUNT=1
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
    sock.send_to(&q, addr).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await.ok()?.ok()?;
    parse_a_response(&buf[..n], id)
}

fn parse_a_response(buf: &[u8], id: u16) -> Option<Vec<String>> {
    let mut out = Vec::new();
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]).to_string());
        }
        pos += rdlen;
    }
    Some(out)
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += len + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_helpers() {
        assert!(is_ip("1.2.3.4"));
        assert!(!is_ipv6("1.2.3.4"));
        assert!(is_ipv6("2001:db8::1"));
        assert_eq!(bracket("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(bracket("example.com"), "example.com");
        assert_eq!(unbracket("[::1]"), "::1");
    }

    #[test]
    fn parse_dns_answer() {
        // 响应：id=0x1234，1 个问题（a.com A），1 个答案（指针 + A 1.2.3.4）
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(parse_a_response(&r, 0x1234), Some(vec!["1.2.3.4".to_string()]));
        assert_eq!(parse_a_response(&r, 0x9999), None);
    }
}
