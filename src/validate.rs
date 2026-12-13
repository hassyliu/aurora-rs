//! 转发规则配置校验与规范化（移植自旧版 pydantic 模型 app/db/schemas/port_forward.py）。

use serde_json::{Map, Value, json};

use crate::db::Port;
use crate::dns::{bracket, is_ip, is_ipv6, unbracket};

pub const METHODS: &[&str] = &[
    "iptables",
    "gost",
    "socat",
    "realm",
    "v2ray",
    "iperf",
    "haproxy",
    "shadowsocks",
];

/// shadowsocks-rust 1.25.0 发布版（features = full）支持的加密方式。
/// 2022 系列不含 chacha8（属于 aead-cipher-2022-extra，发布版没有编进去）；流加密已弃用、不安全，只为兼容旧客户端保留。
pub const SS_ENCRYPTIONS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "chacha20-ietf",
    "rc4-md5",
];

/// 旧版（go-shadowsocks2）的加密名换成 shadowsocks-rust 的写法
pub fn ss_cipher(name: &str) -> &str {
    match name {
        "AEAD_AES_128_GCM" => "aes-128-gcm",
        "AEAD_AES_256_GCM" => "aes-256-gcm",
        "AEAD_CHACHA20_POLY1305" => "chacha20-ietf-poly1305",
        other => other,
    }
}

/// SS2022 的密码必须是“密钥长度字节数”的 Base64（与 ssservice genkey 一致）
pub fn ss2022_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

fn check_ss2022_key(method: &str, key: &str, len: usize) -> R<()> {
    use base64::Engine;
    match base64::engine::general_purpose::STANDARD.decode(key) {
        Ok(b) if b.len() == len => Ok(()),
        _ => Err(format!("{method} 的密码必须是 {len} 字节密钥的 Base64（可点“生成”，等同 ssservice genkey -m \"{method}\"）")),
    }
}

/// Xray（v26.11.9）面板允许的入站 / 出站协议与传输方式
const XRAY_INBOUNDS: &[&str] = &["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "tunnel", "dokodemo-door"];
const XRAY_OUTBOUNDS: &[&str] = &["freedom", "blackhole", "vless", "vmess", "trojan", "shadowsocks", "socks", "http"];
const XRAY_TRANSPORTS: &[&str] = &["raw", "tcp", "xhttp", "splithttp", "websocket", "ws", "grpc", "httpupgrade", "mkcp", "kcp"];

fn is_xray_tag(t: &str) -> bool {
    !t.is_empty() && t.len() <= 32 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// streamSettings：新版 Xray 已移除 http/h2、quic、domainsocket，提前拦下，免得部署后才失败
fn check_xray_stream(v: Option<&Value>, label: &str) -> R<()> {
    let Some(st) = v.and_then(|v| v.as_object()) else { return Ok(()) };
    for k in ["method", "network"] {
        if let Some(m) = st.get(k).and_then(|v| v.as_str()) {
            if matches!(m, "http" | "h2" | "h3" | "quic" | "domainsocket") {
                return Err(format!("{label}：新版 Xray 已移除 {m} 传输，请改用 XHTTP"));
            }
            if !XRAY_TRANSPORTS.contains(&m) {
                return Err(format!("{label}：不支持的传输方式 {m}"));
            }
        }
    }
    if let Some(sec) = st.get("security").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        one_of(sec, &["none", "tls", "reality"], &format!("{label}的安全层"))?;
    }
    Ok(())
}

fn validate_xray(c: &Map<String, Value>) -> R<Value> {
    let mut inbound = c.get("inbound").and_then(|v| v.as_object()).cloned().ok_or("请配置入站")?;
    let proto = inbound.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if !XRAY_INBOUNDS.contains(&proto.as_str()) {
        return Err(format!("不支持的入站协议：{proto}"));
    }
    check_xray_stream(inbound.get("streamSettings"), "入站")?;
    // 端口由面板决定，部署时写入本端口
    inbound.remove("port");
    inbound.insert("tag".into(), json!("in"));

    // 出站：兼容旧版的单个 outbound
    let outs: Vec<Value> = match c.get("outbounds") {
        Some(Value::Array(a)) => a.clone(),
        _ => match c.get("outbound").filter(|v| v.is_object()) {
            Some(o) => {
                let mut o = o.clone();
                if o.get("tag").and_then(|t| t.as_str()).is_none_or(str::is_empty) {
                    o["tag"] = json!("direct");
                }
                vec![o]
            }
            None => return Err("请至少配置一个出站".into()),
        },
    };
    if outs.is_empty() || outs.len() > 32 {
        return Err("出站数量需要在 1–32 个之间".into());
    }
    let mut tags: Vec<String> = vec![];
    for (i, o) in outs.iter().enumerate() {
        let n = i + 1;
        let obj = o.as_object().ok_or(format!("第 {n} 个出站格式不对"))?;
        let p = obj.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        if !XRAY_OUTBOUNDS.contains(&p) {
            return Err(format!("第 {n} 个出站：不支持的协议 {p}"));
        }
        let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if !is_xray_tag(tag) {
            return Err(format!("第 {n} 个出站的标识只能用字母、数字、- 和 _（1–32 位）"));
        }
        if tag == "in" || tags.iter().any(|t| t == tag) {
            return Err(format!("出站标识 {tag} 重复"));
        }
        if !matches!(p, "freedom" | "blackhole") {
            let s = obj.get("settings").and_then(|v| v.as_object());
            let addr = s.and_then(|s| s.get("address")).and_then(|v| v.as_str()).unwrap_or("");
            let port = s.and_then(|s| s.get("port")).and_then(|v| v.as_i64()).unwrap_or(0);
            if addr.is_empty() || !(1..=65535).contains(&port) {
                return Err(format!("第 {n} 个出站（{tag}）需要填写服务器地址和端口"));
            }
            check_host(addr, "出站服务器地址")?;
        }
        check_xray_stream(obj.get("streamSettings"), &format!("第 {n} 个出站"))?;
        tags.push(tag.to_string());
    }

    // 路由：规则只能指向已有的出站
    let mut routing = Map::new();
    let r = c.get("routing").and_then(|v| v.as_object());
    let ds = r.and_then(|r| r.get("domainStrategy")).and_then(|v| v.as_str()).unwrap_or("AsIs");
    routing.insert("domainStrategy".into(), json!(one_of(ds, &["AsIs", "IPIfNonMatch", "IPOnDemand"], "域名策略")?));
    let rules = r.and_then(|r| r.get("rules")).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if rules.len() > 200 {
        return Err("路由规则最多 200 条".into());
    }
    for (i, rule) in rules.iter().enumerate() {
        let n = i + 1;
        let obj = rule.as_object().ok_or(format!("第 {n} 条路由规则格式不对"))?;
        if obj.contains_key("balancerTag") {
            return Err(format!("第 {n} 条路由规则：面板暂不支持负载均衡（balancerTag）"));
        }
        let t = obj.get("outboundTag").and_then(|v| v.as_str()).unwrap_or("");
        if !tags.iter().any(|x| x == t) {
            return Err(format!("第 {n} 条路由规则指向不存在的出站「{t}」"));
        }
    }
    routing.insert("rules".into(), Value::Array(rules));

    let mut m = Map::new();
    m.insert("inbound".into(), Value::Object(inbound));
    m.insert("outbounds".into(), Value::Array(outs));
    m.insert("routing".into(), Value::Object(routing));
    if let Some(v) = c.get("dns").filter(|v| v.is_object()) {
        m.insert("dns".into(), v.clone());
    }
    m.insert("core".into(), json!("xray"));
    Ok(Value::Object(m))
}

/// gost 引导模式可选的 relay 隧道传输协议
pub const GOST_PROTOCOLS: &[&str] = &["tls", "mtls", "ws", "mws", "wss", "mwss", "kcp", "quic", "ssh"];

type R<T> = Result<T, String>;

fn get_str(c: &Map<String, Value>, k: &str) -> Option<String> {
    match c.get(k) {
        Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn req_str(c: &Map<String, Value>, k: &str, label: &str) -> R<String> {
    get_str(c, k).ok_or_else(|| format!("请填写{label}"))
}

fn get_int(c: &Map<String, Value>, k: &str) -> R<Option<i64>> {
    match c.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or_else(|| format!("{k} 必须是整数")),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s.trim().parse().map(Some).map_err(|_| format!("{k} 必须是整数")),
        Some(_) => Err(format!("{k} 必须是整数")),
    }
}

fn check_port(p: i64, label: &str) -> R<i64> {
    if !(0..=65535).contains(&p) {
        return Err(format!("无效的{label}：{p}"));
    }
    Ok(p)
}

fn req_port(c: &Map<String, Value>, k: &str, label: &str) -> R<i64> {
    let p = get_int(c, k)?.ok_or_else(|| format!("请填写{label}"))?;
    check_port(p, label)
}

/// 去掉 [ ]，与旧版 trim_address 一致
fn trim_address(a: &str) -> R<String> {
    let a = a.trim();
    if a.starts_with('[') && a.ends_with(']') {
        let inner = &a[1..a.len() - 1];
        if inner.is_empty() {
            return Err(format!("无效的地址：{a}"));
        }
        return Ok(inner.to_string());
    }
    Ok(a.to_string())
}

static HOSTNAME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_-]{1,63})*\.?$").expect("hostname regex")
});

/// 地址只能是 IP 或合法域名：这些值会进入被控机上以 root 运行的命令行和配置文件，
/// 必须拒绝空白、引号、换行、shell 元字符等一切可用于注入的字符。
pub fn check_host(a: &str, label: &str) -> R<String> {
    let a = trim_address(a)?;
    if is_ip(&a) || (a.len() <= 253 && HOSTNAME.is_match(&a)) {
        Ok(a)
    } else {
        Err(format!("无效的{label}：只能填写 IP 或域名"))
    }
}

/// 自由文本（密码、节点等）：禁止控制字符（换行会破坏 systemd 单元 / 配置文件结构）
pub fn check_text(v: &str, label: &str) -> R<String> {
    if v.chars().any(|c| c.is_control()) {
        return Err(format!("{label}不能包含换行或控制字符"));
    }
    if v.len() > 512 {
        return Err(format!("{label}过长"));
    }
    Ok(v.to_string())
}

fn one_of(v: &str, allowed: &[&str], label: &str) -> R<String> {
    if allowed.contains(&v) { Ok(v.to_string()) } else { Err(format!("无效的{label}：{v}")) }
}

fn forward_type(c: &Map<String, Value>) -> String {
    match get_str(c, "type").map(|s| s.to_uppercase()).as_deref() {
        Some("TCP") => "TCP".into(),
        Some("UDP") => "UDP".into(),
        _ => "ALL".into(),
    }
}

/// 校验并规范化规则配置；`port` 用于 gost 监听端口校验。
pub fn validate(method: &str, config: &Value, port: &Port) -> R<Value> {
    let c = match config {
        Value::Object(m) => m.clone(),
        Value::Null => Map::new(),
        _ => return Err("config 必须是对象".into()),
    };
    let out = match method {
        "iptables" | "socat" => {
            if let Some(ip) = get_str(&c, "remote_ip") {
                if !is_ip(&ip) {
                    return Err(format!("无效的 IP：{ip}"));
                }
            }
            json!({
                "type": forward_type(&c),
                "remote_address": check_host(&req_str(&c, "remote_address", "目标地址")?, "目标地址")?,
                "remote_port": req_port(&c, "remote_port", "目标端口")?,
            })
        }
        "gost" => {
            let retries = get_int(&c, "Retries")?.unwrap_or(0).clamp(0, 10);
            let mode = get_str(&c, "mode").unwrap_or_else(|| "custom".into());
            if mode != "custom" {
                let mode = one_of(&mode, &["forward", "client", "server"], "gost 模式")?;
                let label = match mode.as_str() {
                    "client" => "隧道服务端",
                    "server" => "落地",
                    _ => "目标",
                };
                let mut m = Map::new();
                m.insert("Retries".into(), json!(retries));
                m.insert("mode".into(), json!(mode));
                m.insert("remote_address".into(), json!(check_host(&req_str(&c, "remote_address", &format!("{label}地址"))?, &format!("{label}地址"))?));
                m.insert("remote_port".into(), json!(req_port(&c, "remote_port", &format!("{label}端口"))?));
                if mode != "server" {
                    m.insert("type".into(), json!(forward_type(&c)));
                }
                if mode != "forward" {
                    let proto = get_str(&c, "protocol").unwrap_or_else(|| "tls".into()).to_lowercase();
                    m.insert("protocol".into(), json!(one_of(&proto, GOST_PROTOCOLS, "隧道协议")?));
                }
                return Ok(Value::Object(m));
            }
            let serve = node_list(&c, "ServeNodes")?;
            if serve.is_empty() {
                return Err("请至少填写一个本地服务配置（ServeNodes）".into());
            }
            let chain = node_list(&c, "ChainNodes")?;
            let serve = serve.iter().map(|n| normalize_gost_node(&check_text(n, "节点")?)).collect::<R<Vec<_>>>()?;
            let chain = chain.iter().map(|n| normalize_gost_node(&check_text(n, "节点")?)).collect::<R<Vec<_>>>()?;
            verify_gost_serve_nodes(port, &serve, &chain)?;
            json!({ "Retries": retries, "ServeNodes": serve, "ChainNodes": chain })
        }
        "iperf" => {
            let mut secs = get_int(&c, "expire_second")?.unwrap_or(600);
            if secs <= 0 || secs > 24 * 3600 {
                secs = 600;
            }
            let expire_time = match c.get("expire_time").and_then(|v| v.as_f64()) {
                Some(t) if t > 0.0 => t,
                _ => (chrono::Utc::now().timestamp() + secs) as f64,
            };
            json!({ "expire_second": secs, "expire_time": expire_time })
        }
        // Xray：入站 / 出站 / 路由三个模块（方式标识沿用 v2ray）
        "v2ray" => validate_xray(&c)?,
        "realm" => {
            let cmd = one_of(
                &get_str(&c, "command").unwrap_or_else(|| "tcp".into()),
                &["tcp", "ws-in", "ws-out", "wss-in", "wss-out"],
                "realm 模式",
            )?;
            json!({
                "command": cmd,
                "remote_address": check_host(&req_str(&c, "remote_address", "目标地址")?, "目标地址")?,
                "remote_port": req_port(&c, "remote_port", "目标端口")?,
            })
        }
        "shadowsocks" => {
            let raw = req_str(&c, "encryption", "加密方式")?;
            let enc = one_of(ss_cipher(&raw), SS_ENCRYPTIONS, "加密方式")
                .map_err(|_| format!("shadowsocks-rust 不支持加密方式 {raw}，请重新选择"))?;
            let pw = check_text(&req_str(&c, "password", "密码")?, "密码")?;
            if let Some(len) = ss2022_key_len(&enc) {
                check_ss2022_key(&enc, &pw, len)?;
            }
            json!({ "password": pw, "encryption": enc, "udp": c.get("udp").and_then(|v| v.as_bool()).unwrap_or(false) })
        }
        "haproxy" => {
            let mode = one_of(&get_str(&c, "mode").unwrap_or_else(|| "tcp".into()), &["tcp", "http"], "模式")?;
            let maxconn = get_int(&c, "maxconn")?.unwrap_or(20480);
            if maxconn <= 0 {
                return Err("maxconn 必须大于 0".into());
            }
            let send_proxy = get_str(&c, "send_proxy").unwrap_or_default();
            if !send_proxy.is_empty() && send_proxy != "send-proxy" && send_proxy != "send-proxy-v2" {
                return Err(format!("无效的 send proxy：{send_proxy}"));
            }
            let balance = one_of(
                &get_str(&c, "balance_mode").unwrap_or_else(|| "roundrobin".into()),
                &["roundrobin", "static-rr", "leastconn", "first", "source"],
                "负载均衡模式",
            )?;
            let nodes = node_list(&c, "backend_nodes")?;
            if nodes.is_empty() {
                return Err("请至少填写一个后端节点".into());
            }
            let nodes = nodes.iter().map(|n| normalize_host_port(n)).collect::<R<Vec<_>>>()?;
            json!({ "mode": mode, "maxconn": maxconn, "send_proxy": send_proxy, "balance_mode": balance, "backend_nodes": nodes })
        }
        other => return Err(format!("{other} 暂不支持")),
    };
    Ok(out)
}

fn node_list(c: &Map<String, Value>, k: &str) -> R<Vec<String>> {
    match c.get(k) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) => Ok(a
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()),
        Some(_) => Err(format!("{k} 必须是列表")),
    }
}

/// "addr:port" → 规范化（IPv6 加方括号）
fn normalize_host_port(node: &str) -> R<String> {
    let (addr, port) = node.rsplit_once(':').ok_or_else(|| format!("无效的后端节点：{node}"))?;
    let p: i64 = port.parse().map_err(|_| format!("无效的后端节点：{node}"))?;
    if !(0..=65535).contains(&p) {
        return Err(format!("无效的后端节点：{node}"));
    }
    let addr = check_host(unbracket(addr), "后端节点地址")?;
    Ok(format!("{}:{p}", bracket(&addr)))
}

/// gost 节点 URL 的结构化拆分（模拟 Python urlparse 对 scheme://netloc/path?query 的处理）
pub struct GostNode<'a> {
    pub scheme: &'a str,
    pub netloc: &'a str,
    pub path: &'a str,
    pub rest: &'a str,
}

pub fn split_gost_node(node: &str) -> Option<GostNode<'_>> {
    let (scheme, after) = node.split_once("://")?;
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (netloc, tail) = after.split_at(end);
    let pend = tail.find(['?', '#']).unwrap_or(tail.len());
    let (path, rest) = tail.split_at(pend);
    Some(GostNode { scheme, netloc, path, rest })
}

fn normalize_gost_node(node: &str) -> R<String> {
    let Some(n) = split_gost_node(node) else {
        // 无 scheme 的简写（如 ":8080"），原样保留
        return Ok(node.to_string());
    };
    let (userinfo, hostport) = match n.netloc.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, n.netloc),
    };
    let (addr, port) = hostport.rsplit_once(':').ok_or_else(|| format!("无效的节点：{node}"))?;
    let p: i64 = port.parse().map_err(|_| format!("无效的节点：{node}"))?;
    if !(0..=65535).contains(&p) {
        return Err(format!("无效的节点：{node}"));
    }
    let addr = unbracket(addr);
    let hostport = if addr.is_empty() { format!(":{p}") } else { format!("{}:{p}", bracket(addr)) };
    let netloc = match userinfo {
        Some(u) => format!("{u}@{hostport}"),
        None => hostport,
    };
    let mut path = n.path.to_string();
    let p_trim = n.path.trim_start_matches('/');
    if !p_trim.is_empty() {
        if let Some((ra, rp)) = p_trim.rsplit_once(':') {
            let ra = unbracket(ra);
            path = format!("/{}:{rp}", if is_ipv6(ra) { format!("[{ra}]") } else { ra.to_string() });
        }
    }
    Ok(format!("{}://{netloc}{path}{}", n.scheme, n.rest))
}

fn node_listen_port(node: &str) -> Option<i64> {
    if let Some(rest) = node.strip_prefix(':') {
        return rest.split(['/', '?']).next()?.parse().ok();
    }
    let n = split_gost_node(node)?;
    let hostport = n.netloc.rsplit('@').next()?;
    hostport.rsplit_once(':')?.1.parse().ok()
}

/// 简单的 URL 百分号解码（gost 用 url.ParseQuery 解析查询参数，会先解码）
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 禁止会读取服务器本地文件或让服务器代为请求任意地址的节点参数
fn check_gost_query(node: &str, rest: &str) -> R<()> {
    let query = rest.strip_prefix('?').unwrap_or("").split('#').next().unwrap_or("");
    for pair in query.split(['&', ';']) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (k, v) = (percent_decode(k).trim().to_ascii_lowercase(), percent_decode(v).trim().to_ascii_lowercase());
        if k == "probe_resist" && (v.starts_with("file:") || v.starts_with("web:")) {
            return Err(format!("不允许使用 probe_resist 的 file / web 模式：{node}"));
        }
    }
    Ok(())
}

/// 按 gost 2.11.2 ParseNode 的规则拆出（协议，传输）；scheme 超过两段时 gost 两者都不认，退回 tcp 监听
fn gost_scheme(scheme: &str) -> (String, String) {
    let s = scheme.to_ascii_lowercase();
    let parts: Vec<&str> = s.split('+').collect();
    match parts[..] {
        [p] => (p.into(), p.into()),
        [p, t] => (p.into(), t.into()),
        _ => (String::new(), String::new()),
    }
}

/// gost 认识的协议；其余的（包括没写 scheme 的 auto）会被当成“自动”，同时支持 SOCKS5
const GOST_KNOWN_PROTOCOLS: &[&str] = &[
    "http", "http2", "https", "socks4", "socks4a", "socks", "socks5", "ss", "ssu", "ss2", "sni", "tcp", "udp", "rtcp", "rudp", "direct",
    "remote", "forward", "red", "redirect", "redu", "redirectu", "tun", "tap", "ftcp", "dns", "dot", "doh", "relay",
];

/// 节点是否真的在远端监听。rtcp / rudp 只有在转发链最后一个节点支持远程监听时才如此，
/// 否则 gost 会退回到在本机监听，等于可以占用服务器上的任意端口
pub fn gost_remote_listen(node: &str, chain: &[String]) -> bool {
    let Some(n) = split_gost_node(node) else { return false };
    let (_, transport) = gost_scheme(n.scheme);
    if transport != "rtcp" && transport != "rudp" {
        return false;
    }
    let Some(last) = chain.last() else { return false };
    let (p, t) = split_gost_node(last).map(|n| gost_scheme(n.scheme)).unwrap_or_default();
    matches!(p.as_str(), "socks" | "socks5") || (transport == "rtcp" && p == "forward" && t == "ssh") || !GOST_KNOWN_PROTOCOLS.contains(&p.as_str())
}

fn node_path_port(node: &str) -> Option<i64> {
    split_gost_node(node)?.path.trim_start_matches('/').rsplit_once(':')?.1.parse().ok()
}

/// 把节点里的外部端口换成实际监听端口：远端监听的换路径里的目标端口，其余换监听端口。
/// 只动这一处，用户名、密码、目标地址里碰巧相同的数字不受影响
pub fn replace_gost_port(node: &str, chain: &[String], from: i64, to: i64) -> String {
    let (old, new) = (format!(":{from}"), format!(":{to}"));
    let swap_tail = |s: &str| s.strip_suffix(&old).map(|head| format!("{head}{new}"));
    let Some(n) = split_gost_node(node) else {
        return match node_listen_port(node) {
            Some(p) if p == from => node.replacen(&old, &new, 1),
            _ => node.to_string(),
        };
    };
    if gost_remote_listen(node, chain) && node_path_port(node) == Some(from) {
        return match swap_tail(n.path) {
            Some(path) => format!("{}://{}{path}{}", n.scheme, n.netloc, n.rest),
            None => node.to_string(),
        };
    }
    match swap_tail(n.netloc) {
        Some(netloc) => format!("{}://{netloc}{}{}", n.scheme, n.path, n.rest),
        None => node.to_string(),
    }
}

/// 普通用户的 gost 自定义节点的额外限制：不能创建网卡 / 透明代理，不能让 gost 读取服务器上的文件
/// （例如用服务器自己的私钥去登录别的机器）
pub fn check_gost_tenant(config: &Value) -> R<()> {
    let nodes = ["ServeNodes", "ChainNodes"].iter().filter_map(|k| config.get(k)?.as_array()).flatten().filter_map(|v| v.as_str());
    for node in nodes {
        let scheme = split_gost_node(node).map(|n| n.scheme.to_ascii_lowercase()).unwrap_or_default();
        if let Some(s) = scheme.split('+').find(|s| matches!(*s, "tun" | "tap" | "ftcp" | "red" | "redirect" | "redu" | "redirectu")) {
            return Err(format!("不允许使用 {s} 协议：{node}"));
        }
        let query = node.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or("")).unwrap_or("");
        for pair in query.split(['&', ';']) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (k, v) = (percent_decode(k).trim().to_ascii_lowercase(), percent_decode(v).trim().to_string());
            let is_file = matches!(k.as_str(), "cert" | "key" | "ca" | "ssh_key" | "ssh_authorized_keys" | "secrets" | "c");
            if (is_file && !v.is_empty()) || v.starts_with(['/', '.', '~']) && matches!(k.as_str(), "bypass" | "hosts" | "ip" | "dns" | "peer") {
                return Err(format!("不允许使用读取服务器文件的参数 {k}：{node}"));
            }
        }
    }
    Ok(())
}

/// 本地服务（ServeNodes）只能监听分配给该规则的端口。
/// 只有确实在远端监听、转发回本机的 rtcp / rudp 可以用路径里的目标端口匹配；
/// 其他方式一律看监听端口，否则可以借“目标端口相同”占用服务器上的任意端口。
fn verify_gost_serve_nodes(port: &Port, nodes: &[String], chain: &[String]) -> R<()> {
    let num = port.display_num();
    for node in nodes {
        let parsed = split_gost_node(node);
        if let Some(n) = &parsed {
            check_gost_query(node, n.rest)?;
        } else if let Some((_, q)) = node.split_once('?') {
            check_gost_query(node, &format!("?{q}"))?;
        }
        let listen_ok = node_listen_port(node) == Some(num);
        let path_ok = gost_remote_listen(node, chain) && node_path_port(node) == Some(num);
        if !listen_ok && !path_ok {
            return Err(format!("端口不允许，ServeNode 只能使用端口 {num}：{node}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(num: i64, ext: Option<i64>) -> Port {
        Port { id: 1, server_id: 1, num, external_num: ext, config: json!({}), notes: None, is_active: true }
    }

    #[test]
    fn iptables_defaults_and_trim() {
        let v = validate("iptables", &json!({"remote_address": " [2001:db8::1] ", "remote_port": "443", "type": "x"}), &port(8080, None)).unwrap();
        assert_eq!(v["type"], "ALL");
        assert_eq!(v["remote_address"], "2001:db8::1");
        assert_eq!(v["remote_port"], 443);
        assert!(validate("iptables", &json!({"remote_address": "a", "remote_port": 70000}), &port(1, None)).is_err());
    }

    #[test]
    fn gost_nodes_normalized_and_checked() {
        let v = validate(
            "gost",
            &json!({"ServeNodes": ["tcp://:8080/2001:db8::1:443", "udp://:8080/1.2.3.4:53?ttl=30s"], "ChainNodes": ["relay+tls://u:p@[2001:db8::2]:9000"]}),
            &port(8080, None),
        )
        .unwrap();
        assert_eq!(v["ServeNodes"][0], "tcp://:8080/[2001:db8::1]:443");
        assert_eq!(v["ServeNodes"][1], "udp://:8080/1.2.3.4:53?ttl=30s");
        assert_eq!(v["ChainNodes"][0], "relay+tls://u:p@[2001:db8::2]:9000");
        // 监听别的端口应被拒绝
        assert!(validate("gost", &json!({"ServeNodes": ["tcp://:9999/1.1.1.1:80"]}), &port(8080, None)).is_err());
        // 有外部端口时按外部端口校验
        assert!(validate("gost", &json!({"ServeNodes": ["tcp://:80/1.1.1.1:80"]}), &port(8080, Some(80))).is_ok());
    }

    #[test]
    fn iperf_expire() {
        let v = validate("iperf", &json!({"expire_second": 0}), &port(1, None)).unwrap();
        assert_eq!(v["expire_second"], 600);
        assert!(v["expire_time"].as_f64().unwrap() > 0.0);
    }

    #[test]
    fn haproxy_nodes() {
        let v = validate("haproxy", &json!({"backend_nodes": ["::1:80", "a.com:443"]}), &port(1, None)).unwrap();
        assert_eq!(v["backend_nodes"][0], "[::1]:80");
        assert_eq!(v["balance_mode"], "roundrobin");
    }

    #[test]
    fn gost_guided_mode() {
        let p = port(8080, None);
        let v = validate("gost", &json!({"mode": "client", "protocol": "WSS", "type": "TCP", "remote_address": "[::1]", "remote_port": "443", "ServeNodes": ["x"]}), &p).unwrap();
        assert_eq!(v, json!({"Retries": 0, "mode": "client", "protocol": "wss", "type": "TCP", "remote_address": "::1", "remote_port": 443}));
        let v = validate("gost", &json!({"mode": "server", "remote_address": "a.com", "remote_port": 22}), &p).unwrap();
        assert_eq!(v["protocol"], "tls");
        assert!(v.get("type").is_none());
        let v = validate("gost", &json!({"mode": "forward", "remote_address": "1.1.1.1", "remote_port": 80, "protocol": "tls"}), &p).unwrap();
        assert!(v.get("protocol").is_none());
        // 地址注入、未知协议、未知模式都要拒绝
        assert!(validate("gost", &json!({"mode": "forward", "remote_address": "1.1.1.1/x", "remote_port": 80}), &p).is_err());
        assert!(validate("gost", &json!({"mode": "client", "protocol": "http", "remote_address": "1.1.1.1", "remote_port": 80}), &p).is_err());
        assert!(validate("gost", &json!({"mode": "evil", "remote_address": "1.1.1.1", "remote_port": 80}), &p).is_err());
        assert!(validate("gost", &json!({"mode": "server", "remote_address": "1.1.1.1"}), &p).is_err());
    }

    #[test]
    fn gost_serve_node_port_and_query() {
        let p = port(8080, None);
        let ok = |n: &str| validate("gost", &json!({ "ServeNodes": [n] }), &p).is_ok();
        // 普通转发：监听端口必须是分配的端口，目标端口相同不能放行
        assert!(!ok("tcp://:22/1.2.3.4:8080"));
        assert!(!ok("udp://:53/1.2.3.4:8080"));
        assert!(ok("tcp://:8080/1.2.3.4:22"));
        // rtcp / rudp 在远端监听，转发回本机分配的端口
        let via = |n: &str, chain: &str| validate("gost", &json!({ "ServeNodes": [n], "ChainNodes": [chain] }), &p).is_ok();
        assert!(via("rtcp://:2222/127.0.0.1:8080", "socks5://1.2.3.4:1080"));
        assert!(via("rudp://:2222/127.0.0.1:8080", "socks5+tls://1.2.3.4:1080"));
        assert!(via("rtcp://:2222/127.0.0.1:8080", "forward+ssh://1.2.3.4:22"));
        assert!(!via("rtcp://:2222/127.0.0.1:22", "socks5://1.2.3.4:1080"));
        // 没有可用的转发链时 gost 会在本机监听 2222，不能放行
        assert!(!ok("rtcp://:2222/127.0.0.1:8080"));
        assert!(!via("rtcp://:2222/127.0.0.1:8080", "http://1.2.3.4:80"));
        assert!(!via("rudp://:2222/127.0.0.1:8080", "forward+ssh://1.2.3.4:22"));
        // 实际传输不是 rtcp 的写法同样是本机监听
        assert!(!via("rtcp+tls://:2222/127.0.0.1:8080", "socks5://1.2.3.4:1080"));
        assert!(!via("a+rtcp+b://:2222/127.0.0.1:8080", "socks5://1.2.3.4:1080"));
        // 读本地文件 / 代为请求的探测防御参数
        assert!(!ok("http+tls://:8080?probe_resist=file:/etc/shadow"));
        assert!(!ok("http+tls://:8080?probe_resist=File%3A/etc/shadow"));
        assert!(!ok("http+tls://:8080?x=1&probe_resist=web:example.com"));
        assert!(!ok(":8080?probe_resist=file:/etc/shadow"));
        assert!(ok("http+tls://:8080?probe_resist=code:404"));
        assert!(ok("http+tls://:8080?probe_resist=%E4%B8%AD%"));
        assert!(percent_decode("a%中b") == "a%中b");
    }

    #[test]
    fn gost_port_replacement() {
        let socks = vec!["socks5://1.2.3.4:1080".to_string()];
        let r = |n: &str, chain: &[String]| replace_gost_port(n, chain, 80, 8080);
        assert_eq!(r("tcp://:80/1.2.3.4:80", &[]), "tcp://:8080/1.2.3.4:80");
        // 密码里的 :80 不能动
        assert_eq!(r("http://u:80@:80?x=1", &[]), "http://u:80@:8080?x=1");
        assert_eq!(r(":80?ttl=1", &[]), ":8080?ttl=1");
        // 远端监听换目标端口；退回本机监听时换监听端口
        assert_eq!(r("rtcp://:80/127.0.0.1:80", &socks), "rtcp://:80/127.0.0.1:8080");
        assert_eq!(r("rtcp://:80/127.0.0.1:80", &[]), "rtcp://:8080/127.0.0.1:80");
    }

    #[test]
    fn gost_tenant_restrictions() {
        let ok = |serve: &str, chain: &str| check_gost_tenant(&json!({"ServeNodes": [serve], "ChainNodes": [chain]})).is_ok();
        assert!(ok("tcp://:8080", "relay+tls://u:p@1.2.3.4:443?bypass=10.0.0.0/8"));
        assert!(!ok("tun://:8080?net=10.0.0.1/24", "relay://1.2.3.4:443"));
        assert!(!ok("redirect://:8080", "relay://1.2.3.4:443"));
        assert!(!ok("tcp://:8080", "forward+ssh://1.2.3.4:22?ssh%5Fkey=/root/.ssh/id_rsa"));
        assert!(!ok(":8080?secrets=/etc/shadow", "relay://1.2.3.4:443"));
    }

    #[test]
    fn rejects_injection() {
        let p = port(8080, None);
        for bad in ["1.2.3.4\nExecStartPre=/bin/sh", "a.com; rm -rf /", "a.com\" & id & \"", "$(id)", "a b", "`id`", "a.com:1/../x"] {
            for m in ["iptables", "socat", "realm"] {
                assert!(validate(m, &json!({"remote_address": bad, "remote_port": 1}), &p).is_err(), "{m} 接受了 {bad:?}");
            }
            assert!(validate("haproxy", &json!({"backend_nodes": [format!("{bad}:80")]}), &p).is_err());
        }
        // 密码可以有特殊字符（会被正确转义），但不能有换行
        assert!(validate("shadowsocks", &json!({"password": "p@ss \"$w0rd%", "encryption": "aes-256-gcm"}), &p).is_ok());
        assert!(validate("shadowsocks", &json!({"password": "a\rb", "encryption": "aes-256-gcm"}), &p).is_err());
        assert!(validate("gost", &json!({"ServeNodes": ["tcp://:8080/1.1.1.1:80\nX"]}), &p).is_err());
        // 正常的 IP / 域名 / IPv6 仍然可用
        for ok in ["1.2.3.4", "example.com", "[2001:db8::1]", "a-b_c.example.co.uk"] {
            assert!(validate("iptables", &json!({"remote_address": ok, "remote_port": 1}), &p).is_ok(), "{ok}");
        }
    }

    #[test]
    fn unknown_method() {
        assert!(validate("nope", &json!({}), &port(1, None)).is_err());
        // 已移除的方式不能再创建
        for m in ["brook", "caddy", "ehco", "wstunnel", "tiny_port_mapper", "node_exporter"] {
            assert!(validate(m, &json!({}), &port(1, None)).is_err(), "{m}");
        }
    }

    #[test]
    fn shadowsocks_rust_ciphers() {
        let p = port(1, None);
        let ss = |enc: &str, pw: &str| validate("shadowsocks", &json!({"encryption": enc, "password": pw}), &p);
        // 旧名称自动换成新名称
        assert_eq!(ss("AEAD_CHACHA20_POLY1305", "x").unwrap()["encryption"], "chacha20-ietf-poly1305");
        // shadowsocks-rust 不支持的旧加密
        assert!(ss("salsa20", "x").is_err());
        assert!(ss("2022-blake3-chacha8-poly1305", "x").is_err());
        // 2022：密钥长度必须正好对上
        assert!(ss("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==").is_ok()); // 16 字节
        assert!(ss("2022-blake3-aes-256-gcm", "AAAAAAAAAAAAAAAAAAAAAA==").is_err()); // 不够 32 字节
        assert!(ss("2022-blake3-aes-256-gcm", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok());
        assert!(ss("2022-blake3-aes-128-gcm", "hello-kitty").is_err());
    }

    #[test]
    fn v2ray_always_uses_xray_and_drops_caddy_tls() {
        let v = validate(
            "v2ray",
            &json!({"inbound": {"protocol": "vmess"}, "outbound": {"protocol": "freedom"}, "core": "v2ray", "reverse_proxy": 3, "tls_provider": "3", "tls_settings": {"domain": "a.com"}}),
            &port(1, None),
        )
        .unwrap();
        assert_eq!(v["core"], "xray");
        assert!(v.get("reverse_proxy").is_none() && v.get("tls_settings").is_none() && v.get("tls_provider").is_none());
        // 旧版单个 outbound 转成 outbounds，并补上标识
        assert_eq!(v["outbounds"], json!([{"protocol": "freedom", "tag": "direct"}]));
        assert_eq!(v["inbound"]["tag"], "in");
    }

    #[test]
    fn xray_inbound_outbound_router() {
        let p = port(1, None);
        let x = |cfg: Value| validate("v2ray", &cfg, &p);
        let ok = json!({
            "inbound": {"protocol": "vless", "port": 9, "streamSettings": {"method": "raw", "security": "reality"}},
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"ip": ["geoip:private"], "outboundTag": "block"}]},
        });
        let v = x(ok.clone()).unwrap();
        assert!(v["inbound"].get("port").is_none());
        assert_eq!(v["routing"]["rules"][0]["outboundTag"], "block");
        // 规则指向不存在的出站
        let mut bad = ok.clone();
        bad["routing"]["rules"][0]["outboundTag"] = json!("nope");
        assert!(x(bad).is_err());
        // 出站标识重复 / 非法
        let mut bad = ok.clone();
        bad["outbounds"][1]["tag"] = json!("direct");
        assert!(x(bad).is_err());
        let mut bad = ok.clone();
        bad["outbounds"][1]["tag"] = json!("a b");
        assert!(x(bad).is_err());
        // 新版已移除的传输
        for net in ["h2", "quic", "domainsocket"] {
            let mut bad = ok.clone();
            bad["inbound"]["streamSettings"] = json!({"network": net});
            assert!(x(bad).is_err(), "{net}");
        }
        // 代理出站必须有服务器地址和端口
        let mut bad = ok.clone();
        bad["outbounds"][1] = json!({"tag": "proxy", "protocol": "vless", "settings": {"address": "", "port": 443}});
        assert!(x(bad).is_err());
        let mut good = ok.clone();
        good["outbounds"][1] = json!({"tag": "block", "protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "x"}});
        assert!(x(good).is_ok());
        // 不在白名单里的协议
        let mut bad = ok.clone();
        bad["outbounds"][0]["protocol"] = json!("loopback");
        assert!(x(bad).is_err());
    }
}
