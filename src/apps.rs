//! 各端口功能的启动命令 / 配置文件生成（移植自旧版 tasks/functions/*.py 与 app/utils/*.py）。

use serde_json::{Value, json};

use crate::db::{Port, Rule, Server};
use crate::dns::{bracket, is_ip, is_ipv6, resolve};
use crate::validate::split_gost_node;

/// 远端部署规格
#[derive(Debug, Clone)]
pub struct AppSpec {
    /// 需要安装的工具（tools::TOOLS 中的 key）
    pub tool: &'static str,
    /// systemd ExecStart
    pub command: String,
    /// 写入 /usr/local/etc/aurora/<port> 的配置文件
    pub config_file: Option<String>,
    /// 是否通过 iptables 统计该端口流量
    pub traffic_meter: bool,
    /// iptables monitor 使用的远端 IP（仅用于注释）
    pub remote_ip: String,
    /// caddy 使用单独的 service 模板并支持 reload
    pub is_caddy: bool,
    /// 需要写回规则配置的字段（如解析出的 remote_ip）
    pub rule_updates: Vec<(String, Value)>,
}

impl AppSpec {
    fn new(tool: &'static str, command: String) -> Self {
        Self {
            tool,
            command,
            config_file: None,
            traffic_meter: true,
            remote_ip: "ANYWHERE".into(),
            is_caddy: false,
            rule_updates: vec![],
        }
    }
}

/// systemd ExecStart 参数转义：含特殊字符时加双引号，并转义 `$` `%`
pub fn sd_arg(s: &str) -> String {
    let escaped = s.replace('%', "%%").replace('$', "$$");
    if escaped.is_empty() || escaped.chars().any(|c| c.is_whitespace() || "\"'\\;".contains(c)) {
        format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        escaped
    }
}

pub fn config_path(port_num: i64) -> String {
    format!("/usr/local/etc/aurora/{port_num}")
}

pub struct BuildCtx<'a> {
    pub server: &'a Server,
    pub port: &'a Port,
    pub rule: &'a Rule,
    /// 同服务器上所有端口及规则（caddy 生成配置需要）
    pub server_rules: &'a [(Port, Rule)],
    pub custom_dns: Option<&'a str>,
}

pub async fn build(ctx: &BuildCtx<'_>) -> anyhow::Result<AppSpec> {
    let port = ctx.port;
    let rule = ctx.rule;
    let num = port.num;
    let s = |k: &str| rule.cfg_str(k).unwrap_or_default();
    let i = |k: &str| rule.cfg_i64(k).unwrap_or(0);

    let spec = match rule.method.as_str() {
        "brook" => {
            let command = s("command");
            let mut spec_updates = vec![];
            let mut remote_ip = String::new();
            if command.ends_with("relay") || command.ends_with("client") {
                let ip = resolve(&s("remote_address"), ctx.custom_dns)
                    .await
                    .ok_or_else(|| anyhow::anyhow!("无法解析目标地址 {}", s("remote_address")))?;
                spec_updates.push(("remote_ip".to_string(), json!(ip)));
                remote_ip = bracket(&ip);
            }
            let args = if command == "relay" {
                format!("relay -f :{num} -t {remote_ip}:{}", i("remote_port"))
            } else if command.ends_with("server") {
                format!("{command} -l :{num} -p {}", sd_arg(&s("password")))
            } else {
                format!(
                    "relayoverbrook -f :{num} -t {remote_ip}:{} -p {} -s {}{}:{}",
                    i("remote_port"),
                    sd_arg(&s("password")),
                    if command == "wsclient" { "ws://" } else { "" },
                    bracket(&s("server_address")),
                    i("server_port")
                )
            };
            let mut spec = AppSpec::new("brook", format!("/usr/local/bin/brook {args}"));
            spec.rule_updates = spec_updates;
            spec
        }
        "caddy" => {
            let mut spec = AppSpec::new(
                "caddy",
                format!("/usr/local/bin/caddy run --adapter caddyfile --config {}", config_path(num)),
            );
            spec.config_file = Some(caddy_config(ctx));
            spec.traffic_meter = false;
            spec.is_caddy = true;
            spec
        }
        "ehco" => {
            let tt = rule.cfg_str("transport_type").unwrap_or_else(|| "raw".into());
            let prefix = if tt.ends_with("wss") {
                "wss://"
            } else if tt != "raw" {
                "ws://"
            } else {
                ""
            };
            let remote = format!("{prefix}{}:{}", bracket(&s("remote_address")), i("remote_port"));
            AppSpec::new(
                "ehco",
                format!(
                    "/usr/local/bin/ehco -l :{num} --lt {} -r {remote} -ur {remote} --tt {tt}",
                    rule.cfg_str("listen_type").unwrap_or_else(|| "raw".into())
                ),
            )
        }
        "gost" => {
            let cfg = gost_config(port, rule);
            let mut spec = AppSpec::new("gost", format!("/usr/local/bin/gost -C {}", config_path(num)));
            spec.remote_ip = gost_remote_ip(&cfg, ctx.custom_dns).await;
            spec.config_file = Some(serde_json::to_string_pretty(&cfg)?);
            spec
        }
        "haproxy" => {
            let mut spec = AppSpec::new("haproxy", format!("/usr/sbin/haproxy -f {}", config_path(num)));
            spec.config_file = Some(haproxy_config(port, rule));
            spec
        }
        "iperf" => AppSpec::new("iperf", format!("/usr/bin/iperf3 -s -p {num}")),
        "node_exporter" => AppSpec::new(
            "node_exporter",
            format!("/usr/local/bin/node_exporter --web.listen-address=:{num} --collector.iptables"),
        ),
        "realm" => {
            let arg = match s("command").as_str() {
                "ws-in" => "-b 'ws;host=abc;path=/'",
                "ws-out" => "-a 'ws;host=abc;path=/'",
                "wss-in" => "-b 'ws;host=abc;path=/;tls;insecure;sni=abc'",
                "wss-out" => "-a 'ws;host=abc;path=/;tls;servername=abc'",
                _ => "",
            };
            AppSpec::new(
                "realm",
                format!(
                    "/usr/local/bin/realm -l [::]:{num} -u -r {}:{} {arg} --tcp-timeout 0 --udp-timeout 120",
                    bracket(&s("remote_address")),
                    i("remote_port")
                ),
            )
        }
        "shadowsocks" => {
            let enc = s("encryption");
            let udp = rule.config.get("udp").and_then(|v| v.as_bool()).unwrap_or(false);
            let cmd = if matches!(enc.as_str(), "AEAD_AES_128_GCM" | "AEAD_AES_256_GCM" | "AEAD_CHACHA20_POLY1305") {
                format!(
                    "/usr/local/bin/shadowsocks_go2 -s 0.0.0.0:{num} -cipher {enc} -password {}{}",
                    sd_arg(&s("password")),
                    if udp { " -udp" } else { "" }
                )
            } else {
                format!(
                    "/usr/local/bin/shadowsocks_go -p {num} -m {enc} -k {}{}",
                    sd_arg(&s("password")),
                    if udp { " -u" } else { "" }
                )
            };
            AppSpec::new("shadowsocks", cmd)
        }
        "socat" => {
            let remote = format!("{}:{}", bracket(&s("remote_address")), i("remote_port"));
            let t = rule.cfg_str("type").unwrap_or_else(|| "ALL".into());
            let mut parts = vec![];
            if t == "ALL" || t == "TCP" {
                parts.push(format!("socat TCP6-LISTEN:{num},fork,reuseaddr TCP:{remote}"));
            }
            if t == "ALL" || t == "UDP" {
                parts.push(format!("socat -T 120 UDP6-LISTEN:{num},fork,reuseaddr UDP:{remote}"));
            }
            AppSpec::new("socat", format!("/bin/sh -c \"{}\"", parts.join(" & ")))
        }
        "tiny_port_mapper" => {
            let ip = resolve(&s("remote_address"), ctx.custom_dns)
                .await
                .ok_or_else(|| anyhow::anyhow!("无法解析目标地址 {}", s("remote_address")))?;
            let t = rule.cfg_str("type").unwrap_or_else(|| "ALL".into());
            let mut spec = AppSpec::new(
                "tiny_port_mapper",
                format!(
                    "/usr/local/bin/tiny_port_mapper --log-level 3 --disable-color -l [::]:{num} -r {}:{} {}{}",
                    bracket(&ip),
                    i("remote_port"),
                    if t == "ALL" || t == "TCP" { "-t " } else { "" },
                    if t == "ALL" || t == "UDP" { "-u " } else { "" },
                )
                .trim_end()
                .to_string(),
            );
            spec.rule_updates.push(("remote_ip".into(), json!(ip)));
            spec
        }
        "v2ray" => {
            let core = rule.cfg_str("core").filter(|c| c == "xray").unwrap_or_else(|| "v2ray".into());
            let mut spec = AppSpec::new(
                "v2ray",
                format!(
                    "/usr/local/bin/{core}{} -config {}",
                    if core == "xray" { " -format=json" } else { "" },
                    config_path(num)
                ),
            );
            spec.config_file = Some(serde_json::to_string_pretty(&v2ray_config(port, rule))?);
            spec
        }
        "wstunnel" => {
            let proto = s("protocol");
            let cmd = if s("client_type") == "client" {
                format!(
                    "/usr/local/bin/wstunnel {}-L 0.0.0.0:{num}:127.0.0.1:{} {proto}://{}:{}",
                    if s("forward_type") == "UDP" { "-u " } else { "" },
                    i("proxy_port"),
                    s("remote_address"),
                    i("remote_port")
                )
            } else {
                format!("/usr/local/bin/wstunnel --server {proto}://0.0.0.0:{num} -r 127.0.0.1:{}", i("proxy_port"))
            };
            AppSpec::new("wstunnel", cmd)
        }
        other => anyhow::bail!("不支持的端口功能：{other}"),
    };
    Ok(spec)
}

/// gost 引导模式（forward / client / server）按结构化字段生成节点；自定义模式返回 None。
/// 节点在部署时生成，这样落地地址变化同步到 remote_address 后会自动生效。
pub fn gost_guided_nodes(cfg: &Value, listen: i64) -> Option<(Vec<String>, Vec<String>)> {
    let mode = cfg.get("mode")?.as_str()?;
    let addr = cfg.get("remote_address")?.as_str()?;
    let rport = match cfg.get("remote_port")? {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    let target = format!("{}:{rport}", bracket(addr));
    let ty = cfg.get("type").and_then(|v| v.as_str()).unwrap_or("ALL");
    let schemes: Vec<&str> = match ty {
        "TCP" => vec!["tcp"],
        "UDP" => vec!["udp"],
        _ => vec!["tcp", "udp"],
    };
    let proto = cfg.get("protocol").and_then(|v| v.as_str()).unwrap_or("tls");
    match mode {
        "forward" => Some((schemes.iter().map(|s| format!("{s}://:{listen}/{target}")).collect(), vec![])),
        "client" => Some((schemes.iter().map(|s| format!("{s}://:{listen}")).collect(), vec![format!("relay+{proto}://{target}")])),
        "server" => Some((vec![format!("relay+{proto}://:{listen}/{target}")], vec![])),
        _ => None,
    }
}

pub fn gost_config(port: &Port, rule: &Rule) -> Value {
    let retries = rule.config.get("Retries").and_then(|v| v.as_i64()).unwrap_or(0);
    if let Some((serve, chain)) = gost_guided_nodes(&rule.config, port.num) {
        return json!({ "Retries": retries, "ServeNodes": serve, "ChainNodes": chain });
    }
    let serve: Vec<String> = rule
        .config
        .get("ServeNodes")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec![format!(":{}", port.num)]);
    // 有外部端口时，把节点中的外部端口替换为实际监听端口（与旧版一致，仅替换第一处）
    let serve: Vec<String> = match port.external_num {
        Some(ext) => serve.into_iter().map(|n| n.replacen(&format!(":{ext}"), &format!(":{}", port.num), 1)).collect(),
        None => serve,
    };
    json!({
        "Retries": retries,
        "ServeNodes": serve,
        "ChainNodes": rule.config.get("ChainNodes").cloned().unwrap_or_else(|| json!([])),
    })
}

/// 与旧版 get_gost_remote_ip 一致：取第一个 ChainNode 的地址，否则取 tcp ServeNode 的转发目标
async fn gost_remote_ip(cfg: &Value, custom_dns: Option<&str>) -> String {
    let chain: Vec<&str> = cfg["ChainNodes"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    if let Some(first) = chain.first() {
        let host = split_gost_node(first)
            .map(|n| n.netloc.rsplit('@').next().unwrap_or("").to_string())
            .map(|hp| host_of(&hp))
            .unwrap_or_default();
        if host.is_empty() {
            return "127.0.0.1".into();
        }
        if is_ip(&host) {
            return host;
        }
        return resolve(&host, custom_dns).await.unwrap_or_else(|| "ANYWHERE".into());
    }
    let serve: Vec<&str> = cfg["ServeNodes"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    if let Some(tcp) = serve.iter().find(|n| n.starts_with("tcp")) {
        if let Some(n) = split_gost_node(tcp) {
            let target = n.path.trim_start_matches('/');
            if !target.is_empty() {
                let host = host_of(target);
                if is_ip(&host) {
                    return host;
                }
                if let Some(ip) = resolve(&host, custom_dns).await {
                    return ip;
                }
            }
        }
    }
    "ANYWHERE".into()
}

/// "host:port" / "[v6]:port" → host
fn host_of(hp: &str) -> String {
    if let Some(rest) = hp.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    hp.rsplit_once(':').map(|(h, _)| h).unwrap_or(hp).to_string()
}

pub fn haproxy_config(port: &Port, rule: &Rule) -> String {
    let mode = rule.cfg_str("mode").unwrap_or_else(|| "tcp".into());
    let balance = rule.cfg_str("balance_mode").unwrap_or_else(|| "roundrobin".into());
    let maxconn = rule.cfg_i64("maxconn").unwrap_or(20480);
    let send_proxy = rule.cfg_str("send_proxy").unwrap_or_default();
    let num = port.num;
    let mut s = format!(
        "\nglobal\n    ulimit-n 51200\ndefaults\n    log global\n    retries 1\n    option redispatch\n    mode {mode}\n    option dontlognull\n        timeout connect 5000\n        timeout client 95000\n        timeout server 95000\n\nfrontend {num}-in\n    bind :::{num}\n    mode {mode}\n    default_backend {num}-out\n\nbackend {num}-out\n    mode {mode}\n    balance {balance}\n"
    );
    let nodes: Vec<String> = rule
        .config
        .get("backend_nodes")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let lines: Vec<String> = nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| format!("    server server{idx} {n} check inter 10000 maxconn {maxconn} {send_proxy}"))
        .collect();
    s.push_str(&lines.join("\n"));
    s.push('\n');
    s
}

pub fn v2ray_config(port: &Port, rule: &Rule) -> Value {
    let mut inbound = rule.config.get("inbound").cloned().unwrap_or_else(|| json!({}));
    if let Value::Object(m) = &mut inbound {
        m.insert("port".into(), json!(port.num));
    }
    json!({
        "inbounds": [inbound],
        "outbounds": [rule.config.get("outbound").cloned().unwrap_or_else(|| json!({}))],
        "routing": rule.config.get("routing").cloned().unwrap_or_else(|| json!({})),
        "dns": rule.config.get("dns").cloned().unwrap_or_else(|| json!({})),
        "log": {"loglevel": "warning"},
    })
}

const CADDY_PADDING: &str = "
  tls {
    protocols tls1.2 tls1.3
    ciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    curves x25519
    alpn h2 http/1.1
  }
  header {
    Strict-Transport-Security max-age=31536000;
  }
";

/// caddy 作为 v2ray 的 TLS 反向代理：收集所有 reverse_proxy 指向本端口的 v2ray 规则
pub fn caddy_config(ctx: &BuildCtx<'_>) -> String {
    use std::collections::BTreeMap;
    let mut hosts: BTreeMap<String, BTreeMap<i64, (String, String)>> = BTreeMap::new();
    if let Some(domains) = ctx.server.config.get("domains").and_then(|v| v.as_object()) {
        for (domain, ports) in domains {
            let entry = hosts.entry(domain.clone()).or_default();
            if let Some(ports) = ports.as_object() {
                for (p, setting) in ports {
                    if let Ok(p) = p.parse::<i64>() {
                        entry.insert(
                            p,
                            (
                                setting.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                setting.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            ),
                        );
                    }
                }
            }
        }
    }
    for (p, r) in ctx.server_rules {
        if r.cfg_i64("reverse_proxy") == Some(ctx.port.id) {
            if let Some(tls) = r.config.get("tls_settings") {
                if let Some(domain) = tls.get("domain").and_then(|v| v.as_str()).filter(|d| !d.is_empty()) {
                    hosts.entry(domain.to_string()).or_default().insert(
                        p.num,
                        (
                            tls.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            tls.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        ),
                    );
                }
            }
        }
    }
    let mut config = String::from("localhost {\n  respond \"Hola, Aurora Admin Panel!\"\n}\n");
    for (domain, ports) in hosts {
        config.push_str(&format!("{domain} {{{CADDY_PADDING}"));
        for (p, (path, protocol)) in ports {
            if !path.starts_with('/') {
                continue;
            }
            match protocol.as_str() {
                "ws" => config.push_str(&format!(
                    "  @{p} {{\n    path {path}\n    header Connection *Upgrade*\n    header Upgrade websocket\n  }}\n  reverse_proxy @{p} localhost:{p} {{\n      transport http {{\n        keepalive off\n      }}\n  }}\n"
                )),
                "h2" => config.push_str(&format!(
                    "  reverse_proxy {path} localhost:{p} {{\n    transport http {{\n      keepalive off\n      versions h2c\n    }}\n  }}\n"
                )),
                _ => {}
            }
        }
        config.push_str("}\n");
    }
    config
}

/// iptables 转发参数（与旧版 iptables_runner 一致，并对 IPv6 目标传 -v=6）
pub fn iptables_forward_args(port_num: i64, forward_type: &str, remote_ip: &str, remote_port: i64) -> Vec<String> {
    let mut v = vec![format!("-t={forward_type}")];
    if is_ipv6(remote_ip) {
        v.push("-v=6".into());
    }
    v.extend(["forward".into(), port_num.to_string(), remote_ip.to_string(), remote_port.to_string()]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(num: i64, ext: Option<i64>) -> Port {
        Port { id: 3, server_id: 1, num, external_num: ext, config: json!({}), notes: None, is_active: true }
    }

    fn rule(method: &str, config: Value) -> Rule {
        Rule { id: 1, port_id: 3, method: method.into(), config, status: "pending".into(), is_active: true, log: None, updated_at: 0 }
    }

    fn server() -> Server {
        Server {
            id: 1,
            name: "s".into(),
            address: "1.1.1.1".into(),
            ssh_host: "1.1.1.1".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            ssh_password: None,
            sudo_password: None,
            ssh_key: None,
            config: json!({}),
            is_active: true,
            created_at: 0,
        }
    }

    async fn spec(method: &str, cfg: Value, p: Port) -> AppSpec {
        let s = server();
        let r = rule(method, cfg);
        build(&BuildCtx { server: &s, port: &p, rule: &r, server_rules: &[], custom_dns: None }).await.unwrap()
    }

    #[tokio::test]
    async fn commands_match_old_version() {
        let s = spec("realm", json!({"command": "tcp", "remote_address": "2001:db8::1", "remote_port": 443}), port(8080, None)).await;
        assert_eq!(s.command, "/usr/local/bin/realm -l [::]:8080 -u -r [2001:db8::1]:443  --tcp-timeout 0 --udp-timeout 120");

        let s = spec("ehco", json!({"listen_type": "raw", "transport_type": "mwss", "remote_address": "a.com", "remote_port": 9}), port(1000, None)).await;
        assert_eq!(s.command, "/usr/local/bin/ehco -l :1000 --lt raw -r wss://a.com:9 -ur wss://a.com:9 --tt mwss");

        let s = spec("socat", json!({"type": "ALL", "remote_address": "1.2.3.4", "remote_port": 80}), port(81, None)).await;
        assert_eq!(
            s.command,
            "/bin/sh -c \"socat TCP6-LISTEN:81,fork,reuseaddr TCP:1.2.3.4:80 & socat -T 120 UDP6-LISTEN:81,fork,reuseaddr UDP:1.2.3.4:80\""
        );

        let s = spec("shadowsocks", json!({"encryption": "AEAD_AES_256_GCM", "password": "p w$%", "udp": true}), port(500, None)).await;
        assert_eq!(s.command, "/usr/local/bin/shadowsocks_go2 -s 0.0.0.0:500 -cipher AEAD_AES_256_GCM -password \"p w$$%%\" -udp");

        let s = spec("wstunnel", json!({"client_type": "server", "protocol": "wss", "proxy_port": 22, "forward_type": "TCP"}), port(443, None)).await;
        assert_eq!(s.command, "/usr/local/bin/wstunnel --server wss://0.0.0.0:443 -r 127.0.0.1:22");

        let s = spec("brook", json!({"command": "relay", "remote_address": "1.2.3.4", "remote_port": 80}), port(81, None)).await;
        assert_eq!(s.command, "/usr/local/bin/brook relay -f :81 -t 1.2.3.4:80");
        assert_eq!(s.rule_updates[0].1, json!("1.2.3.4"));
    }

    #[tokio::test]
    async fn gost_external_port_and_remote_ip() {
        let s = spec("gost", json!({"ServeNodes": ["tcp://:80/1.2.3.4:443"], "ChainNodes": []}), port(8080, Some(80))).await;
        let cfg: Value = serde_json::from_str(s.config_file.as_deref().unwrap()).unwrap();
        assert_eq!(cfg["ServeNodes"][0], "tcp://:8080/1.2.3.4:443");
        assert_eq!(s.remote_ip, "1.2.3.4");
        assert_eq!(s.command, "/usr/local/bin/gost -C /usr/local/etc/aurora/8080");
    }

    #[tokio::test]
    async fn gost_guided_modes() {
        let nodes = |cfg: Value, p: Port| async move {
            let s = spec("gost", cfg, p).await;
            let cfg: Value = serde_json::from_str(s.config_file.as_deref().unwrap()).unwrap();
            (cfg["ServeNodes"].clone(), cfg["ChainNodes"].clone(), s.remote_ip)
        };
        // 直接转发：外部端口映射时监听实际端口
        let (serve, chain, ip) =
            nodes(json!({"mode": "forward", "type": "ALL", "remote_address": "1.2.3.4", "remote_port": 443}), port(8080, Some(80))).await;
        assert_eq!(serve, json!(["tcp://:8080/1.2.3.4:443", "udp://:8080/1.2.3.4:443"]));
        assert_eq!(chain, json!([]));
        assert_eq!(ip, "1.2.3.4");

        let (serve, chain, ip) =
            nodes(json!({"mode": "client", "type": "TCP", "protocol": "wss", "remote_address": "2001:db8::1", "remote_port": 9000}), port(1000, None)).await;
        assert_eq!(serve, json!(["tcp://:1000"]));
        assert_eq!(chain, json!(["relay+wss://[2001:db8::1]:9000"]));
        assert_eq!(ip, "2001:db8::1");

        let (serve, chain, _) = nodes(json!({"mode": "server", "protocol": "tls", "remote_address": "a.com", "remote_port": "22"}), port(9000, None)).await;
        assert_eq!(serve, json!(["relay+tls://:9000/a.com:22"]));
        assert_eq!(chain, json!([]));
    }

    #[tokio::test]
    async fn v2ray_sets_inbound_port() {
        let s = spec("v2ray", json!({"inbound": {"protocol": "vmess"}, "outbound": {"protocol": "freedom"}, "core": "xray"}), port(1234, None)).await;
        let cfg: Value = serde_json::from_str(s.config_file.as_deref().unwrap()).unwrap();
        assert_eq!(cfg["inbounds"][0]["port"], 1234);
        assert_eq!(s.command, "/usr/local/bin/xray -format=json -config /usr/local/etc/aurora/1234");
    }

    #[test]
    fn iptables_args() {
        assert_eq!(iptables_forward_args(80, "ALL", "1.2.3.4", 8080), vec!["-t=ALL", "forward", "80", "1.2.3.4", "8080"]);
        assert_eq!(iptables_forward_args(80, "TCP", "::1", 1), vec!["-t=TCP", "-v=6", "forward", "80", "::1", "1"]);
    }

    #[test]
    fn systemd_quoting() {
        assert_eq!(sd_arg("abc"), "abc");
        assert_eq!(sd_arg("a b"), "\"a b\"");
        assert_eq!(sd_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(sd_arg("$x"), "$$x");
    }
}
