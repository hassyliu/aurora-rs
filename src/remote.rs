//! 被控机上的具体操作（取代旧版 Ansible playbook / role）。

use std::time::Duration;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::apps::{AppSpec, config_path};
use crate::ssh::{ExecOutput, Session, sh_quote, tail};

pub const IPTABLES_SH: &str = include_str!("../assets/remote/iptables.sh");
pub const TC_SH: &str = include_str!("../assets/remote/tc.sh");
pub const INIT_SH: &str = include_str!("../assets/remote/init.sh");
pub const CLEAN_SH: &str = include_str!("../assets/remote/clean.sh");
pub const PROBE_SH: &str = include_str!("../assets/remote/probe.sh");
pub const TEMPLATE_SERVICE: &str = include_str!("../assets/remote/template.service");
pub const CADDY_TEMPLATE_SERVICE: &str = include_str!("../assets/remote/caddy-template.service");

const SCRIPT_TIMEOUT: Duration = Duration::from_secs(300);

/// 远端脚本版本指纹：变化时自动重新同步到所有服务器
pub fn scripts_hash() -> String {
    let all = [IPTABLES_SH, TC_SH, INIT_SH, TEMPLATE_SERVICE, CADDY_TEMPLATE_SERVICE].concat();
    crate::tools::hex_sha256(all.as_bytes())[..16].to_string()
}

/// 防御性处理：脚本必须是 LF 换行
fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

pub async fn iptables(sess: &Session, args: &[String]) -> Result<ExecOutput> {
    sess.run_script("bash", &lf(IPTABLES_SH), args, SCRIPT_TIMEOUT).await
}

pub async fn tc(sess: &Session, args: &[String]) -> Result<ExecOutput> {
    sess.run_script("bash", &lf(TC_SH), args, SCRIPT_TIMEOUT).await
}

pub async fn probe(sess: &Session) -> Result<ExecOutput> {
    sess.run_script("sh", &lf(PROBE_SH), &[], Duration::from_secs(30)).await
}

pub async fn clean_server(sess: &Session) -> Result<ExecOutput> {
    sess.run_script("bash", &lf(CLEAN_SH), &[], SCRIPT_TIMEOUT).await
}

/// 初始化：安装依赖、同步脚本与 service 模板（对应旧版 server.yml）
pub async fn init_server(sess: &Session, log: &mut Vec<String>) -> Result<()> {
    let out = sess.run_script("sh", &lf(INIT_SH), &[], Duration::from_secs(900)).await?;
    log.push(tail(&out.combined(), 4000));
    sync_scripts(sess).await?;
    log.push("已同步 iptables.sh / tc.sh / service 模板".into());
    Ok(())
}

pub async fn sync_scripts(sess: &Session) -> Result<()> {
    sess.write_file("/usr/local/bin/iptables.sh", lf(IPTABLES_SH).as_bytes(), "755").await?;
    sess.write_file("/usr/local/bin/tc.sh", lf(TC_SH).as_bytes(), "755").await?;
    sess.write_file("/usr/local/etc/aurora/template.service", lf(TEMPLATE_SERVICE).as_bytes(), "644").await?;
    sess.write_file("/usr/local/etc/aurora/caddy-template.service", lf(CADDY_TEMPLATE_SERVICE).as_bytes(), "644")
        .await?;
    Ok(())
}

const FACTS_SH: &str = r#"
. /etc/os-release 2>/dev/null
echo "ID=$ID"
echo "NAME=$NAME"
echo "VERSION_ID=$VERSION_ID"
echo "CODENAME=$VERSION_CODENAME"
echo "ARCH=$(uname -m)"
echo "KERNEL=$(uname -r)"
[ -f /etc/debian_version ] && echo "DEBIAN_VERSION=$(cat /etc/debian_version)"
[ -f /etc/redhat-release ] && echo "REDHAT=$(cat /etc/redhat-release)"
[ -d /run/systemd/system ] && echo "SYSTEMD=1"
exit 0
"#;

/// 采集系统信息，输出结构与旧版 Ansible facts 保持一致（config.system）
pub async fn facts(sess: &Session) -> Result<Value> {
    let out = sess.run_script("sh", FACTS_SH, &[], Duration::from_secs(30)).await?.ensure_success("采集系统信息")?;
    let get = |k: &str| {
        out.stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let id = get("ID").to_lowercase();
    let (family, distribution) = match id.as_str() {
        "debian" => ("Debian", "Debian".to_string()),
        "ubuntu" => ("Debian", "Ubuntu".to_string()),
        "centos" => ("RedHat", "CentOS".to_string()),
        "rhel" | "rocky" | "almalinux" | "fedora" | "ol" => ("RedHat", get("NAME")),
        "alpine" => ("Alpine", "Alpine".to_string()),
        "arch" => ("Archlinux", "Archlinux".to_string()),
        _ => ("", get("NAME")),
    };
    let version = if id == "debian" && !get("DEBIAN_VERSION").is_empty() { get("DEBIAN_VERSION") } else { get("VERSION_ID") };
    Ok(json!({
        "os_family": family,
        "architecture": get("ARCH"),
        "distribution": distribution,
        "distribution_version": version,
        "distribution_release": get("CODENAME"),
        "kernel": get("KERNEL"),
        "systemd": get("SYSTEMD") == "1",
    }))
}

fn render_unit(template: &str, exec_start: &str, exec_reload: Option<&str>) -> Result<String> {
    // 第二道防线：命令里出现换行就能往单元文件里注入任意指令（如 ExecStartPre）
    for c in [Some(exec_start), exec_reload].into_iter().flatten() {
        if c.chars().any(|ch| ch.is_control()) {
            anyhow::bail!("拒绝部署：启动命令包含换行或控制字符");
        }
    }
    Ok(lf(template)
        .lines()
        .map(|l| {
            if l.starts_with("ExecStart") {
                format!("ExecStart={exec_start}")
            } else if l.starts_with("ExecReload") {
                exec_reload.map(|r| format!("ExecReload={r}")).unwrap_or_else(|| l.to_string())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n")
}

/// 部署 aurora@<port>.service（对应旧版 roles/app 与 roles/caddy）
pub async fn deploy_service(sess: &Session, port_num: i64, spec: &AppSpec, log: &mut Vec<String>) -> Result<()> {
    let unit_name = format!("aurora@{port_num}");
    let unit_path = format!("/etc/systemd/system/{unit_name}.service");
    let cfg_path = config_path(port_num);

    if let Some(content) = &spec.config_file {
        if spec.is_caddy {
            let tmp = format!("{cfg_path}-temp");
            sess.write_file(&tmp, content.as_bytes(), "644").await?;
            sess.exec(
                &format!("/usr/local/bin/caddy validate --adapter caddyfile --config {}", sh_quote(&tmp)),
                None,
                Duration::from_secs(60),
            )
            .await?
            .ensure_success("caddy 配置校验")?;
            sess.exec(&format!("mv -f {} {}", sh_quote(&tmp), sh_quote(&cfg_path)), None, Duration::from_secs(30))
                .await?
                .ensure_success("写入 caddy 配置")?;
        } else {
            sess.write_file(&cfg_path, content.as_bytes(), "644").await?;
        }
        log.push(format!("已写入配置 {cfg_path}"));
    }

    let unit = if spec.is_caddy {
        render_unit(
            CADDY_TEMPLATE_SERVICE,
            &spec.command,
            Some(&format!("/usr/local/bin/caddy reload --adapter caddyfile --config {cfg_path}")),
        )?
    } else {
        render_unit(TEMPLATE_SERVICE, &spec.command, None)?
    };
    sess.write_file(&unit_path, unit.as_bytes(), "644").await?;
    log.push(format!("ExecStart={}", spec.command));

    let start = if spec.is_caddy {
        format!(
            "systemctl daemon-reload && systemctl enable {unit_name} >/dev/null 2>&1; \
             if systemctl is-active --quiet {unit_name}; then systemctl reload {unit_name} || systemctl restart {unit_name}; \
             else systemctl restart {unit_name}; fi"
        )
    } else {
        format!("systemctl daemon-reload && systemctl enable {unit_name} >/dev/null 2>&1; systemctl restart {unit_name}")
    };
    let out = sess.exec(&start, None, Duration::from_secs(120)).await?;
    if !out.stdout.trim().is_empty() || !out.stderr.trim().is_empty() {
        log.push(tail(&out.combined(), 2000));
    }

    // 给进程一点启动时间，再检查是否仍在运行
    tokio::time::sleep(Duration::from_secs(2)).await;
    let st = sess.exec(&format!("systemctl is-active {unit_name}"), None, Duration::from_secs(30)).await?;
    if st.stdout.trim() != "active" {
        let status = sess
            .exec(
                &format!(
                    "systemctl status {unit_name} --no-pager -l -n 20 2>&1; journalctl -u {unit_name} --no-pager -n 20 2>/dev/null"
                ),
                None,
                Duration::from_secs(30),
            )
            .await
            .map(|o| o.combined())
            .unwrap_or_default();
        log.push(tail(&status, 4000));
        bail!("服务 {unit_name} 启动失败：{}", summarize_systemd_error(&status));
    }
    log.push(format!("{unit_name} 运行中"));
    Ok(())
}

/// 从 systemctl status 输出中提取进程打印的错误行（与旧版 update_rule_error 的处理类似）
fn summarize_systemd_error(status: &str) -> String {
    let re = regex::Regex::new(r"\w+\[[0-9]+\]: (.*)$").expect("regex");
    let lines: Vec<String> = status
        .lines()
        .filter_map(|l| re.captures(l).map(|c| c[1].to_string()))
        .filter(|l| !l.starts_with("Started ") && !l.starts_with("Stopped "))
        .collect();
    if lines.is_empty() {
        tail(status.lines().last().unwrap_or("未知错误"), 300)
    } else {
        tail(&lines[lines.len().saturating_sub(5)..].join("\n"), 1500)
    }
}

/// 停止并删除端口上的应用服务与配置
pub async fn remove_service_files(sess: &Session, port_num: i64) -> Result<()> {
    let cmd = format!(
        "systemctl disable --now aurora@{port_num} >/dev/null 2>&1; rm -f /etc/systemd/system/aurora@{port_num}.service {} {}-temp; systemctl daemon-reload >/dev/null 2>&1; exit 0",
        config_path(port_num),
        config_path(port_num)
    );
    sess.exec(&cmd, None, Duration::from_secs(60)).await?;
    Ok(())
}

/// 解析 `iptables.sh list_rules` 输出，得到正在运行的 aurora@<port> 端口集合
pub fn running_ports(list_rules: &str) -> std::collections::HashSet<i64> {
    let re = regex::Regex::new(r"aurora@([0-9]+)\.service").expect("regex");
    list_rules.lines().filter_map(|l| re.captures(l).and_then(|c| c[1].parse().ok())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_are_lf_and_have_no_python_install() {
        for s in [IPTABLES_SH, TC_SH, INIT_SH, CLEAN_SH, PROBE_SH] {
            assert!(!s.contains('\r'), "脚本含有 CRLF");
        }
        assert!(!IPTABLES_SH.lines().any(|l| l.trim() == "install_python"));
    }

    #[test]
    fn unit_rendering() {
        let u = render_unit(TEMPLATE_SERVICE, "/usr/local/bin/gost -C /x", None).unwrap();
        assert!(render_unit(TEMPLATE_SERVICE, "/bin/true\nExecStartPre=/bin/id", None).is_err());
        assert!(u.contains("ExecStart=/usr/local/bin/gost -C /x\n"));
        assert_eq!(u.matches("ExecStart").count(), 1);
        let c = render_unit(CADDY_TEMPLATE_SERVICE, "/a run", Some("/a reload")).unwrap();
        assert!(c.contains("ExecReload=/a reload"));
    }

    #[test]
    fn parse_running() {
        let s = "aurora@8080.service ExecStart=/usr/local/bin/gost -C /usr/local/etc/aurora/8080\naurora@443.service ExecStart=/x";
        let p = running_ports(s);
        assert!(p.contains(&8080) && p.contains(&443) && p.len() == 2);
    }

    #[test]
    fn systemd_error_summary() {
        let s = "● aurora@1.service\n   Active: failed\nNov 30 gost[123]: listen tcp :1: bind: address already in use\n";
        assert_eq!(summarize_systemd_error(s), "listen tcp :1: bind: address already in use");
    }
}
