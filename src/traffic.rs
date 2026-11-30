//! 流量统计与限额处理（移植自旧版 tasks/utils/usage.py）。
//!
//! 统计原理：iptables.sh 为每个端口建立带注释 `UPLOAD <port>->` / `DOWNLOAD <port>->` 的计数规则，
//! 面板定期读取计数。规则重建时计数会清零，因此重建前先读取一次，累加进 *_accumulate。

use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::db::{self, Port};

static TRAFFIC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/\* (UPLOAD|DOWNLOAD)(?:-UDP)? ([0-9]+)->").expect("regex"));

/// 端口号 → (下载字节, 上传字节)
pub fn parse_traffic(out: &str) -> HashMap<i64, (i64, i64)> {
    let mut map: HashMap<i64, (i64, i64)> = HashMap::new();
    for line in out.lines() {
        let Some(cap) = TRAFFIC_RE.captures(line) else { continue };
        let Ok(port) = cap[2].parse::<i64>() else { continue };
        // iptables -nxvL 的第二列是字节数
        let Some(bytes) = line.split_whitespace().nth(1).and_then(|b| b.parse::<i64>().ok()) else { continue };
        let e = map.entry(port).or_default();
        if &cap[1] == "DOWNLOAD" {
            e.0 += bytes;
        } else {
            e.1 += bytes;
        }
    }
    map
}

/// 限额触发的动作（与旧版 LimitActionEnum 编号一致）
pub fn action_speed_kbit(action: i64) -> Option<i64> {
    match action {
        1 => Some(10),
        2 => Some(100),
        3 => Some(1_000),
        4 => Some(10_000),
        5 => Some(30_000),
        6 => Some(100_000),
        7 => Some(1_000_000),
        _ => None,
    }
}
pub const ACTION_DELETE_RULE: i64 = 8;

#[derive(Debug, Clone, PartialEq)]
pub enum LimitAction {
    /// 已更新端口限速配置，需要下发 tc
    ApplyTc { port_id: i64 },
    /// 已删除规则，需要清理远端端口
    CleanPort { port_id: i64, port_num: i64 },
}

/// 检查到期 / 流量限额，返回应执行的动作编号
pub fn check_limits(config: &Value, usage: i64, now_ms: i64) -> Option<i64> {
    let get = |k: &str| config.get(k).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    if let Some(until) = get("valid_until").filter(|v| *v > 0) {
        if now_ms >= until {
            return Some(get("due_action").unwrap_or(0));
        }
    }
    if let Some(quota) = get("quota").filter(|v| *v > 0) {
        if usage >= quota {
            return Some(get("quota_action").unwrap_or(0));
        }
    }
    None
}

/// 把一次 iptables 计数结果写入数据库。`accumulate=true` 表示计数即将被清零（规则重建/删除）。
pub fn apply_traffic(c: &Connection, server_id: i64, traffic: &HashMap<i64, (i64, i64)>, accumulate: bool) -> Result<bool> {
    let mut changed = false;
    for (num, (down, up)) in traffic {
        let Some(port) = db::get_port_by_num(c, server_id, *num)? else { continue };
        let mut u = db::get_usage(c, port.id)?;
        let download = down + u.download_accumulate;
        let upload = up + u.upload_accumulate;
        if download != u.download || upload != u.upload || accumulate {
            changed = true;
        }
        u.download = download;
        u.upload = upload;
        if accumulate {
            u.download_accumulate = download;
            u.upload_accumulate = upload;
        }
        db::save_usage(c, &u)?;
    }
    Ok(changed)
}

/// 对一个端口执行限额动作
fn apply_port_action(c: &Connection, port: &Port, action: i64, out: &mut Vec<LimitAction>) -> Result<()> {
    if action == ACTION_DELETE_RULE {
        if db::get_rule_by_port(c, port.id)?.is_some() {
            db::delete_rule(c, port.id)?;
            out.push(LimitAction::CleanPort { port_id: port.id, port_num: port.num });
        }
    } else if let Some(kbit) = action_speed_kbit(action) {
        if port.cfg_i64("egress_limit") != Some(kbit) || port.cfg_i64("ingress_limit") != Some(kbit) {
            let mut cfg = db::obj(&port.config);
            cfg.insert("egress_limit".into(), json!(kbit));
            cfg.insert("ingress_limit".into(), json!(kbit));
            db::update_port_config(c, port.id, &Value::Object(cfg))?;
            out.push(LimitAction::ApplyTc { port_id: port.id });
        }
    }
    Ok(())
}

/// 用量更新后检查端口与服务器用户的限额
pub fn check_server_limits(c: &Connection, server_id: i64) -> Result<Vec<LimitAction>> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut actions = Vec::new();
    let ports = db::list_ports(c, server_id)?;
    let mut usage_by_port: HashMap<i64, (i64, i64)> = HashMap::new();
    for p in &ports {
        let u = db::get_usage(c, p.id)?;
        usage_by_port.insert(p.id, (u.download, u.upload));
        if let Some(action) = check_limits(&p.config, u.download + u.upload, now_ms) {
            apply_port_action(c, p, action, &mut actions)?;
        }
    }
    // 服务器用户：汇总其在本服务器上所有端口的用量
    let mut st = c.prepare("SELECT id, user_id, config FROM server_users WHERE server_id = ?1")?;
    let sus: Vec<(i64, i64, Value)> =
        st.query_map([server_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
    for (su_id, user_id, config) in sus {
        let mut st = c.prepare(
            "SELECT pu.port_id FROM port_users pu JOIN ports p ON p.id = pu.port_id WHERE p.server_id = ?1 AND pu.user_id = ?2",
        )?;
        let pids: Vec<i64> = st.query_map([server_id, user_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let (mut down, mut up) = (0i64, 0i64);
        for pid in &pids {
            if let Some((d, u)) = usage_by_port.get(pid) {
                down += d;
                up += u;
            }
        }
        c.execute("UPDATE server_users SET download = ?1, upload = ?2 WHERE id = ?3", params![down, up, su_id])?;
        if let Some(action) = check_limits(&config, down + up, now_ms) {
            for p in ports.iter().filter(|p| pids.contains(&p.id)) {
                // 重新读取，避免使用上面已被修改前的配置
                if let Some(fresh) = db::get_port(c, p.id)? {
                    apply_port_action(c, &fresh, action, &mut actions)?;
                }
            }
        }
    }
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
   12     3456 ACCEPT     tcp  --  *      *       0.0.0.0/0            1.2.3.4              tcp dpt:443 /* UPLOAD 8080->1.2.3.4:443 */
   10     9999 ACCEPT     tcp  --  *      *       1.2.3.4              0.0.0.0/0            /* DOWNLOAD 8080->1.2.3.4:443 */
    1      100 ACCEPT     udp  --  *      *       0.0.0.0/0            1.2.3.4              udp dpt:443 /* UPLOAD-UDP 8080->1.2.3.4:443 */
    5      500 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:9000 /* UPLOAD 9000->ANYWHERE */
    0        0 DNAT       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:8080 /* FORWARD 8080->1.2.3.4:443 */
";

    #[test]
    fn parses_counters() {
        let m = parse_traffic(SAMPLE);
        assert_eq!(m[&8080], (9999, 3456 + 100));
        assert_eq!(m[&9000], (0, 500));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn limits() {
        let now = 1_000_000;
        assert_eq!(check_limits(&json!({"valid_until": 999_999, "due_action": 8}), 0, now), Some(8));
        assert_eq!(check_limits(&json!({"valid_until": 2_000_000, "due_action": 8}), 0, now), None);
        assert_eq!(check_limits(&json!({"quota": 100, "quota_action": 3}), 100, now), Some(3));
        assert_eq!(check_limits(&json!({"quota": 100, "quota_action": 3}), 99, now), None);
        assert_eq!(check_limits(&json!({}), 1 << 40, now), None);
        assert_eq!(action_speed_kbit(3), Some(1000));
    }

    #[test]
    fn accumulate_flow() {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.call_sync(|c| {
            c.execute("INSERT INTO servers (id, name, address, ssh_host) VALUES (1, 's', 'a', 'a')", [])?;
            c.execute("INSERT INTO ports (id, server_id, num) VALUES (5, 1, 8080)", [])?;
            let mut t = HashMap::new();
            t.insert(8080, (100, 10));
            apply_traffic(c, 1, &t, false)?;
            assert_eq!(db::get_usage(c, 5)?.download, 100);
            // 规则重建：读取后计数清零，累计值保存
            t.insert(8080, (150, 20));
            apply_traffic(c, 1, &t, true)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.download_accumulate), (150, 150));
            // 新规则从 0 开始计数
            t.insert(8080, (5, 1));
            apply_traffic(c, 1, &t, false)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (155, 21));
            Ok(())
        })
        .unwrap();
    }
}
