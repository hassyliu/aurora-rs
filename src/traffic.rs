//! 流量统计与限额处理（移植自旧版 tasks/utils/usage.py）。
//!
//! 统计原理：iptables.sh 为每个端口建立带注释 `UPLOAD <port>->` / `DOWNLOAD <port>->` 的计数规则，
//! 面板定期读取计数，用量 = 计数器 + *_accumulate。规则重建 / 删除后计数从 0 开始，
//! 由 db::rebase_usage 把当前用量记成新基线；意外清零（重启、iptables 被清空）由 apply_traffic 识别。

use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};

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
    ApplyTc { port_num: i64 },
    /// 已删除规则，需要清理远端端口
    CleanPort { port_id: i64, port_num: i64 },
}

/// 检查到期 / 流量限额，返回触发的动作编号。到期和超额互不影响：
/// 到期选了“不做处理”时，超额动作仍然要执行
pub fn check_limits(config: &Value, usage: i64, now_ms: i64) -> Vec<i64> {
    let mut out = Vec::new();
    let get = |k: &str| config.get(k).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    if let Some(until) = get("valid_until").filter(|v| *v > 0) {
        if now_ms >= until {
            out.extend(get("due_action").filter(|a| *a > 0));
        }
    }
    if let Some(quota) = get("quota").filter(|v| *v > 0) {
        if usage >= quota {
            out.extend(get("quota_action").filter(|a| *a > 0));
        }
    }
    out
}

/// 把一次 iptables 计数结果写入数据库
pub fn apply_traffic(c: &Connection, server_id: i64, traffic: &HashMap<i64, (i64, i64)>) -> Result<()> {
    for (num, (down, up)) in traffic {
        let Some(port) = db::get_port_by_num(c, server_id, *num)? else { continue };
        let mut u = db::get_usage(c, port.id)?;
        // 用量只会增加。算出来变小说明计数器在面板不知情时清零了，从已记录的用量接着累加
        if down + u.download_accumulate < u.download || up + u.upload_accumulate < u.upload {
            u.download_accumulate = u.download;
            u.upload_accumulate = u.upload;
        }
        u.download = down + u.download_accumulate;
        u.upload = up + u.upload_accumulate;
        db::save_usage(c, &u)?;
    }
    Ok(())
}

/// 处罚限速期间，管理员原来设置的限速保存在端口 config 的这个键里
pub const LIMIT_BACKUP: &str = "limit_backup";

const LIMIT_KEYS: [&str; 2] = ["egress_limit", "ingress_limit"];

/// 去掉处罚备份后的端口配置，以及管理员设置的 [出, 入] 限速
fn configured(port: &Port) -> (Map<String, Value>, [Option<i64>; 2]) {
    let mut cfg = db::obj(&port.config);
    let base = match cfg.remove(LIMIT_BACKUP) {
        Some(b) => LIMIT_KEYS.map(|k| b.get(k).and_then(|v| v.as_i64())),
        None => LIMIT_KEYS.map(|k| port.cfg_i64(k)),
    };
    (cfg, base.map(|v| v.filter(|v| *v > 0)))
}

/// 端口当前实际生效的 [出, 入] 限速
pub fn effective_limits(port: &Port) -> [Option<i64>; 2] {
    LIMIT_KEYS.map(|k| port.cfg_i64(k).filter(|v| *v > 0))
}

fn set_limits(cfg: &mut Map<String, Value>, limits: [Option<i64>; 2]) {
    for (k, v) in LIMIT_KEYS.iter().zip(limits) {
        match v {
            Some(v) => cfg.insert(k.to_string(), json!(v)),
            None => cfg.remove(*k),
        };
    }
}

/// 给前端的端口配置：限速显示管理员设置的值；因到期 / 超额被临时限速时，实际限速单独返回
pub fn display_config(port: &Port) -> (Value, Option<Value>) {
    let throttled = port.config.get(LIMIT_BACKUP).is_some();
    let (mut cfg, base) = configured(port);
    set_limits(&mut cfg, base);
    let [e, i] = effective_limits(port);
    (Value::Object(cfg), throttled.then(|| json!({ "egress_limit": e, "ingress_limit": i })))
}

/// 按触发的动作调整一个端口：删除规则，或者限速；动作不再触发时恢复原来的限速
fn apply_port_actions(c: &Connection, port: &Port, actions: &[i64], out: &mut Vec<LimitAction>) -> Result<()> {
    if actions.contains(&ACTION_DELETE_RULE) && db::get_rule_by_port(c, port.id)?.is_some() {
        db::delete_rule(c, port.id)?;
        db::add_remote_task(c, port.server_id, port.num, db::TASK_CLEAN)?;
        out.push(LimitAction::CleanPort { port_id: port.id, port_num: port.num });
    }
    let (mut cfg, base) = configured(port);
    // 多个动作同时触发取最严的；原来的限速更严时保持原来的，处罚不能反而提速
    let wanted = match actions.iter().filter_map(|a| action_speed_kbit(*a)).min() {
        Some(kbit) => base.map(|b| Some(b.map_or(kbit, |b| b.min(kbit)))),
        None => base,
    };
    set_limits(&mut cfg, wanted);
    if wanted != base {
        cfg.insert(LIMIT_BACKUP.into(), json!({ "egress_limit": base[0], "ingress_limit": base[1] }));
    }
    let cfg = Value::Object(cfg);
    if cfg != port.config {
        db::update_port_config(c, port.id, &cfg)?;
        if effective_limits(port) != wanted {
            db::add_remote_task(c, port.server_id, port.num, db::TASK_TC)?;
            out.push(LimitAction::ApplyTc { port_num: port.num });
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
    let mut triggered: HashMap<i64, Vec<i64>> = HashMap::new();
    for p in &ports {
        let u = db::get_usage(c, p.id)?;
        usage_by_port.insert(p.id, (u.download, u.upload));
        triggered.insert(p.id, check_limits(&p.config, u.download + u.upload, now_ms));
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
        let hit = check_limits(&config, down + up, now_ms);
        for pid in &pids {
            triggered.entry(*pid).or_default().extend(&hit);
        }
    }
    for p in &ports {
        apply_port_actions(c, p, triggered.get(&p.id).map_or(&[], |v| v.as_slice()), &mut actions)?;
    }
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::PortUsage;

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
        assert_eq!(check_limits(&json!({"valid_until": 999_999, "due_action": 8}), 0, now), vec![8]);
        assert!(check_limits(&json!({"valid_until": 2_000_000, "due_action": 8}), 0, now).is_empty());
        assert_eq!(check_limits(&json!({"quota": 100, "quota_action": 3}), 100, now), vec![3]);
        assert!(check_limits(&json!({"quota": 100, "quota_action": 3}), 99, now).is_empty());
        assert!(check_limits(&json!({}), 1 << 40, now).is_empty());
        // 到期选“不做处理”不能挡住超额动作
        let both = json!({"valid_until": 1, "due_action": 0, "quota": 100, "quota_action": 8});
        assert_eq!(check_limits(&both, 100, now), vec![8]);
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
            apply_traffic(c, 1, &t)?;
            assert_eq!(db::get_usage(c, 5)?.download, 100);
            // 规则重建：读取后计数清零，累计值保存
            t.insert(8080, (150, 20));
            apply_traffic(c, 1, &t)?;
            db::rebase_usage(c, 1, 8080)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.download_accumulate), (150, 150));
            // 新规则从 0 开始计数
            t.insert(8080, (5, 1));
            apply_traffic(c, 1, &t)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (155, 21));
            // 计数器意外清零（服务器重启等）：用量不倒退，接着累加
            t.insert(8080, (2, 0));
            apply_traffic(c, 1, &t)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (157, 21));
            // 清零用量不需要动被控机的计数器
            db::zero_usage(c, 5)?;
            apply_traffic(c, 1, &t)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (0, 0));
            t.insert(8080, (12, 3));
            apply_traffic(c, 1, &t)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (10, 3));
            // 清零后计数器又清零：不能出现负数
            db::zero_usage(c, 5)?;
            t.insert(8080, (4, 1));
            apply_traffic(c, 1, &t)?;
            let u = db::get_usage(c, 5)?;
            assert_eq!((u.download, u.upload), (4, 1));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn throttle_and_restore() {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.call_sync(|c| {
            c.execute("INSERT INTO servers (id, name, address, ssh_host) VALUES (1, 's', 'a', 'a')", [])?;
            c.execute(
                "INSERT INTO ports (id, server_id, num, config) VALUES (5, 1, 8080, ?1)",
                [json!({"quota": 100, "quota_action": 5, "egress_limit": 1000})],
            )?;
            let usage = |n: i64| PortUsage { port_id: 5, download: n, ..Default::default() };
            let limits = |c: &Connection| -> Result<(Option<i64>, Option<i64>)> {
                let p = db::get_port(c, 5)?.unwrap();
                Ok((p.cfg_i64("egress_limit"), p.cfg_i64("ingress_limit")))
            };
            assert!(check_server_limits(c, 1)?.is_empty());
            // 超额限速 30 Mbit/s：原来更严的 1 Mbit/s 保持不变，没设的方向才限到 30
            db::save_usage(c, &usage(100))?;
            assert_eq!(check_server_limits(c, 1)?, vec![LimitAction::ApplyTc { port_num: 8080 }]);
            assert_eq!(limits(c)?, (Some(1000), Some(30_000)));
            assert_eq!(db::list_remote_tasks(c, 1)?, vec![(8080, "tc".to_string())]);
            // 重复检查不会反复下发
            assert!(check_server_limits(c, 1)?.is_empty());
            // 清零后恢复成原来的设置
            db::zero_usage(c, 5)?;
            assert_eq!(check_server_limits(c, 1)?.len(), 1);
            assert_eq!(limits(c)?, (Some(1000), None));
            assert!(db::get_port(c, 5)?.unwrap().config.get(LIMIT_BACKUP).is_none());
            Ok(())
        })
        .unwrap();
    }
}
