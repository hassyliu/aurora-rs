//! 服务器实时监控：定期在被控机执行 probe.sh，记录 CPU / 内存 / 磁盘 / 网速 / 负载。

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::db;
use crate::events::Event;
use crate::remote;
use crate::state::Core;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Sample {
    pub time: i64,
    pub cpu: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total: i64,
    pub mem_used: i64,
    pub swap_total: i64,
    pub swap_used: i64,
    pub disk_total: i64,
    pub disk_used: i64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub uptime: i64,
    #[serde(skip)]
    pub rx_total: i64,
    #[serde(skip)]
    pub tx_total: i64,
}

/// 解析 probe.sh 的输出
pub fn parse_probe(out: &str) -> Sample {
    let mut s = Sample::default();
    let (mut root, mut disks_total, mut disks_used) = (None, 0i64, 0i64);
    for line in out.lines() {
        let f: Vec<&str> = line.trim().split('|').collect();
        let num = |i: usize| f.get(i).and_then(|v| v.trim().parse::<f64>().ok()).unwrap_or(0.0);
        let int = |i: usize| f.get(i).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(0);
        match f[0] {
            "LOAD" => {
                s.load1 = num(1);
                s.load5 = num(2);
                s.load15 = num(3);
            }
            "UPTIME" => s.uptime = num(1) as i64,
            "CPU" => s.cpu = num(1),
            "MEM" => {
                s.mem_total = int(1);
                s.mem_used = int(2);
                s.swap_total = int(3);
                s.swap_used = int(4);
            }
            "DSK" => {
                if f.get(1) == Some(&"/") {
                    root = Some((int(2), int(3)));
                }
                disks_total += int(2);
                disks_used += int(3);
            }
            "NIC" => {
                s.rx_total += int(2);
                s.tx_total += int(3);
            }
            _ => {}
        }
    }
    let (t, u) = root.unwrap_or((disks_total, disks_used));
    s.disk_total = t;
    s.disk_used = u;
    s
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLive {
    pub online: bool,
    pub last_seen: Option<i64>,
    pub error: Option<String>,
    pub sample: Option<Sample>,
}

/// 内存中的最新状态（在线 / 最近一次采样）
#[derive(Clone, Default)]
pub struct LiveStatus {
    inner: Arc<RwLock<HashMap<i64, ServerLive>>>,
}

impl LiveStatus {
    pub async fn get(&self, id: i64) -> Option<ServerLive> {
        self.inner.read().await.get(&id).cloned()
    }

    pub async fn remove(&self, id: i64) {
        self.inner.write().await.remove(&id);
    }

    async fn update(&self, id: i64, f: impl FnOnce(&mut ServerLive)) -> ServerLive {
        let mut m = self.inner.write().await;
        let e = m.entry(id).or_insert(ServerLive { online: false, last_seen: None, error: None, sample: None });
        f(e);
        e.clone()
    }
}

/// 连接错误里带有 SSH 地址、用户名、主机密钥等细节，不给普通用户看
pub fn hide_error(live: &mut Value) {
    if live.get("error").is_some_and(|e| !e.is_null()) {
        live["error"] = json!("服务器暂时无法连接，请联系管理员");
    }
}

pub fn live_json(l: Option<&ServerLive>) -> Value {
    match l {
        Some(l) => json!({ "online": l.online, "last_seen": l.last_seen, "error": l.error, "metric": l.sample }),
        None => json!({ "online": null, "last_seen": null, "error": null, "metric": null }),
    }
}

/// 采集一台服务器
pub async fn collect(core: &Core, server: &db::Server) {
    let res: Result<Sample> = async {
        let sess = core.ssh.session(server).await?;
        let out = remote::probe(&sess).await?.ensure_success("采集监控数据")?;
        Ok(parse_probe(&out.stdout))
    }
    .await;
    let now = db::now();
    match res {
        Ok(mut s) => {
            s.time = now;
            let prev = core.live.get(server.id).await.and_then(|l| l.sample);
            if let Some(p) = prev {
                let dt = (s.time - p.time) as f64;
                if dt > 0.0 && s.rx_total >= p.rx_total && s.tx_total >= p.tx_total {
                    s.net_rx_bps = (s.rx_total - p.rx_total) as f64 * 8.0 / dt;
                    s.net_tx_bps = (s.tx_total - p.tx_total) as f64 * 8.0 / dt;
                }
            }
            let row = s.clone();
            let id = server.id;
            let saved = core
                .db
                .call(move |c| {
                    c.execute(
                        "INSERT OR REPLACE INTO server_metrics (server_id, time, cpu, load1, load5, load15, mem_total, mem_used,
                           swap_total, swap_used, disk_total, disk_used, net_rx_bps, net_tx_bps, uptime)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                        rusqlite::params![
                            id, row.time, row.cpu, row.load1, row.load5, row.load15, row.mem_total, row.mem_used,
                            row.swap_total, row.swap_used, row.disk_total, row.disk_used, row.net_rx_bps, row.net_tx_bps,
                            row.uptime
                        ],
                    )?;
                    Ok(())
                })
                .await;
            if let Err(e) = saved {
                tracing::warn!("保存监控数据失败：{e:#}");
            }
            let live = core
                .live
                .update(server.id, |l| {
                    l.online = true;
                    l.last_seen = Some(now);
                    l.error = None;
                    l.sample = Some(s);
                })
                .await;
            core.events.send(Event::Metric { server_id: server.id, online: true, data: live_json(Some(&live)) });
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let live = core
                .live
                .update(server.id, |l| {
                    l.online = false;
                    l.error = Some(msg);
                })
                .await;
            core.events.send(Event::Metric { server_id: server.id, online: false, data: live_json(Some(&live)) });
        }
    }
}

/// 查询历史数据，按时间桶聚合以控制返回点数
pub fn history(c: &rusqlite::Connection, server_id: i64, since: i64, bucket: i64) -> Result<Vec<Value>> {
    let mut st = c.prepare(
        "SELECT (time / ?3) * ?3 AS t, avg(cpu), avg(load1), avg(mem_used), max(mem_total), avg(swap_used), max(swap_total),
                avg(disk_used), max(disk_total), avg(net_rx_bps), avg(net_tx_bps)
         FROM server_metrics WHERE server_id = ?1 AND time >= ?2 GROUP BY t ORDER BY t",
    )?;
    let rows = st
        .query_map(rusqlite::params![server_id, since, bucket.max(1)], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "cpu": r.get::<_, f64>(1)?,
                "load1": r.get::<_, f64>(2)?,
                "mem_used": r.get::<_, f64>(3)? as i64,
                "mem_total": r.get::<_, i64>(4)?,
                "swap_used": r.get::<_, f64>(5)? as i64,
                "swap_total": r.get::<_, i64>(6)?,
                "disk_used": r.get::<_, f64>(7)? as i64,
                "disk_total": r.get::<_, i64>(8)?,
                "net_rx_bps": r.get::<_, f64>(9)?,
                "net_tx_bps": r.get::<_, f64>(10)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_probe_output() {
        let out = "OS|Debian GNU/Linux 12 \nLOAD|0.10|0.20|0.30\nUPTIME|12345.67\nCPU|3.50\nMEM|1000|400|200|10\nDSK|/|5000|2500\nDSK|/boot|100|50\nNIC|eth0|111|222\nNIC|eth1|1|2\n";
        let s = parse_probe(out);
        assert_eq!(s.cpu, 3.5);
        assert_eq!((s.load1, s.load15), (0.1, 0.3));
        assert_eq!((s.mem_total, s.mem_used, s.swap_used), (1000, 400, 10));
        assert_eq!((s.disk_total, s.disk_used), (5000, 2500));
        assert_eq!((s.rx_total, s.tx_total), (112, 224));
        assert_eq!(s.uptime, 12345);
    }
}
