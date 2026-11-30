use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{CurrentUser, SuperUser};
use crate::db;
use crate::error::ApiResult;
use crate::state::AppState;

/// 无需登录的公开信息（登录页使用）
pub async fn public_info(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let allow_signup = st.db.call(|c| Ok(db::settings_bool(c, "allow_signup", false))).await?;
    Ok(Json(json!({ "version": env!("CARGO_PKG_VERSION"), "allow_signup": allow_signup })))
}

/// 概览：按角色返回统计
pub async fn dashboard(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> ApiResult<Json<Value>> {
    let user = u.clone();
    let mut v = st
        .db
        .call(move |c| {
            let q = |sql: &str| -> rusqlite::Result<i64> { c.query_row(sql, [], |r| r.get(0)) };
            if user.is_admin() {
                // 超级管理员统计全部；运维只统计分配给自己的服务器（user.id 是整数，直接拼接安全）
                let scope = if user.is_superuser {
                    "1 = 1".to_string()
                } else {
                    format!("server_id IN (SELECT server_id FROM server_users WHERE user_id = {})", user.id)
                };
                let pscope = format!("p.{scope}").replace("p.1 = 1", "1 = 1");
                let mut by_method = serde_json::Map::new();
                let mut by_status = serde_json::Map::new();
                let mut st = c.prepare(&format!(
                    "SELECT r.method, count(*) FROM forward_rules r JOIN ports p ON p.id = r.port_id WHERE {pscope} GROUP BY r.method ORDER BY 2 DESC"
                ))?;
                for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                    let (m, n) = row?;
                    by_method.insert(m, json!(n));
                }
                let mut st = c.prepare(&format!(
                    "SELECT r.status, count(*) FROM forward_rules r JOIN ports p ON p.id = r.port_id WHERE {pscope} GROUP BY r.status"
                ))?;
                for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                    let (s, n) = row?;
                    by_status.insert(s, json!(n));
                }
                let mut st = c.prepare(&format!(
                    "SELECT p.id, p.server_id, s.name, p.num, p.external_num, p.notes, u.download + u.upload AS total
                     FROM port_usage u JOIN ports p ON p.id = u.port_id JOIN servers s ON s.id = p.server_id
                     WHERE total > 0 AND {pscope} ORDER BY total DESC LIMIT 8"
                ))?;
                let top: Vec<Value> = st
                    .query_map([], |r| {
                        Ok(json!({
                            "port_id": r.get::<_, i64>(0)?, "server_id": r.get::<_, i64>(1)?, "server_name": r.get::<_, String>(2)?,
                            "num": r.get::<_, i64>(3)?, "external_num": r.get::<_, Option<i64>>(4)?, "notes": r.get::<_, Option<String>>(5)?,
                            "total": r.get::<_, i64>(6)?,
                        }))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let users_sql = if user.is_superuser {
                    "SELECT count(*) FROM users".to_string()
                } else {
                    "SELECT count(*) FROM users WHERE is_ops = 0 AND is_superuser = 0".to_string()
                };
                Ok(json!({
                    "servers": q(&format!("SELECT count(*) FROM servers WHERE {}", scope.replace("server_id IN", "id IN")))?,
                    "ports": q(&format!("SELECT count(*) FROM ports p WHERE {pscope}"))?,
                    "rules": q(&format!("SELECT count(*) FROM forward_rules r JOIN ports p ON p.id = r.port_id WHERE {pscope}"))?,
                    "users": q(&users_sql)?,
                    "download": q(&format!("SELECT coalesce(sum(u.download), 0) FROM port_usage u JOIN ports p ON p.id = u.port_id WHERE {pscope}"))?,
                    "upload": q(&format!("SELECT coalesce(sum(u.upload), 0) FROM port_usage u JOIN ports p ON p.id = u.port_id WHERE {pscope}"))?,
                    "rules_by_method": by_method,
                    "rules_by_status": by_status,
                    "top_ports": top,
                }))
            } else {
                let (ports, down, up): (i64, i64, i64) = c.query_row(
                    "SELECT count(*), coalesce(sum(u.download), 0), coalesce(sum(u.upload), 0)
                     FROM port_users pu LEFT JOIN port_usage u ON u.port_id = pu.port_id WHERE pu.user_id = ?1",
                    [user.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                let servers: i64 = c.query_row("SELECT count(*) FROM server_users WHERE user_id = ?1", [user.id], |r| r.get(0))?;
                let rules: i64 = c.query_row(
                    "SELECT count(*) FROM forward_rules r JOIN port_users pu ON pu.port_id = r.port_id WHERE pu.user_id = ?1",
                    [user.id],
                    |r| r.get(0),
                )?;
                Ok(json!({ "servers": servers, "ports": ports, "rules": rules, "download": down, "upload": up }))
            }
        })
        .await?;
    // 在线服务器数量（同样按可见范围）
    let scope_user = u.clone();
    let ids: Vec<i64> = st
        .db
        .call(move |c| {
            let mut ids = Vec::new();
            for s in db::list_servers(c, true)? {
                if db::user_can_access_server(c, &scope_user, s.id)? {
                    ids.push(s.id);
                }
            }
            Ok(ids)
        })
        .await?;
    let mut online = 0;
    for id in ids {
        if st.live.get(id).await.is_some_and(|l| l.online) {
            online += 1;
        }
    }
    if u.is_admin() {
        v["online"] = json!(online);
    }
    Ok(Json(v))
}

pub async fn get_settings(State(st): State<AppState>, SuperUser(_): SuperUser) -> ApiResult<Json<Value>> {
    let cfg = st.cfg.clone();
    let v = st
        .db
        .call(move |c| {
            Ok(json!({
                "allow_signup": db::settings_bool(c, "allow_signup", false),
                "runtime": {
                    "version": env!("CARGO_PKG_VERSION"),
                    "traffic_interval": cfg.traffic_interval,
                    "ddns_interval": cfg.ddns_interval,
                    "metrics_interval": cfg.metrics_interval,
                    "metrics_retention_days": cfg.metrics_retention_days,
                    "tools_base_url": cfg.tools_base_url,
                    "dns_server": cfg.dns_server,
                    "data_dir": cfg.data_dir.display().to_string(),
                    "global_ssh_key": cfg.global_ssh_key_paths().into_iter().find(|p| p.exists()).map(|p| p.display().to_string()),
                }
            }))
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct SettingsEdit {
    allow_signup: Option<bool>,
}

pub async fn update_settings(State(st): State<AppState>, SuperUser(_): SuperUser, Json(b): Json<SettingsEdit>) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            if let Some(v) = b.allow_signup {
                db::set_setting(c, "allow_signup", &json!(v))?;
            }
            Ok(())
        })
        .await?;
    Ok(Json(json!({ "ok": true })))
}
