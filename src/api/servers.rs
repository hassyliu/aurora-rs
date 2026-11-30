use axum::Json;
use axum::extract::{Path, Query, State};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{double_option, server_for};
use crate::auth::{AdminUser, CurrentUser, SuperUser};
use crate::db::{self, Server, User};
use crate::error::{ApiResult, AppError};
use crate::events::Event;
use crate::metrics::{self, live_json};
use crate::state::AppState;
use crate::validate::METHODS;
use crate::worker::Job;

/// 普通用户可见的 config 字段：系统信息、各功能禁用开关与版本
fn public_config(cfg: &Value) -> Value {
    let mut out = Map::new();
    if let Some(m) = cfg.as_object() {
        for (k, v) in m {
            if k == "system" || k.ends_with("_disabled") || METHODS.contains(&k.as_str()) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn server_json(c: &Connection, s: &Server, user: &User, live: Value) -> rusqlite::Result<Value> {
    let admin = user.is_admin();
    if admin {
        let (ports, rules, users): (i64, i64, i64) = c.query_row(
            "SELECT (SELECT count(*) FROM ports WHERE server_id = ?1),
                    (SELECT count(*) FROM forward_rules r JOIN ports p ON p.id = r.port_id WHERE p.server_id = ?1),
                    (SELECT count(*) FROM server_users WHERE server_id = ?1)",
            [s.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let (down, up): (i64, i64) = c.query_row(
            "SELECT coalesce(sum(u.download), 0), coalesce(sum(u.upload), 0) FROM port_usage u JOIN ports p ON p.id = u.port_id WHERE p.server_id = ?1",
            [s.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(json!({
            "id": s.id,
            "name": s.name,
            "address": s.address,
            "ssh_host": s.ssh_host,
            "ssh_port": s.ssh_port,
            "ssh_user": s.ssh_user,
            "has_ssh_password": s.ssh_password.as_deref().is_some_and(|p| !p.is_empty()),
            "has_sudo_password": s.sudo_password.as_deref().is_some_and(|p| !p.is_empty()),
            "has_ssh_key": s.ssh_key.as_deref().is_some_and(|p| !p.trim().is_empty()),
            "config": s.config,
            "is_active": s.is_active,
            "created_at": s.created_at,
            "port_count": ports,
            "rule_count": rules,
            "user_count": users,
            "usage": { "download": down, "upload": up },
            "live": live,
        }))
    } else {
        let (ports, down, up): (i64, i64, i64) = c.query_row(
            "SELECT count(*), coalesce(sum(u.download), 0), coalesce(sum(u.upload), 0)
             FROM port_users pu JOIN ports p ON p.id = pu.port_id LEFT JOIN port_usage u ON u.port_id = p.id
             WHERE p.server_id = ?1 AND pu.user_id = ?2",
            [s.id, user.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let su_cfg: Option<Value> = c
            .query_row("SELECT config FROM server_users WHERE server_id = ?1 AND user_id = ?2", [s.id, user.id], |r| r.get(0))
            .ok();
        Ok(json!({
            "id": s.id,
            "name": s.name,
            "address": s.address,
            "config": public_config(&s.config),
            "is_active": s.is_active,
            "port_count": ports,
            "usage": { "download": down, "upload": up },
            "limits": su_cfg,
            "live": live,
        }))
    }
}

pub async fn list(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> ApiResult<Json<Value>> {
    let user = u.clone();
    let servers = st
        .db
        .call(move |c| {
            if user.is_superuser {
                return db::list_servers(c, false);
            }
            // 运维与普通用户只能看到分配给自己的服务器（与旧版一致）
            let mut stmt = c.prepare(&format!(
                "SELECT {} FROM servers WHERE is_active = 1 AND id IN (SELECT server_id FROM server_users WHERE user_id = ?1)
                 ORDER BY name COLLATE NOCASE",
                Server::COLS
            ))?;
            Ok(stmt.query_map([user.id], Server::from_row)?.collect::<rusqlite::Result<_>>()?)
        })
        .await?;
    let mut lives = Vec::with_capacity(servers.len());
    for s in &servers {
        lives.push(live_json(st.live.get(s.id).await.as_ref()));
    }
    let out = st
        .db
        .call(move |c| {
            servers.iter().zip(lives).map(|(s, l)| server_json(c, s, &u, l).map_err(Into::into)).collect::<anyhow::Result<Vec<_>>>()
        })
        .await?;
    Ok(Json(json!(out)))
}

pub async fn detail(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let live = live_json(st.live.get(id).await.as_ref());
    let v = st
        .db
        .call(move |c| {
            let s = server_for(c, &u, id)?;
            Ok(server_json(c, &s, &u, live)?)
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct ServerCreate {
    name: String,
    address: String,
    ssh_host: Option<String>,
    ssh_port: Option<i64>,
    ssh_user: Option<String>,
    ssh_password: Option<String>,
    sudo_password: Option<String>,
    ssh_key: Option<String>,
}

fn opt_nonempty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim_end_matches(['\r', '\n']).to_string()).filter(|v| !v.trim().is_empty())
}

pub async fn create(State(st): State<AppState>, SuperUser(_): SuperUser, Json(b): Json<ServerCreate>) -> ApiResult<Json<Value>> {
    let name = b.name.trim().to_string();
    let address = b.address.trim().to_string();
    if name.is_empty() || address.is_empty() {
        return Err(AppError::bad_request("请填写服务器名称和地址"));
    }
    let host = opt_nonempty(b.ssh_host).map(|h| h.trim().to_string()).unwrap_or_else(|| address.clone());
    let port = b.ssh_port.unwrap_or(22);
    if !(1..=65535).contains(&port) {
        return Err(AppError::bad_request("SSH 端口无效"));
    }
    let user = opt_nonempty(b.ssh_user).map(|u| u.trim().to_string()).unwrap_or_else(|| "root".into());
    let (pw, sudo, key) = (opt_nonempty(b.ssh_password), opt_nonempty(b.sudo_password), opt_nonempty(b.ssh_key));
    let id = st
        .db
        .call(move |c| {
            c.execute(
                "INSERT INTO servers (name, address, ssh_host, ssh_port, ssh_user, ssh_password, sudo_password, ssh_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![name, address, host, port, user, pw, sudo, key],
            )?;
            let id = c.last_insert_rowid();
            Ok(id)
        })
        .await?;
    st.worker.submit(id, Job::Init);
    st.events.send(Event::Server { server_id: id });
    let me = st.db.call(move |c| Ok(db::get_server(c, id)?.expect("inserted"))).await?;
    Ok(Json(json!({ "id": me.id, "name": me.name })))
}

#[derive(Deserialize)]
pub struct ServerEdit {
    name: Option<String>,
    address: Option<String>,
    ssh_host: Option<String>,
    ssh_port: Option<i64>,
    ssh_user: Option<String>,
    /// 提供空字符串或 null 表示清除
    #[serde(default, deserialize_with = "double_option")]
    ssh_password: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    sudo_password: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    ssh_key: Option<Option<String>>,
    is_active: Option<bool>,
    /// 服务器重装后主机密钥会变化，需要手动重置（下次连接时重新记录）
    #[serde(default)]
    reset_host_key: bool,
}

pub async fn update(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>, Json(b): Json<ServerEdit>) -> ApiResult<Json<Value>> {
    if let Some(p) = b.ssh_port {
        if !(1..=65535).contains(&p) {
            return Err(AppError::bad_request("SSH 端口无效"));
        }
    }
    let creds_changed = b.ssh_user.is_some() || b.ssh_password.is_some() || b.sudo_password.is_some() || b.ssh_key.is_some() || b.is_active == Some(true);
    let (reset_key, target_changed) = st
        .db
        .call(move |c| {
            let cur = server_for(c, &u, id)?;
            // 前端每次都会带上 SSH 地址和端口，所以按“值是否真的变了”判断
            let host_changed = b.ssh_host.as_deref().map(str::trim).is_some_and(|h| h != cur.ssh_host);
            let port_changed = b.ssh_port.is_some_and(|p| p != cur.ssh_port);
            // 改连接目标只允许超级管理员：否则运维可以把 SSH 地址指向自己的机器，
            // 面板会带着已保存的 SSH 密码 / sudo 密码去连接
            if !u.is_superuser && (host_changed || port_changed || b.reset_host_key) {
                return Err(AppError::forbidden("只有超级管理员可以修改 SSH 地址、端口或重置主机密钥").into());
            }
            let tx = c.transaction()?;
            for (col, val) in [("name", b.name), ("address", b.address), ("ssh_host", b.ssh_host), ("ssh_user", b.ssh_user)] {
                if let Some(v) = val {
                    let v = v.trim().to_string();
                    if v.is_empty() {
                        return Err(AppError::bad_request(format!("{col} 不能为空")).into());
                    }
                    tx.execute(&format!("UPDATE servers SET {col} = ?1 WHERE id = ?2"), params![v, id])?;
                }
            }
            if let Some(p) = b.ssh_port {
                tx.execute("UPDATE servers SET ssh_port = ?1 WHERE id = ?2", params![p, id])?;
            }
            for (col, val) in [("ssh_password", b.ssh_password), ("sudo_password", b.sudo_password), ("ssh_key", b.ssh_key)] {
                if let Some(v) = val {
                    tx.execute(&format!("UPDATE servers SET {col} = ?1 WHERE id = ?2"), params![opt_nonempty(v), id])?;
                }
            }
            if let Some(a) = b.is_active {
                tx.execute("UPDATE servers SET is_active = ?1 WHERE id = ?2", params![a, id])?;
            }
            tx.commit()?;
            // 只有连接目标真的变了（或明确要求重置）才清除已记录的主机密钥，否则 TOFU 形同虚设
            let reset_key = b.reset_host_key || host_changed || port_changed;
            if reset_key {
                db::patch_server_config(c, id, |cfg| {
                    cfg.remove("host_key");
                })?;
            }
            Ok((reset_key, host_changed || port_changed))
        })
        .await?;
    if reset_key || target_changed || creds_changed {
        st.ssh.invalidate(id).await;
        st.worker.submit(id, Job::Connect);
    }
    st.events.send(Event::Server { server_id: id });
    Ok(Json(json!({ "ok": true })))
}

/// 更新功能禁用开关等（旧版 PUT /servers/{id}/config）
pub async fn update_config(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>, Json(b): Json<Map<String, Value>>) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            server_for(c, &u, id)?;
            db::patch_server_config(c, id, |cfg| {
                for (k, v) in b {
                    let allowed = k.strip_suffix("_disabled").is_some_and(|m| METHODS.contains(&m));
                    if allowed {
                        cfg.insert(k, Value::Bool(v.as_bool().unwrap_or(false)));
                    } else if k == "domains" && v.is_object() {
                        if let Some(clean) = clean_domains(&v) {
                            cfg.insert(k, clean);
                        }
                    }
                }
            })?;
            Ok(())
        })
        .await?;
    st.events.send(Event::Server { server_id: id });
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove(State(st): State<AppState>, SuperUser(u): SuperUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let server = st
        .db
        .call(move |c| {
            let s = server_for(c, &u, id)?;
            c.execute("DELETE FROM servers WHERE id = ?1", [id])?;
            Ok(s)
        })
        .await?;
    st.worker.submit(id, Job::CleanServer { server: Box::new(server) });
    st.events.send(Event::Server { server_id: id });
    Ok(Json(json!({ "ok": true })))
}

pub async fn connect(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    st.db.call(move |c| server_for(c, &u, id).map(|_| ()).map_err(Into::into)).await?;
    st.ssh.invalidate(id).await;
    st.worker.submit(id, Job::Connect);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct MetricsQuery {
    range: Option<String>,
}

pub async fn metrics(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>, Query(q): Query<MetricsQuery>) -> ApiResult<Json<Value>> {
    let (secs, bucket) = match q.range.as_deref().unwrap_or("1h") {
        "6h" => (6 * 3600, 120),
        "24h" => (86400, 600),
        "7d" => (7 * 86400, 3600),
        _ => (3600, st.cfg.metrics_interval.max(10) as i64),
    };
    let since = db::now() - secs;
    let rows = st
        .db
        .call(move |c| {
            server_for(c, &u, id)?;
            metrics::history(c, id, since, bucket)
        })
        .await?;
    Ok(Json(json!({ "points": rows, "bucket": bucket })))
}

// ---- 服务器用户 ----

pub async fn list_users(State(st): State<AppState>, AdminUser(me): AdminUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let rows = st
        .db
        .call(move |c| {
            server_for(c, &me, id)?;
            let mut sql = String::from(
                "SELECT su.user_id, u.email, u.notes, u.is_active, u.is_ops, su.download, su.upload, su.config, su.notes,
                        (SELECT count(*) FROM port_users pu JOIN ports p ON p.id = pu.port_id WHERE p.server_id = su.server_id AND pu.user_id = su.user_id)
                 FROM server_users su JOIN users u ON u.id = su.user_id WHERE su.server_id = ?1",
            );
            if !me.is_superuser {
                sql.push_str(" AND u.is_ops = 0 AND u.is_superuser = 0");
            }
            sql.push_str(" ORDER BY u.email");
            let mut stmt = c.prepare(&sql)?;
            let v: Vec<Value> = stmt
                .query_map([id], |r| {
                    Ok(json!({
                        "user_id": r.get::<_, i64>(0)?,
                        "email": r.get::<_, String>(1)?,
                        "user_notes": r.get::<_, Option<String>>(2)?,
                        "is_active": r.get::<_, bool>(3)?,
                        "is_ops": r.get::<_, bool>(4)?,
                        "download": r.get::<_, i64>(5)?,
                        "upload": r.get::<_, i64>(6)?,
                        "config": r.get::<_, Value>(7)?,
                        "notes": r.get::<_, Option<String>>(8)?,
                        "port_count": r.get::<_, i64>(9)?,
                    }))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(v)
        })
        .await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct AddUser {
    user_id: i64,
}

pub async fn add_user(State(st): State<AppState>, AdminUser(me): AdminUser, Path(id): Path<i64>, Json(b): Json<AddUser>) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            server_for(c, &me, id)?;
            let u = db::get_user(c, b.user_id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            if !me.is_superuser && (u.is_ops || u.is_superuser) {
                return Err(AppError::forbidden("运维只能分配普通用户").into());
            }
            c.execute("INSERT OR IGNORE INTO server_users (server_id, user_id) VALUES (?1, ?2)", params![id, b.user_id])?;
            Ok(())
        })
        .await?;
    st.events.send(Event::Server { server_id: id });
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct EditServerUser {
    /// { valid_until(ms), due_action, quota(bytes), quota_action }
    config: Option<Value>,
    #[serde(default, deserialize_with = "double_option")]
    notes: Option<Option<String>>,
}

pub async fn update_user(
    State(st): State<AppState>,
    AdminUser(me): AdminUser,
    Path((id, uid)): Path<(i64, i64)>,
    Json(b): Json<EditServerUser>,
) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            server_for(c, &me, id)?;
            let n = c.query_row("SELECT count(*) FROM server_users WHERE server_id = ?1 AND user_id = ?2", [id, uid], |r| r.get::<_, i64>(0))?;
            if n == 0 {
                return Err(AppError::not_found("该用户未分配到此服务器").into());
            }
            if let Some(cfg) = b.config {
                c.execute("UPDATE server_users SET config = ?1 WHERE server_id = ?2 AND user_id = ?3", params![clean_limits(&cfg), id, uid])?;
            }
            if let Some(n) = b.notes {
                c.execute("UPDATE server_users SET notes = ?1 WHERE server_id = ?2 AND user_id = ?3", params![n, id, uid])?;
            }
            Ok(())
        })
        .await?;
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

/// 移除服务器用户（同时移除其在该服务器上的端口分配，与旧版一致）
pub async fn remove_user(State(st): State<AppState>, AdminUser(me): AdminUser, Path((id, uid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            server_for(c, &me, id)?;
            let n = c.execute("DELETE FROM server_users WHERE server_id = ?1 AND user_id = ?2", [id, uid])?;
            if n == 0 {
                return Err(AppError::not_found("该用户未分配到此服务器").into());
            }
            c.execute(
                "DELETE FROM port_users WHERE user_id = ?1 AND port_id IN (SELECT id FROM ports WHERE server_id = ?2)",
                [uid, id],
            )?;
            Ok(())
        })
        .await?;
    st.events.send(Event::Ports { server_id: id });
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

/// 额外 caddy 域名：{ 域名: { 端口: { path, protocol } } }，不合法的条目直接丢弃
fn clean_domains(v: &Value) -> Option<Value> {
    use crate::validate::{check_host, check_url_path};
    let mut out = Map::new();
    for (domain, ports) in v.as_object()? {
        let Ok(d) = check_host(domain, "域名") else { continue };
        let mut pm = Map::new();
        for (p, setting) in ports.as_object().into_iter().flatten() {
            let Ok(pn) = p.parse::<u16>() else { continue };
            let path = setting.get("path").and_then(|x| x.as_str()).unwrap_or("");
            let proto = setting.get("protocol").and_then(|x| x.as_str()).unwrap_or("");
            if check_url_path(path).is_ok() && (proto == "ws" || proto == "h2") {
                pm.insert(pn.to_string(), json!({ "path": path, "protocol": proto }));
            }
        }
        out.insert(d, Value::Object(pm));
    }
    Some(Value::Object(out))
}

/// 限额配置只保留已知字段
pub(crate) fn clean_limits(cfg: &Value) -> Value {
    let mut out = Map::new();
    for k in ["valid_until", "due_action", "quota", "quota_action", "egress_limit", "ingress_limit"] {
        if let Some(v) = cfg.get(k) {
            let n = v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()));
            if let Some(n) = n.filter(|n| *n > 0 || k.ends_with("_action")) {
                out.insert(k.into(), json!(n));
            }
        }
    }
    Value::Object(out)
}
