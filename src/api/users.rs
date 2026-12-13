use axum::Json;
use axum::extract::{Path, Query, State};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth::user_json;
use super::{double_option, email_ok};
use crate::auth::{AdminUser, SuperUser, hash_password_async};
use crate::db::{self, User};
use crate::error::{ApiResult, AppError};
use crate::events::Event;
use crate::state::AppState;
use crate::worker::Job;

#[derive(Deserialize)]
pub struct ListQuery {
    query: Option<String>,
}

fn usage_of(c: &Connection, user_id: i64) -> rusqlite::Result<(i64, i64, i64, i64)> {
    c.query_row(
        "SELECT coalesce(sum(u.download), 0), coalesce(sum(u.upload), 0), count(DISTINCT pu.port_id),
                (SELECT count(*) FROM server_users su WHERE su.user_id = ?1)
         FROM port_users pu LEFT JOIN port_usage u ON u.port_id = pu.port_id WHERE pu.user_id = ?1",
        [user_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
}

/// 用户列表（含流量用量）。超级管理员看到所有用户；运维只看到普通用户。
pub async fn list(State(st): State<AppState>, AdminUser(me): AdminUser, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let rows = st
        .db
        .call(move |c| {
            let mut sql = format!("SELECT {} FROM users WHERE 1 = 1", User::COLS);
            if !me.is_superuser {
                sql.push_str(" AND is_ops = 0 AND is_superuser = 0");
            }
            let pattern = q.query.as_deref().map(|s| format!("%{}%", s.trim().to_lowercase()));
            if pattern.is_some() {
                sql.push_str(" AND (lower(email) LIKE ?1 OR lower(coalesce(notes, '')) LIKE ?1)");
            }
            sql.push_str(" ORDER BY is_active DESC, is_superuser DESC, is_ops DESC, coalesce(notes, '') COLLATE NOCASE, email COLLATE NOCASE");
            let mut st = c.prepare(&sql)?;
            let users: Vec<User> = match &pattern {
                Some(p) => st.query_map([p], User::from_row)?.collect::<rusqlite::Result<_>>()?,
                None => st.query_map([], User::from_row)?.collect::<rusqlite::Result<_>>()?,
            };
            let mut out = Vec::with_capacity(users.len());
            for u in users {
                let (down, up, ports, servers) = usage_of(c, u.id)?;
                let mut v = user_json(&u);
                v["download_usage"] = json!(down);
                v["upload_usage"] = json!(up);
                v["port_count"] = json!(ports);
                v["server_count"] = json!(servers);
                out.push(v);
            }
            Ok(out)
        })
        .await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct UserCreate {
    email: String,
    password: String,
    first_name: Option<String>,
    last_name: Option<String>,
    #[serde(default = "yes")]
    is_active: bool,
    #[serde(default)]
    is_ops: bool,
    #[serde(default)]
    is_superuser: bool,
    notes: Option<String>,
}

fn yes() -> bool {
    true
}

pub async fn create(State(st): State<AppState>, SuperUser(_): SuperUser, Json(b): Json<UserCreate>) -> ApiResult<Json<Value>> {
    if !email_ok(&b.email) {
        return Err(AppError::bad_request("邮箱格式不正确"));
    }
    if b.password.len() < 8 {
        return Err(AppError::bad_request("密码至少 8 位"));
    }
    let hash = hash_password_async(b.password.clone()).await?;
    let user = st
        .db
        .call(move |c| {
            let email = b.email.trim().to_string();
            if db::get_user_by_email(c, &email)?.is_some() {
                return Err(AppError::conflict("该邮箱已被注册").into());
            }
            c.execute(
                "INSERT INTO users (email, hashed_password, first_name, last_name, is_active, is_ops, is_superuser, notes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![email, hash, b.first_name, b.last_name, b.is_active, b.is_ops, b.is_superuser, b.notes],
            )?;
            Ok(db::get_user(c, c.last_insert_rowid())?.expect("inserted"))
        })
        .await?;
    st.events.send(Event::Users);
    Ok(Json(user_json(&user)))
}

/// 用户详情：包括分配的服务器、端口及用量
pub async fn detail(State(st): State<AppState>, AdminUser(me): AdminUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            let u = db::get_user(c, id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            if !me.is_superuser && (u.is_ops || u.is_superuser) {
                return Err(AppError::not_found("用户不存在").into());
            }
            let mut st = c.prepare(
                "SELECT su.server_id, s.name, s.address, su.download, su.upload, su.config, su.notes
                 FROM server_users su JOIN servers s ON s.id = su.server_id WHERE su.user_id = ?1 ORDER BY s.name",
            )?;
            let servers: Vec<(i64, Value)> = st
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        json!({
                            "server_id": r.get::<_, i64>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "address": r.get::<_, String>(2)?,
                            "download": r.get::<_, i64>(3)?,
                            "upload": r.get::<_, i64>(4)?,
                            "config": r.get::<_, Value>(5)?,
                            "notes": r.get::<_, Option<String>>(6)?,
                        }),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = c.prepare(
                "SELECT p.id, p.server_id, p.num, p.external_num, p.notes, coalesce(u.download, 0), coalesce(u.upload, 0),
                        (SELECT method FROM forward_rules r WHERE r.port_id = p.id), pu.config
                 FROM port_users pu JOIN ports p ON p.id = pu.port_id LEFT JOIN port_usage u ON u.port_id = p.id
                 WHERE pu.user_id = ?1 ORDER BY p.server_id, p.num",
            )?;
            let ports: Vec<Value> = st
                .query_map([id], |r| {
                    Ok(json!({
                        "port_id": r.get::<_, i64>(0)?,
                        "server_id": r.get::<_, i64>(1)?,
                        "num": r.get::<_, i64>(2)?,
                        "external_num": r.get::<_, Option<i64>>(3)?,
                        "notes": r.get::<_, Option<String>>(4)?,
                        "download": r.get::<_, i64>(5)?,
                        "upload": r.get::<_, i64>(6)?,
                        "method": r.get::<_, Option<String>>(7)?,
                        "config": r.get::<_, Value>(8)?,
                    }))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let servers: Vec<Value> = servers
                .into_iter()
                .map(|(sid, mut s)| {
                    s["ports"] = json!(ports.iter().filter(|p| p["server_id"] == sid).collect::<Vec<_>>());
                    s
                })
                .collect();
            let (down, up, pc, sc) = usage_of(c, id)?;
            let mut v = user_json(&u);
            v["download_usage"] = json!(down);
            v["upload_usage"] = json!(up);
            v["port_count"] = json!(pc);
            v["server_count"] = json!(sc);
            v["servers"] = json!(servers);
            Ok(v)
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct UserEdit {
    email: Option<String>,
    is_active: Option<bool>,
    is_ops: Option<bool>,
    is_superuser: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    first_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    last_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    notes: Option<Option<String>>,
    password: Option<String>,
    /// 清空该用户的所有端口分配、规则与用量（旧版 clear_rules）
    #[serde(default)]
    clear_rules: bool,
}

/// 清空用户的端口规则、用量与分配（旧版 clear_rules / remove_rule 的行为）。
/// 与其他用户共享的端口只取消分配：规则和用量还有别人在用
async fn clear_user_rules(st: &AppState, user_id: i64) -> ApiResult<()> {
    let cleaned = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let ports: Vec<(i64, i64, i64)> = tx
                .prepare(
                    "SELECT p.id, p.server_id, p.num FROM port_users pu JOIN ports p ON p.id = pu.port_id
                     WHERE pu.user_id = ?1
                       AND NOT EXISTS (SELECT 1 FROM port_users o WHERE o.port_id = pu.port_id AND o.user_id <> ?1)",
                )?
                .query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut to_clean = Vec::new();
            for (pid, sid, num) in ports {
                db::zero_usage(&tx, pid)?;
                if db::get_rule_by_port(&tx, pid)?.is_some() {
                    db::delete_rule(&tx, pid)?;
                    db::add_remote_task(&tx, sid, num, db::TASK_CLEAN)?;
                    to_clean.push((sid, num));
                }
            }
            tx.execute("DELETE FROM port_users WHERE user_id = ?1", [user_id])?;
            tx.execute("DELETE FROM server_users WHERE user_id = ?1", [user_id])?;
            tx.commit()?;
            Ok(to_clean)
        })
        .await?;
    for (sid, num) in cleaned {
        st.worker.submit(sid, Job::CleanPort { port_num: num, update_traffic: false });
        st.events.send(Event::Ports { server_id: sid });
    }
    Ok(())
}

pub async fn update(State(st): State<AppState>, SuperUser(me): SuperUser, Path(id): Path<i64>, Json(b): Json<UserEdit>) -> ApiResult<Json<Value>> {
    if let Some(e) = &b.email {
        if !email_ok(e) {
            return Err(AppError::bad_request("邮箱格式不正确"));
        }
    }
    if id == me.id && (b.is_active == Some(false) || b.is_superuser == Some(false)) {
        return Err(AppError::bad_request("不能停用自己或取消自己的超级管理员权限"));
    }
    let hash = match b.password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) if p.len() < 8 => return Err(AppError::bad_request("密码至少 8 位")),
        Some(p) => Some(hash_password_async(p.to_string()).await?),
        None => None,
    };
    if b.clear_rules {
        clear_user_rules(&st, id).await?;
    }
    let user = st
        .db
        .call(move |c| {
            db::get_user(c, id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            let tx = c.transaction()?;
            if let Some(v) = b.email {
                if db::email_taken(&tx, &v, Some(id))? {
                    return Err(AppError::conflict("该邮箱已被其他用户使用").into());
                }
                tx.execute("UPDATE users SET email = ?1 WHERE id = ?2", params![v.trim(), id])?;
            }
            for (col, val) in [("is_active", b.is_active), ("is_ops", b.is_ops), ("is_superuser", b.is_superuser)] {
                if let Some(v) = val {
                    tx.execute(&format!("UPDATE users SET {col} = ?1 WHERE id = ?2"), params![v, id])?;
                }
            }
            for (col, val) in [("first_name", b.first_name), ("last_name", b.last_name), ("notes", b.notes)] {
                if let Some(v) = val {
                    tx.execute(&format!("UPDATE users SET {col} = ?1 WHERE id = ?2"), params![v, id])?;
                }
            }
            if let Some(h) = hash {
                tx.execute("UPDATE users SET hashed_password = ?1 WHERE id = ?2", params![h, id])?;
            }
            tx.commit()?;
            Ok(db::get_user(c, id)?.expect("exists"))
        })
        .await?;
    st.events.send(Event::Users);
    Ok(Json(user_json(&user)))
}

#[derive(Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    remove_rule: bool,
}

pub async fn remove(State(st): State<AppState>, SuperUser(me): SuperUser, Path(id): Path<i64>, Query(q): Query<DeleteQuery>) -> ApiResult<Json<Value>> {
    if id == me.id {
        return Err(AppError::bad_request("不能删除自己"));
    }
    if q.remove_rule {
        clear_user_rules(&st, id).await?;
    }
    let user = st
        .db
        .call(move |c| {
            let u = db::get_user(c, id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            super::landings::detach_user_landings(c, id)?;
            c.execute("DELETE FROM users WHERE id = ?1", [id])?;
            Ok(u)
        })
        .await?;
    st.events.send(Event::Users);
    Ok(Json(user_json(&user)))
}
