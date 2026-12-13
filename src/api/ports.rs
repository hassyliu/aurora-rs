use axum::Json;
use axum::extract::{Path, State};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::servers::clean_limits;
use super::{double_option, port_for, port_json, server_for};
use crate::auth::{AdminUser, CurrentUser};
use crate::db::{self, Port};
use crate::error::{ApiResult, AppError};
use crate::events::Event;
use crate::state::AppState;
use crate::traffic;
use crate::worker::Job;

pub async fn list(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(sid): Path<i64>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let ports: Vec<Port> = if u.is_admin() {
                db::list_ports(c, sid)?
            } else {
                let mut stmt = c.prepare(&format!(
                    "SELECT {} FROM ports WHERE server_id = ?1 AND id IN (SELECT port_id FROM port_users WHERE user_id = ?2) ORDER BY num",
                    Port::COLS
                ))?;
                stmt.query_map([sid, u.id], Port::from_row)?.collect::<rusqlite::Result<_>>()?
            };
            let out = ports.iter().map(|p| port_json(c, p, u.is_admin())).collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .await?;
    Ok(Json(json!(v)))
}

pub async fn detail(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let p = port_for(c, &u, sid, pid)?;
            Ok(port_json(c, &p, u.is_admin())?)
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct PortCreate {
    num: i64,
    external_num: Option<i64>,
    notes: Option<String>,
    config: Option<Value>,
    is_active: Option<bool>,
}

fn check_num(n: i64, label: &str) -> Result<(), AppError> {
    if !(1..=65535).contains(&n) {
        return Err(AppError::bad_request(format!("{label}必须在 1-65535 之间")));
    }
    Ok(())
}

pub async fn create(State(st): State<AppState>, AdminUser(u): AdminUser, Path(sid): Path<i64>, Json(b): Json<PortCreate>) -> ApiResult<Json<Value>> {
    check_num(b.num, "端口")?;
    if let Some(e) = b.external_num {
        check_num(e, "外部端口")?;
    }
    let cfg = clean_limits(&b.config.unwrap_or_else(|| json!({})));
    let has_tc = cfg.get("egress_limit").is_some() || cfg.get("ingress_limit").is_some();
    let v = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            c.execute(
                "INSERT INTO ports (server_id, num, external_num, notes, config, is_active) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![sid, b.num, b.external_num, b.notes, cfg, b.is_active.unwrap_or(true)],
            )?;
            let p = db::get_port(c, c.last_insert_rowid())?.expect("inserted");
            if has_tc {
                db::add_remote_task(c, sid, p.num, db::TASK_TC)?;
            }
            Ok(port_json(c, &p, true)?)
        })
        .await?;
    if has_tc {
        st.worker.submit(sid, Job::Tc { port_num: b.num });
    }
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct PortBatch {
    start: i64,
    end: i64,
    notes: Option<String>,
}

/// 批量添加连续端口（已存在的端口自动跳过）
pub async fn create_batch(State(st): State<AppState>, AdminUser(u): AdminUser, Path(sid): Path<i64>, Json(b): Json<PortBatch>) -> ApiResult<Json<Value>> {
    check_num(b.start, "起始端口")?;
    check_num(b.end, "结束端口")?;
    if b.end < b.start || b.end - b.start > 2000 {
        return Err(AppError::bad_request("端口范围无效（一次最多 2000 个）"));
    }
    let (created, skipped) = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let tx = c.transaction()?;
            let (mut created, mut skipped) = (0, 0);
            for n in b.start..=b.end {
                let r = tx.execute(
                    "INSERT OR IGNORE INTO ports (server_id, num, notes) VALUES (?1, ?2, ?3)",
                    params![sid, n, b.notes],
                )?;
                if r > 0 { created += 1 } else { skipped += 1 }
            }
            tx.commit()?;
            Ok((created, skipped))
        })
        .await?;
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(json!({ "created": created, "skipped": skipped })))
}

#[derive(Deserialize)]
pub struct PortEdit {
    #[serde(default, deserialize_with = "double_option")]
    notes: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    external_num: Option<Option<i64>>,
    is_active: Option<bool>,
    config: Option<Value>,
}

pub async fn update(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path((sid, pid)): Path<(i64, i64)>,
    Json(b): Json<PortEdit>,
) -> ApiResult<Json<Value>> {
    if let Some(Some(e)) = b.external_num {
        check_num(e, "外部端口")?;
    }
    let admin = u.is_admin();
    let (v, num, tc_changed, rule_status, actions) = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let old = port_for(c, &u, sid, pid)?;
            let tx = c.transaction()?;
            if let Some(n) = b.notes {
                tx.execute("UPDATE ports SET notes = ?1 WHERE id = ?2", params![n, pid])?;
            }
            let mut rule_status = None;
            let mut actions = vec![];
            // 普通用户只能修改备注（与旧版 PortEditBase 一致）
            if admin {
                if let Some(e) = b.external_num {
                    tx.execute("UPDATE ports SET external_num = ?1 WHERE id = ?2", params![e, pid])?;
                }
                if let Some(a) = b.is_active {
                    tx.execute("UPDATE ports SET is_active = ?1 WHERE id = ?2", params![a, pid])?;
                    // 停用要真的停掉转发，重新启用时再部署回来
                    if a != old.is_active && db::get_rule_by_port(&tx, pid)?.is_some() {
                        let status = if a { "pending" } else { "disabled" };
                        db::set_rule_status(&tx, pid, status)?;
                        if !a {
                            db::add_remote_task(&tx, sid, old.num, db::TASK_CLEAN)?;
                        }
                        rule_status = Some(status);
                    }
                }
                if let Some(cfg) = b.config {
                    tx.execute("UPDATE ports SET config = ?1 WHERE id = ?2", params![clean_limits(&cfg), pid])?;
                    // 写入的是管理员设置的限速；仍处于到期 / 超额状态的话马上重新加上处罚限速
                    actions = traffic::check_server_limits(&tx, sid)?;
                }
            }
            let p = db::get_port(&tx, pid)?.expect("exists");
            let tc_changed = traffic::effective_limits(&old) != traffic::effective_limits(&p);
            if tc_changed {
                db::add_remote_task(&tx, sid, p.num, db::TASK_TC)?;
            }
            let v = port_json(&tx, &p, admin)?;
            tx.commit()?;
            Ok((v, p.num, tc_changed, rule_status, actions))
        })
        .await?;
    if let Some(status) = rule_status {
        let job = if status == "pending" {
            Job::ApplyRule { port_id: pid }
        } else {
            Job::CleanPort { port_num: num, update_traffic: true }
        };
        st.worker.submit(sid, job);
        st.events.send(Event::Rule { server_id: sid, port_id: pid, status: status.into() });
    }
    st.worker.run_limit_actions(sid, actions);
    if tc_changed {
        st.worker.submit(sid, Job::Tc { port_num: num });
    }
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(v))
}

/// 删除端口，并记下被控机上要做的清理（SSH 失败或面板重启后会继续重试）；返回端口上是否有规则
fn delete_port(c: &Connection, p: &Port) -> anyhow::Result<bool> {
    let had_rule = db::get_rule_by_port(c, p.id)?.is_some();
    c.execute("DELETE FROM ports WHERE id = ?1", [p.id])?;
    if had_rule {
        db::add_remote_task(c, p.server_id, p.num, db::TASK_CLEAN)?;
    }
    if traffic::effective_limits(p) != [None, None] {
        db::add_remote_task(c, p.server_id, p.num, db::TASK_TC)?;
    }
    Ok(had_rule)
}

fn submit_port_cleanup(st: &AppState, p: &Port, had_rule: bool) {
    if had_rule {
        st.worker.submit(p.server_id, Job::CleanPort { port_num: p.num, update_traffic: false });
    }
    if traffic::effective_limits(p) != [None, None] {
        st.worker.submit(p.server_id, Job::Tc { port_num: p.num });
    }
}

pub async fn remove(State(st): State<AppState>, AdminUser(u): AdminUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let (port, had_rule) = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let tx = c.transaction()?;
            let p = port_for(&tx, &u, sid, pid)?;
            let had_rule = delete_port(&tx, &p)?;
            tx.commit()?;
            Ok((p, had_rule))
        })
        .await?;
    submit_port_cleanup(&st, &port, had_rule);
    st.events.send(Event::Ports { server_id: sid });
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

pub async fn reset_usage(State(st): State<AppState>, AdminUser(u): AdminUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    st.db.call(move |c| port_for(c, &u, sid, pid).map(|_| ()).map_err(Into::into)).await?;
    st.worker.submit(sid, Job::ResetUsage { port_id: pid });
    Ok(Json(json!({ "ok": true })))
}

// ---- 端口用户 ----

pub async fn list_users(State(st): State<AppState>, AdminUser(u): AdminUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            let p = port_for(c, &u, sid, pid)?;
            Ok(port_json(c, &p, true)?["users"].clone())
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct AddPortUser {
    user_id: i64,
    config: Option<Value>,
}

/// 分配端口给用户（同时把用户加入服务器用户，与旧版一致）
pub async fn add_user(
    State(st): State<AppState>,
    AdminUser(me): AdminUser,
    Path((sid, pid)): Path<(i64, i64)>,
    Json(b): Json<AddPortUser>,
) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            port_for(c, &me, sid, pid)?;
            let u = db::get_user(c, b.user_id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            if !me.is_superuser && (u.is_ops || u.is_superuser) {
                return Err(AppError::forbidden("运维只能分配普通用户").into());
            }
            let exists: i64 = c.query_row(
                "SELECT count(*) FROM port_users WHERE port_id = ?1 AND user_id = ?2",
                [pid, b.user_id],
                |r| r.get(0),
            )?;
            if exists > 0 {
                return Err(AppError::conflict("该用户已分配此端口").into());
            }
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO port_users (port_id, user_id, config) VALUES (?1, ?2, ?3)",
                params![pid, b.user_id, b.config.unwrap_or_else(|| json!({}))],
            )?;
            tx.execute("INSERT OR IGNORE INTO server_users (server_id, user_id) VALUES (?1, ?2)", params![sid, b.user_id])?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    st.events.send(Event::Ports { server_id: sid });
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct EditPortUser {
    config: Option<Value>,
}

pub async fn update_user(
    State(st): State<AppState>,
    AdminUser(me): AdminUser,
    Path((sid, pid, uid)): Path<(i64, i64, i64)>,
    Json(b): Json<EditPortUser>,
) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            port_for(c, &me, sid, pid)?;
            let n = c.execute(
                "UPDATE port_users SET config = ?1 WHERE port_id = ?2 AND user_id = ?3",
                params![b.config.unwrap_or_else(|| json!({})), pid, uid],
            )?;
            if n == 0 {
                return Err(AppError::not_found("该用户未分配此端口").into());
            }
            Ok(())
        })
        .await?;
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove_user(
    State(st): State<AppState>,
    AdminUser(me): AdminUser,
    Path((sid, pid, uid)): Path<(i64, i64, i64)>,
) -> ApiResult<Json<Value>> {
    st.db
        .call(move |c| {
            port_for(c, &me, sid, pid)?;
            c.execute("DELETE FROM port_users WHERE port_id = ?1 AND user_id = ?2", [pid, uid])?;
            Ok(())
        })
        .await?;
    st.events.send(Event::Ports { server_id: sid });
    st.events.send(Event::Users);
    Ok(Json(json!({ "ok": true })))
}

// ---- 批量操作 ----

#[derive(Deserialize)]
pub struct PortIds {
    port_ids: Vec<i64>,
}

fn check_ids(ids: &mut Vec<i64>) -> Result<(), AppError> {
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Err(AppError::bad_request("请先选择端口"));
    }
    if ids.len() > 2000 {
        return Err(AppError::bad_request("一次最多操作 2000 个端口"));
    }
    Ok(())
}

/// 批量删除端口：先全部检查权限，有一个不合法就整体拒绝
pub async fn remove_batch(State(st): State<AppState>, AdminUser(u): AdminUser, Path(sid): Path<i64>, Json(mut b): Json<PortIds>) -> ApiResult<Json<Value>> {
    check_ids(&mut b.port_ids)?;
    let removed = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let tx = c.transaction()?;
            let mut removed = Vec::with_capacity(b.port_ids.len());
            for pid in &b.port_ids {
                let p = port_for(&tx, &u, sid, *pid)?;
                let had_rule = delete_port(&tx, &p)?;
                removed.push((p, had_rule));
            }
            tx.commit()?;
            Ok(removed)
        })
        .await?;
    for (port, had_rule) in &removed {
        submit_port_cleanup(&st, port, *had_rule);
    }
    st.events.send(Event::Ports { server_id: sid });
    st.events.send(Event::Users);
    Ok(Json(json!({ "removed": removed.len() })))
}

#[derive(Deserialize)]
pub struct BatchUsers {
    port_ids: Vec<i64>,
    user_id: i64,
    /// add（分配）或 remove（取消分配）
    action: String,
}

/// 批量把多个端口分配给同一个用户 / 取消分配；已分配（或本来就没分配）的端口自动跳过
pub async fn users_batch(State(st): State<AppState>, AdminUser(me): AdminUser, Path(sid): Path<i64>, Json(mut b): Json<BatchUsers>) -> ApiResult<Json<Value>> {
    check_ids(&mut b.port_ids)?;
    let add = match b.action.as_str() {
        "add" => true,
        "remove" => false,
        _ => return Err(AppError::bad_request("action 只能是 add 或 remove")),
    };
    let (changed, skipped) = st
        .db
        .call(move |c| {
            server_for(c, &me, sid)?;
            let u = db::get_user(c, b.user_id)?.ok_or_else(|| AppError::not_found("用户不存在"))?;
            if add && !me.is_superuser && (u.is_ops || u.is_superuser) {
                return Err(AppError::forbidden("运维只能分配普通用户").into());
            }
            let tx = c.transaction()?;
            for pid in &b.port_ids {
                port_for(&tx, &me, sid, *pid)?;
            }
            let (mut changed, mut skipped) = (0, 0);
            for pid in &b.port_ids {
                let n = if add {
                    tx.execute("INSERT OR IGNORE INTO port_users (port_id, user_id, config) VALUES (?1, ?2, '{}')", params![pid, b.user_id])?
                } else {
                    tx.execute("DELETE FROM port_users WHERE port_id = ?1 AND user_id = ?2", params![pid, b.user_id])?
                };
                if n > 0 { changed += 1 } else { skipped += 1 }
            }
            if add && changed > 0 {
                tx.execute("INSERT OR IGNORE INTO server_users (server_id, user_id) VALUES (?1, ?2)", params![sid, b.user_id])?;
            }
            tx.commit()?;
            Ok((changed, skipped))
        })
        .await?;
    st.events.send(Event::Ports { server_id: sid });
    st.events.send(Event::Users);
    Ok(Json(json!({ "changed": changed, "skipped": skipped })))
}
