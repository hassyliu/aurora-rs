use axum::Json;
use axum::extract::{Path, State};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{port_for, rule_json, server_for};
use crate::auth::{AdminUser, CurrentUser};
use crate::db;
use crate::error::{ApiResult, AppError};
use crate::events::Event;
use crate::state::AppState;
use crate::validate::{METHODS, check_gost_tenant, validate};
use crate::worker::Job;

pub async fn get_rule(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            port_for(c, &u, sid, pid)?;
            let r = db::get_rule_by_port(c, pid)?.ok_or_else(|| AppError::not_found("该端口未设置功能"))?;
            Ok(rule_json(&r))
        })
        .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct RuleBody {
    method: String,
    #[serde(default)]
    config: Value,
}

async fn save(st: &AppState, user: db::User, sid: i64, pid: i64, b: RuleBody, create: bool) -> ApiResult<Value> {
    let method = b.method.trim().to_lowercase();
    if !METHODS.contains(&method.as_str()) {
        return Err(AppError::bad_request(format!("不支持的端口功能：{method}")));
    }
    let v = st
        .db
        .call(move |c| {
            let server = server_for(c, &user, sid)?;
            let port = port_for(c, &user, sid, pid)?;
            if server.method_disabled(&method) {
                return Err(AppError::forbidden(format!("该服务器已禁用 {method}")).into());
            }
            let existing = db::get_rule_by_port(c, pid)?;
            match (create, &existing) {
                (true, Some(_)) => return Err(AppError::forbidden("同一端口只能设置一个功能").into()),
                (false, None) => return Err(AppError::not_found("该端口未设置功能").into()),
                _ => {}
            }
            let mut raw = b.config.clone();
            let landing = super::landings::resolve_for_rule(c, &user, &method, &mut raw, existing.as_ref())?;
            let mut config = validate(&method, &raw, &port).map_err(AppError::bad_request)?;
            if method == "gost" && !user.is_admin() {
                check_gost_tenant(&config).map_err(AppError::bad_request)?;
            }
            // 只有校验后仍使用 remote_address 的配置才记录落地引用（如 gost 自定义节点模式不使用）
            if let (Some(id), Some(m)) = (landing, config.as_object_mut()) {
                if m.contains_key("remote_address") {
                    m.insert("landing_id".into(), json!(id));
                }
            }
            if create {
                c.execute(
                    "INSERT INTO forward_rules (port_id, method, config, status, updated_at) VALUES (?1, ?2, ?3, 'pending', ?4)",
                    params![pid, method, config, db::now()],
                )?;
            } else {
                c.execute(
                    "UPDATE forward_rules SET method = ?1, config = ?2, status = 'pending', updated_at = ?3 WHERE port_id = ?4",
                    params![method, config, db::now(), pid],
                )?;
            }
            Ok(rule_json(&db::get_rule_by_port(c, pid)?.expect("saved")))
        })
        .await?;
    st.worker.submit(sid, Job::ApplyRule { port_id: pid });
    st.events.send(Event::Rule { server_id: sid, port_id: pid, status: "pending".into() });
    Ok(v)
}

pub async fn create(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>, Json(b): Json<RuleBody>) -> ApiResult<Json<Value>> {
    Ok(Json(save(&st, u, sid, pid, b, true).await?))
}

pub async fn update(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>, Json(b): Json<RuleBody>) -> ApiResult<Json<Value>> {
    Ok(Json(save(&st, u, sid, pid, b, false).await?))
}

pub async fn remove(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let port = st
        .db
        .call(move |c| {
            let p = port_for(c, &u, sid, pid)?;
            db::get_rule_by_port(c, pid)?.ok_or_else(|| AppError::not_found("该端口未设置功能"))?;
            let tx = c.transaction()?;
            db::delete_rule(&tx, pid)?;
            db::add_remote_task(&tx, sid, p.num, db::TASK_CLEAN)?;
            tx.commit()?;
            Ok(p)
        })
        .await?;
    st.worker.submit(sid, Job::CleanPort { port_num: port.num, update_traffic: true });
    st.events.send(Event::Rule { server_id: sid, port_id: pid, status: "deleted".into() });
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(json!({ "ok": true })))
}

pub async fn log(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path((sid, pid)): Path<(i64, i64)>) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            port_for(c, &u, sid, pid)?;
            let r = db::get_rule_by_port(c, pid)?.ok_or_else(|| AppError::not_found("该端口未设置功能"))?;
            Ok(json!({
                "status": r.status,
                "error": r.config.get("error"),
                "log": r.log.unwrap_or_default(),
                "updated_at": r.updated_at,
            }))
        })
        .await?;
    Ok(Json(v))
}

/// 重新部署服务器上的所有规则（旧版 POST /servers/{id}/forward_rules）
pub async fn sync_all(State(st): State<AppState>, AdminUser(u): AdminUser, Path(sid): Path<i64>) -> ApiResult<Json<Value>> {
    let n = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            Ok(db::list_rules_for_server(c, sid)?.len())
        })
        .await?;
    st.worker.submit(sid, Job::SyncRules);
    Ok(Json(json!({ "count": n })))
}

/// 删除服务器上的所有规则（旧版 DELETE /servers/{id}/forward_rules）
pub async fn delete_all(State(st): State<AppState>, AdminUser(u): AdminUser, Path(sid): Path<i64>) -> ApiResult<Json<Value>> {
    let ports = st
        .db
        .call(move |c| {
            server_for(c, &u, sid)?;
            let rules = db::list_rules_for_server(c, sid)?;
            let tx = c.transaction()?;
            tx.execute("DELETE FROM forward_rules WHERE port_id IN (SELECT id FROM ports WHERE server_id = ?1)", [sid])?;
            for (p, _) in &rules {
                db::add_remote_task(&tx, sid, p.num, db::TASK_CLEAN)?;
            }
            tx.commit()?;
            Ok(rules.into_iter().map(|(p, _)| p).collect::<Vec<_>>())
        })
        .await?;
    let n = ports.len();
    for p in ports {
        st.worker.submit(sid, Job::CleanPort { port_num: p.num, update_traffic: true });
    }
    st.events.send(Event::Ports { server_id: sid });
    Ok(Json(json!({ "count": n })))
}
