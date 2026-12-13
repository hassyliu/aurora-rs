//! REST API。权限模型与旧版一致：
//! - 超级管理员：全部权限
//! - 运维（ops）：管理被分配的服务器、端口、普通用户
//! - 普通用户（租户）：只能看到 / 操作分配给自己的端口

mod auth;
mod events;
pub(crate) mod landings;
mod ports;
mod rules;
mod servers;
mod system;
mod users;

use axum::Router;
use axum::routing::{get, post, put};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::db::{self, Port, Server, User};
use crate::error::AppError;
use crate::state::AppState;
use crate::traffic;

pub fn router() -> Router<AppState> {
    Router::new()
        // 认证
        .route("/api/token", post(auth::login))
        .route("/api/signup", post(auth::signup))
        .route("/api/me", get(auth::me).put(auth::update_me))
        .route("/api/public", get(system::public_info))
        // 系统
        .route("/api/dashboard", get(system::dashboard))
        .route("/api/settings", get(system::get_settings).put(system::update_settings))
        .route("/api/events", get(events::stream))
        // 落地
        .route("/api/landings", get(landings::list).post(landings::create))
        .route("/api/landings/{landing_id}", put(landings::update).delete(landings::remove))
        // 用户
        .route("/api/users", get(users::list).post(users::create))
        .route("/api/users/{user_id}", get(users::detail).put(users::update).delete(users::remove))
        // 服务器
        .route("/api/servers", get(servers::list).post(servers::create))
        .route("/api/servers/{server_id}", get(servers::detail).put(servers::update).delete(servers::remove))
        .route("/api/servers/{server_id}/config", put(servers::update_config))
        .route("/api/servers/{server_id}/connect", post(servers::connect))
        .route("/api/servers/{server_id}/metrics", get(servers::metrics))
        .route("/api/servers/{server_id}/users", get(servers::list_users).post(servers::add_user))
        .route(
            "/api/servers/{server_id}/users/{user_id}",
            put(servers::update_user).delete(servers::remove_user),
        )
        .route("/api/servers/{server_id}/rules/sync", post(rules::sync_all))
        .route("/api/servers/{server_id}/rules", axum::routing::delete(rules::delete_all))
        // 端口
        .route("/api/servers/{server_id}/ports", get(ports::list).post(ports::create))
        .route("/api/servers/{server_id}/ports/batch", post(ports::create_batch))
        .route("/api/servers/{server_id}/ports/batch-delete", post(ports::remove_batch))
        .route("/api/servers/{server_id}/ports/batch-users", post(ports::users_batch))
        .route(
            "/api/servers/{server_id}/ports/{port_id}",
            get(ports::detail).put(ports::update).delete(ports::remove),
        )
        .route("/api/servers/{server_id}/ports/{port_id}/usage/reset", post(ports::reset_usage))
        .route("/api/servers/{server_id}/ports/{port_id}/users", get(ports::list_users).post(ports::add_user))
        .route(
            "/api/servers/{server_id}/ports/{port_id}/users/{user_id}",
            put(ports::update_user).delete(ports::remove_user),
        )
        // 端口功能（转发规则）
        .route(
            "/api/servers/{server_id}/ports/{port_id}/rule",
            get(rules::get_rule).post(rules::create).put(rules::update).delete(rules::remove),
        )
        .route("/api/servers/{server_id}/ports/{port_id}/rule/log", get(rules::log))
}

// ---------------------------------------------------------------------------
// 共享辅助
// ---------------------------------------------------------------------------

/// 读取服务器并检查访问权限（无权访问时返回 404，与旧版一致）
pub(crate) fn server_for(c: &Connection, user: &User, server_id: i64) -> Result<Server, AppError> {
    let s = db::get_server(c, server_id)?.ok_or_else(|| AppError::not_found("服务器不存在"))?;
    if !db::user_can_access_server(c, user, server_id)? {
        return Err(AppError::not_found("服务器不存在"));
    }
    if !s.is_active && !user.is_admin() {
        return Err(AppError::not_found("服务器不存在"));
    }
    Ok(s)
}

/// 读取端口并检查访问权限
pub(crate) fn port_for(c: &Connection, user: &User, server_id: i64, port_id: i64) -> Result<Port, AppError> {
    let p = db::get_port_in_server(c, server_id, port_id)?.ok_or_else(|| AppError::not_found("端口不存在"))?;
    if !db::user_can_access_port(c, user, port_id)? {
        return Err(AppError::not_found("端口不存在"));
    }
    Ok(p)
}

pub(crate) fn rule_json(r: &db::Rule) -> Value {
    json!({
        "id": r.id,
        "port_id": r.port_id,
        "method": r.method,
        "config": r.config,
        "status": r.status,
        "is_active": r.is_active,
        "updated_at": r.updated_at,
        "has_log": r.log.as_deref().is_some_and(|l| !l.is_empty()),
    })
}

/// 端口输出：用量、规则、分配用户（管理员可见）
pub(crate) fn port_json(c: &Connection, p: &Port, admin: bool) -> Result<Value, AppError> {
    let usage = db::get_usage(c, p.id)?;
    let rule = db::get_rule_by_port(c, p.id)?;
    let (config, throttle) = traffic::display_config(p);
    let mut v = json!({
        "id": p.id,
        "server_id": p.server_id,
        "num": p.num,
        "external_num": p.external_num,
        "notes": p.notes,
        "config": config,
        // 因到期 / 超额被临时限速时的实际限速，平时为 null
        "throttle": throttle,
        "is_active": p.is_active,
        "usage": { "download": usage.download, "upload": usage.upload },
        "rule": rule.as_ref().map(rule_json),
    });
    // 附带引用的落地名称（落地可能属于其他用户，名称对管理员同样可见）
    if let Some(lid) = rule.as_ref().and_then(|r| r.config.get("landing_id")).and_then(|v| v.as_i64()) {
        if let Some(l) = db::get_landing(c, lid)? {
            v["rule"]["landing"] = json!({ "id": l.id, "name": l.name });
        }
    }
    if admin {
        let mut st = c.prepare(
            "SELECT pu.user_id, u.email, u.notes, pu.config FROM port_users pu JOIN users u ON u.id = pu.user_id
             WHERE pu.port_id = ?1 ORDER BY u.email",
        )?;
        let users: Vec<Value> = st
            .query_map([p.id], |r| {
                Ok(json!({
                    "user_id": r.get::<_, i64>(0)?,
                    "email": r.get::<_, String>(1)?,
                    "notes": r.get::<_, Option<String>>(2)?,
                    "config": r.get::<_, Value>(3)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;
        v["users"] = json!(users);
    }
    Ok(v)
}

/// JSON 请求体中“字段存在但为 null”与“字段缺失”的区分：
/// `Option<Option<T>>`：None = 未提供；Some(None) = 显式清空
pub(crate) fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(Some(Option::<T>::deserialize(de)?))
}

pub(crate) fn email_ok(email: &str) -> bool {
    let e = email.trim();
    e.len() >= 3 && e.len() <= 254 && e.contains('@') && !e.contains(char::is_whitespace)
}
