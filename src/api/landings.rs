//! 落地：每个用户各自维护的目标地址簿。
//! 转发规则可以引用落地（config.landing_id），落地地址变化时自动同步并重新部署引用它的规则。

use axum::Json;
use axum::extract::{Path, State};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::CurrentUser;
use crate::db::{self, Landing};
use crate::error::{ApiResult, AppError};
use crate::events::Event;
use crate::state::AppState;
use crate::validate::{check_host, check_text};
use crate::worker::Job;

/// 支持引用落地的方式（配置里有 remote_address / remote_port）
pub const LANDING_METHODS: &[&str] = &["iptables", "socat", "tiny_port_mapper", "realm", "ehco", "brook", "wstunnel", "gost"];

/// 只列出调用者仍有权访问的端口（端口被收回后不再暴露服务器名与端口）
fn landing_json(c: &Connection, user: &db::User, l: &Landing) -> Result<Value, AppError> {
    let mut visible = Vec::new();
    for u in db::landing_usages(c, l.id)? {
        if db::user_can_access_port(c, user, u.1)? {
            visible.push(u);
        }
    }
    let usages: Vec<Value> = visible
        .into_iter()
        .map(|(sid, pid, num, name)| json!({ "server_id": sid, "port_id": pid, "port": num, "server_name": name }))
        .collect();
    let mut v = serde_json::to_value(l).map_err(anyhow::Error::from)?;
    v["usages"] = json!(usages);
    Ok(v)
}

#[derive(Deserialize)]
pub struct LandingBody {
    name: String,
    #[serde(default)]
    group: String,
    address: String,
    port: i64,
    #[serde(default)]
    notes: Option<String>,
}

struct Clean {
    name: String,
    group: String,
    address: String,
    port: i64,
    notes: Option<String>,
}

fn clean(b: LandingBody) -> Result<Clean, AppError> {
    let name = check_text(b.name.trim(), "名称").map_err(AppError::bad_request)?;
    if name.is_empty() {
        return Err(AppError::bad_request("请填写名称"));
    }
    let group = check_text(b.group.trim(), "分组").map_err(AppError::bad_request)?;
    let address = check_host(&b.address, "地址").map_err(AppError::bad_request)?;
    if !(1..=65535).contains(&b.port) {
        return Err(AppError::bad_request("端口必须在 1-65535 之间"));
    }
    let notes = b
        .notes
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .map(|n| check_text(&n, "备注"))
        .transpose()
        .map_err(AppError::bad_request)?;
    Ok(Clean { name, group, address, port: b.port, notes })
}

/// 读取自己的落地（别人的一律 404）
fn own(c: &Connection, user: &db::User, id: i64) -> Result<Landing, AppError> {
    db::get_landing(c, id)?
        .filter(|l| l.user_id == user.id)
        .ok_or_else(|| AppError::not_found("落地不存在"))
}

pub async fn list(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> ApiResult<Json<Value>> {
    let v = st
        .db
        .call(move |c| {
            let ls = db::list_landings(c, u.id)?;
            let out = ls.iter().map(|l| landing_json(c, &u, l)).collect::<Result<Vec<_>, _>>()?;
            Ok(json!(out))
        })
        .await?;
    Ok(Json(v))
}

pub async fn create(State(st): State<AppState>, CurrentUser(u): CurrentUser, Json(b): Json<LandingBody>) -> ApiResult<Json<Value>> {
    let d = clean(b)?;
    let v = st
        .db
        .call(move |c| {
            let n: i64 = c.query_row("SELECT count(*) FROM landings WHERE user_id = ?1", [u.id], |r| r.get(0))?;
            if n >= 1000 {
                return Err(AppError::bad_request("落地数量已达上限（1000）").into());
            }
            let now = db::now();
            c.execute(
                "INSERT INTO landings (user_id, name, group_name, address, port, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![u.id, d.name, d.group, d.address, d.port, d.notes, now],
            )?;
            let l = db::get_landing(c, c.last_insert_rowid())?.expect("inserted");
            Ok(landing_json(c, &u, &l)?)
        })
        .await?;
    Ok(Json(v))
}

pub async fn update(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path(id): Path<i64>,
    Json(b): Json<LandingBody>,
) -> ApiResult<Json<Value>> {
    let d = clean(b)?;
    let (v, redeploy) = st
        .db
        .call(move |c| {
            let old = own(c, &u, id)?;
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE landings SET name = ?1, group_name = ?2, address = ?3, port = ?4, notes = ?5, updated_at = ?6 WHERE id = ?7",
                params![d.name, d.group, d.address, d.port, d.notes, db::now(), id],
            )?;
            // 地址或端口变化：同步所有引用它的规则
            let mut redeploy = Vec::new();
            if old.address != d.address || old.port != d.port {
                for (sid, pid, _, _) in db::landing_usages(&tx, id)? {
                    // 端口已不归调用者管理（例如被管理员收回）：解除引用，不能再改它的目标
                    if !db::user_can_access_port(&tx, &u, pid)? {
                        tx.execute("UPDATE forward_rules SET config = json_remove(config, '$.landing_id') WHERE port_id = ?1", [pid])?;
                        continue;
                    }
                    tx.execute(
                        "UPDATE forward_rules SET config = json_set(config, '$.remote_address', ?1, '$.remote_port', ?2),
                         status = 'pending', updated_at = ?3 WHERE port_id = ?4",
                        params![d.address, d.port, db::now(), pid],
                    )?;
                    redeploy.push((sid, pid));
                }
            }
            tx.commit()?;
            let l = db::get_landing(c, id)?.expect("exists");
            Ok((landing_json(c, &u, &l)?, redeploy))
        })
        .await?;
    for (sid, pid) in &redeploy {
        st.worker.submit(*sid, Job::ApplyRule { port_id: *pid });
        st.events.send(Event::Rule { server_id: *sid, port_id: *pid, status: "pending".into() });
    }
    let mut v = v;
    v["synced"] = json!(redeploy.len());
    Ok(Json(v))
}

pub async fn remove(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let detached = st
        .db
        .call(move |c| {
            own(c, &u, id)?;
            let tx = c.transaction()?;
            let n = db::detach_landing(&tx, id)?;
            tx.execute("DELETE FROM landings WHERE id = ?1", [id])?;
            tx.commit()?;
            Ok(n)
        })
        .await?;
    Ok(Json(json!({ "ok": true, "detached": detached })))
}

/// 保存规则时解析 config.landing_id：用落地地址覆盖 remote_address / remote_port。
/// 只能引用自己的落地；管理员修改别人的规则时，原规则已引用的落地可以保留。
/// 返回需要写回配置的 landing_id（None 表示不引用落地）。
pub fn resolve_for_rule(
    c: &Connection,
    user: &db::User,
    method: &str,
    config: &mut Value,
    existing: Option<&db::Rule>,
) -> Result<Option<i64>, AppError> {
    let Some(id) = config.get("landing_id").and_then(|v| v.as_i64()) else {
        return Ok(None);
    };
    if !LANDING_METHODS.contains(&method) {
        return Err(AppError::bad_request(format!("{method} 不支持选择落地")));
    }
    let kept = existing.and_then(|r| r.config.get("landing_id")).and_then(|v| v.as_i64()) == Some(id);
    let l = db::get_landing(c, id)?
        .filter(|l| l.user_id == user.id || kept)
        .ok_or_else(|| AppError::bad_request("所选落地不存在或已被删除，请重新选择"))?;
    if let Some(m) = config.as_object_mut() {
        m.insert("remote_address".into(), json!(l.address));
        m.insert("remote_port".into(), json!(l.port));
    }
    Ok(Some(id))
}

/// 用户删除前：解除其落地的所有引用
pub fn detach_user_landings(c: &Connection, user_id: i64) -> anyhow::Result<()> {
    for l in db::list_landings(c, user_id)? {
        db::detach_landing(c, l.id)?;
    }
    Ok(())
}
