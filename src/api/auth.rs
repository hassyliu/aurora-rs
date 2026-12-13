use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

use super::email_ok;
use crate::auth::{CurrentUser, client_ip, hash_password_async, issue_token, verify_password_async};
use crate::db;
use crate::error::{ApiResult, AppError};
use crate::state::AppState;

#[derive(Deserialize)]
struct LoginBody {
    #[serde(alias = "email")]
    username: String,
    password: String,
}

/// 同时支持 JSON 与旧版 OAuth2 表单（username / password）
fn parse_login(headers: &HeaderMap, body: &Bytes) -> Result<LoginBody, AppError> {
    let ct = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if ct.starts_with("application/x-www-form-urlencoded") {
        let mut username = String::new();
        let mut password = String::new();
        for (k, v) in url::form_urlencoded::parse(body) {
            match k.as_ref() {
                "username" | "email" => username = v.into_owned(),
                "password" => password = v.into_owned(),
                _ => {}
            }
        }
        return Ok(LoginBody { username, password });
    }
    serde_json::from_slice(body).map_err(|_| AppError::bad_request("请求格式错误"))
}

/// 账号不存在时拿来比对的哈希：让响应时间与密码错误时一致，不暴露邮箱是否注册过
async fn dummy_hash() -> ApiResult<String> {
    static HASH: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    Ok(HASH.get_or_try_init(|| hash_password_async("no-such-user".into())).await?.clone())
}

pub async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let ip = client_ip(peer.ip(), &headers);
    if st.login_guard.blocked(ip) {
        return Err(AppError::too_many("登录失败次数过多，请 10 分钟后再试"));
    }
    let b = parse_login(&headers, &body)?;
    let email = b.username.trim().to_string();
    let user = st.db.call(move |c| db::get_user_by_email(c, &email)).await?;
    let hash = match &user {
        Some(u) => u.hashed_password.clone(),
        None => dummy_hash().await?,
    };
    let ok = verify_password_async(b.password, hash).await?;
    let Some(user) = user.filter(|_| ok) else {
        st.login_guard.failed(ip);
        return Err(AppError::unauthorized("邮箱或密码错误"));
    };
    if !user.is_active {
        return Err(AppError::bad_request("账号已被停用"));
    }
    let token = issue_token(st.cfg.secret(), &user);
    Ok(Json(json!({ "access_token": token, "token_type": "bearer", "user": user_json(&user) })))
}

pub async fn signup(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> ApiResult<Json<Value>> {
    let allowed = st.db.call(|c| Ok(db::settings_bool(c, "allow_signup", false))).await?;
    if !allowed {
        return Err(AppError::forbidden("当前未开放注册，请联系管理员"));
    }
    let b = parse_login(&headers, &body)?;
    let email = b.username.trim().to_string();
    if !email_ok(&email) {
        return Err(AppError::bad_request("邮箱格式不正确"));
    }
    if b.password.len() < 8 {
        return Err(AppError::bad_request("密码至少 8 位"));
    }
    let hash = hash_password_async(b.password).await?;
    let user = st
        .db
        .call(move |c| {
            if db::get_user_by_email(c, &email)?.is_some() {
                return Err(AppError::conflict("该邮箱已被注册").into());
            }
            c.execute("INSERT INTO users (email, hashed_password) VALUES (?1, ?2)", rusqlite::params![email, hash])?;
            Ok(db::get_user(c, c.last_insert_rowid())?.expect("inserted"))
        })
        .await?;
    let token = issue_token(st.cfg.secret(), &user);
    Ok(Json(json!({ "access_token": token, "token_type": "bearer", "user": user_json(&user) })))
}

pub fn user_json(u: &db::User) -> Value {
    json!({
        "id": u.id,
        "email": u.email,
        "first_name": u.first_name,
        "last_name": u.last_name,
        "is_active": u.is_active,
        "is_ops": u.is_ops,
        "is_superuser": u.is_superuser,
        "notes": u.notes,
        "role": u.role(),
        "created_at": u.created_at,
    })
}

pub async fn me(CurrentUser(u): CurrentUser) -> Json<Value> {
    Json(user_json(&u))
}

#[derive(Deserialize)]
pub struct MeEdit {
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    prev_password: Option<String>,
    new_password: Option<String>,
}

pub async fn update_me(State(st): State<AppState>, CurrentUser(u): CurrentUser, Json(b): Json<MeEdit>) -> ApiResult<Json<Value>> {
    let mut new_hash = None;
    if let Some(np) = b.new_password.filter(|p| !p.is_empty()) {
        let prev = b.prev_password.unwrap_or_default();
        if prev.is_empty() {
            return Err(AppError::bad_request("请输入当前密码"));
        }
        if !verify_password_async(prev, u.hashed_password.clone()).await? {
            return Err(AppError::bad_request("当前密码不正确"));
        }
        if np.len() < 8 {
            return Err(AppError::bad_request("新密码至少 8 位"));
        }
        new_hash = Some(hash_password_async(np).await?);
    }
    if let Some(e) = &b.email {
        if !email_ok(e) {
            return Err(AppError::bad_request("邮箱格式不正确"));
        }
    }
    let id = u.id;
    let pw_changed = new_hash.is_some();
    let user = st
        .db
        .call(move |c| {
            if let Some(e) = b.email {
                if db::email_taken(c, &e, Some(id))? {
                    return Err(AppError::conflict("该邮箱已被使用").into());
                }
                c.execute("UPDATE users SET email = ?1 WHERE id = ?2", rusqlite::params![e.trim(), id])?;
            }
            if let Some(v) = b.first_name {
                c.execute("UPDATE users SET first_name = ?1 WHERE id = ?2", rusqlite::params![v, id])?;
            }
            if let Some(v) = b.last_name {
                c.execute("UPDATE users SET last_name = ?1 WHERE id = ?2", rusqlite::params![v, id])?;
            }
            if let Some(h) = new_hash {
                c.execute("UPDATE users SET hashed_password = ?1 WHERE id = ?2", rusqlite::params![h, id])?;
            }
            Ok(db::get_user(c, id)?.expect("exists"))
        })
        .await?;
    let mut v = user_json(&user);
    if pw_changed {
        // 改密码后旧令牌全部失效（其他设备会退出登录），给当前页面换一个新的
        v["access_token"] = json!(issue_token(st.cfg.secret(), &user));
    }
    Ok(Json(v))
}
