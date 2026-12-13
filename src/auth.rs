//! 认证：bcrypt 密码（兼容旧版 passlib 生成的 $2b$ 哈希）+ HS256 JWT。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::db::{self, User};
use crate::error::AppError;
use crate::state::AppState;

/// 令牌有效期：7 天
pub const TOKEN_TTL_SECS: i64 = 7 * 24 * 3600;

pub fn hash_password(password: &str) -> Result<String> {
    Ok(bcrypt::hash(password, 10)?)
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

/// bcrypt 每次要占满一个核几十到几百毫秒：放到阻塞线程池并限制并发，
/// 否则几个并发登录就会卡住只有 2 个工作线程的整个面板
async fn bcrypt_task<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Result<R> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = SLOTS.acquire().await?;
    Ok(tokio::task::spawn_blocking(f).await?)
}

pub async fn hash_password_async(password: String) -> Result<String> {
    bcrypt_task(move || hash_password(&password)).await?
}

pub async fn verify_password_async(password: String, hash: String) -> Result<bool> {
    bcrypt_task(move || verify_password(&password, &hash)).await
}

/// 登录失败限速：同一来源 10 分钟内失败 20 次后暂时拒绝
#[derive(Clone, Default)]
pub struct LoginGuard {
    fails: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
}

impl LoginGuard {
    const MAX_FAILS: usize = 20;
    const WINDOW: Duration = Duration::from_secs(600);

    pub fn blocked(&self, ip: IpAddr) -> bool {
        let m = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&ip).is_some_and(|v| v.iter().filter(|t| t.elapsed() < Self::WINDOW).count() >= Self::MAX_FAILS)
    }

    pub fn failed(&self, ip: IpAddr) {
        let mut m = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, v| {
            v.retain(|t| t.elapsed() < Self::WINDOW);
            !v.is_empty()
        });
        m.entry(ip).or_default().push(Instant::now());
    }
}

/// 客户端地址。只有直连对端是本机 / 内网（即反向代理）时才相信 X-Forwarded-For，
/// 并且只取最后一个：前面的都可以由客户端伪造
pub fn client_ip(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let proxied = match peer.to_canonical() {
        IpAddr::V4(v) => v.is_loopback() || v.is_private(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local(),
    };
    if !proxied {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .last()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(peer)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// 用户 id
    pub sub: String,
    pub email: String,
    /// admin / ops / user（与旧版 permissions 字段含义一致）
    pub permissions: String,
    pub exp: i64,
    pub iat: i64,
    /// 与 users.token_key 一致才有效（改密码、账号删除后 id 被复用时都会对不上）
    #[serde(default)]
    pub key: String,
}

type HmacSha256 = Hmac<Sha256>;

fn sign(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn issue_token(secret: &[u8], user: &User) -> String {
    let now = db::now();
    let claims = Claims {
        sub: user.id.to_string(),
        email: user.email.clone(),
        permissions: user.role().to_string(),
        iat: now,
        exp: now + TOKEN_TTL_SECS,
        key: user.token_key.clone(),
    };
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
    let signing_input = format!("{header}.{payload}");
    let sig = URL_SAFE_NO_PAD.encode(sign(secret, signing_input.as_bytes()));
    format!("{signing_input}.{sig}")
}

pub fn verify_token(secret: &[u8], token: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
    if header.get("alg")?.as_str()? != "HS256" {
        return None;
    }
    let sig = URL_SAFE_NO_PAD.decode(s).ok()?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret).ok()?;
    mac.update(format!("{h}.{p}").as_bytes());
    mac.verify_slice(&sig).ok()?;
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    if claims.exp < db::now() {
        return None;
    }
    Some(claims)
}

fn token_from_parts(parts: &Parts) -> Option<String> {
    if let Some(v) = parts.headers.get(axum::http::header::AUTHORIZATION) {
        if let Ok(s) = v.to_str() {
            if let Some(t) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
                return Some(t.trim().to_string());
            }
        }
    }
    // 只有 SSE（EventSource）无法设置请求头，允许通过查询参数传递；
    // 其他接口不接受，避免令牌出现在反向代理的访问日志里
    if parts.uri.path() != "/api/events" {
        return None;
    }
    parts.uri.query().and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "token").map(|(_, v)| v.into_owned())
    })
}

/// 已登录且处于启用状态的用户
pub struct CurrentUser(pub User);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = token_from_parts(parts).ok_or_else(|| AppError::unauthorized("未登录"))?;
        let claims = verify_token(state.cfg.secret(), &token).ok_or_else(|| AppError::unauthorized("登录已过期，请重新登录"))?;
        let id: i64 = claims.sub.parse().map_err(|_| AppError::unauthorized("无效的令牌"))?;
        let user = state
            .db
            .call(move |c| db::get_user(c, id))
            .await?
            .ok_or_else(|| AppError::unauthorized("用户不存在"))?;
        if user.token_key.is_empty() || user.token_key != claims.key {
            return Err(AppError::unauthorized("登录已失效，请重新登录"));
        }
        if !user.is_active {
            return Err(AppError::bad_request("账号已被停用"));
        }
        Ok(CurrentUser(user))
    }
}

/// 管理员（超级管理员或运维）
pub struct AdminUser(pub User);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let CurrentUser(u) = CurrentUser::from_request_parts(parts, state).await?;
        if !u.is_admin() {
            return Err(AppError::forbidden("权限不足"));
        }
        Ok(AdminUser(u))
    }
}

/// 超级管理员
pub struct SuperUser(pub User);

impl FromRequestParts<AppState> for SuperUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let CurrentUser(u) = CurrentUser::from_request_parts(parts, state).await?;
        if !u.is_superuser {
            return Err(AppError::forbidden("需要超级管理员权限"));
        }
        Ok(SuperUser(u))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> User {
        User {
            id: 7,
            email: "a@b.c".into(),
            first_name: None,
            last_name: None,
            hashed_password: String::new(),
            is_active: true,
            is_ops: false,
            is_superuser: true,
            notes: None,
            created_at: 0,
            token_key: "k1".into(),
        }
    }

    #[test]
    fn token_roundtrip() {
        let t = issue_token(b"secret", &user());
        let c = verify_token(b"secret", &t).unwrap();
        assert_eq!(c.sub, "7");
        assert_eq!(c.permissions, "admin");
        assert_eq!(c.key, "k1");
        assert!(verify_token(b"other", &t).is_none());
        let mut bad = t.clone();
        bad.push('x');
        assert!(verify_token(b"secret", &bad).is_none());
    }

    #[test]
    fn login_guard_and_client_ip() {
        let g = LoginGuard::default();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..LoginGuard::MAX_FAILS {
            assert!(!g.blocked(ip));
            g.failed(ip);
        }
        assert!(g.blocked(ip));
        assert!(!g.blocked("1.2.3.5".parse().unwrap()));

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 5.6.7.8".parse().unwrap());
        assert_eq!(client_ip("127.0.0.1".parse().unwrap(), &h).to_string(), "5.6.7.8");
        // 公网直连时不能靠伪造请求头换地址
        assert_eq!(client_ip(ip, &h), ip);
        assert_eq!(client_ip("127.0.0.1".parse().unwrap(), &HeaderMap::new()).to_string(), "127.0.0.1");
    }

    #[test]
    fn password_hash_roundtrip() {
        // 与旧版 passlib $2b$ 哈希的兼容性在导入测试中用真实旧数据验证
        let own = hash_password("password").unwrap();
        assert!(verify_password("password", &own));
        assert!(!verify_password("nope", &own));
    }
}
