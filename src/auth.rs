//! 认证：bcrypt 密码（兼容旧版 passlib 生成的 $2b$ 哈希）+ HS256 JWT。

use anyhow::Result;
use axum::extract::FromRequestParts;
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

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// 用户 id
    pub sub: String,
    pub email: String,
    /// admin / ops / user（与旧版 permissions 字段含义一致）
    pub permissions: String,
    pub exp: i64,
    pub iat: i64,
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
    // SSE（EventSource）无法设置请求头，允许通过查询参数传递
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
        }
    }

    #[test]
    fn token_roundtrip() {
        let t = issue_token(b"secret", &user());
        let c = verify_token(b"secret", &t).unwrap();
        assert_eq!(c.sub, "7");
        assert_eq!(c.permissions, "admin");
        assert!(verify_token(b"other", &t).is_none());
        let mut bad = t.clone();
        bad.push('x');
        assert!(verify_token(b"secret", &bad).is_none());
    }

    #[test]
    fn password_hash_roundtrip() {
        // 与旧版 passlib $2b$ 哈希的兼容性在导入测试中用真实旧数据验证
        let own = hash_password("password").unwrap();
        assert!(verify_password("password", &own));
        assert!(!verify_password("nope", &own));
    }
}
