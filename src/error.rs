use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// API 错误：统一返回 `{"detail": "..."}`，与旧版 FastAPI 的错误格式一致。
#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub detail: String,
}

pub type ApiResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self { status, detail: detail.into() }
    }
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, detail)
    }
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, detail)
    }
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, detail)
    }
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, detail)
    }
    pub fn too_many(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, detail)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "detail": self.detail }))).into_response()
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        // 数据库唯一约束等错误转成 400，便于前端提示
        if let Some(sql) = e.downcast_ref::<rusqlite::Error>() {
            if let rusqlite::Error::SqliteFailure(f, msg) = sql {
                if f.code == rusqlite::ErrorCode::ConstraintViolation {
                    return AppError::bad_request(friendly_constraint(msg.as_deref().unwrap_or("")));
                }
            }
        }
        if let Some(app) = e.downcast_ref::<AppError>() {
            return AppError::new(app.status, app.detail.clone());
        }
        tracing::error!("internal error: {e:#}");
        AppError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("服务器内部错误：{e}"))
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self {
        AppError::from(anyhow::Error::from(e))
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for AppError {}

fn friendly_constraint(msg: &str) -> String {
    if msg.contains("users.email") {
        "该邮箱已被注册".into()
    } else if msg.contains("servers.name") {
        "服务器名称已存在".into()
    } else if msg.contains("servers.ssh_host") {
        "相同 SSH 地址和端口的服务器已存在".into()
    } else if msg.contains("ports.server_id, ports.num") || msg.contains("ports.num") {
        "该服务器上已存在相同的端口".into()
    } else if msg.contains("ports.server_id, ports.external_num") || msg.contains("external_num") {
        "该服务器上已存在相同的外部端口".into()
    } else if msg.contains("port_users") || msg.contains("server_users") {
        "该用户已分配".into()
    } else if msg.contains("forward_rules.port_id") {
        "同一端口只能设置一个功能".into()
    } else {
        format!("数据冲突：{msg}")
    }
}
