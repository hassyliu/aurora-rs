use std::collections::HashSet;
use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::response::IntoResponse;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use tokio::sync::broadcast::error::RecvError;

use crate::auth::CurrentUser;
use crate::db::{self, User};
use crate::events::Event;
use crate::metrics::hide_error;
use crate::state::AppState;

async fn allowed_servers(st: &AppState, user: &User) -> Option<HashSet<i64>> {
    if user.is_superuser {
        return None; // 全部可见
    }
    let uid = user.id;
    st.db
        .call(move |c| {
            let mut s = c.prepare("SELECT server_id FROM server_users WHERE user_id = ?1")?;
            Ok(s.query_map([uid], |r| r.get(0))?.collect::<rusqlite::Result<HashSet<i64>>>()?)
        })
        .await
        // 查询失败按“都不可见”处理（None 表示全部可见）
        .unwrap_or_default()
        .into()
}

/// 重新读取用户：已停用、已删除、改过密码时返回 None，事件流随之断开
async fn reload_user(st: &AppState, user: &User) -> Option<User> {
    let id = user.id;
    let fresh = st.db.call(move |c| db::get_user(c, id)).await.ok()??;
    (fresh.is_active && fresh.token_key == user.token_key).then_some(fresh)
}

fn visible(e: &Event, allowed: &Option<HashSet<i64>>, admin: bool) -> bool {
    let Some(set) = allowed else { return true };
    match e {
        Event::Server { server_id } | Event::Ports { server_id } | Event::Rule { server_id, .. } | Event::Metric { server_id, .. } => {
            set.contains(server_id)
        }
        Event::Users => admin,
    }
}

/// SSE 实时事件流（EventSource 通过 ?token= 认证）
/// 带 `X-Accel-Buffering: no`，避免 nginx 等反向代理缓冲事件流
pub async fn stream(State(st): State<AppState>, CurrentUser(user): CurrentUser) -> impl IntoResponse {
    let rx = st.events.subscribe();
    let allowed = allowed_servers(&st, &user).await;
    let init = (st, user, rx, allowed, Instant::now());
    let s = futures::stream::unfold(init, |(st, mut user, mut rx, mut allowed, mut refreshed)| async move {
        loop {
            match rx.recv().await {
                Ok(mut e) => {
                    // 定期刷新用户与可见服务器（权限、分配变化后无需重连）
                    if refreshed.elapsed() > Duration::from_secs(30) || matches!(e, Event::Users) {
                        user = reload_user(&st, &user).await?;
                        allowed = allowed_servers(&st, &user).await;
                        refreshed = Instant::now();
                    }
                    if !visible(&e, &allowed, user.is_admin()) {
                        continue;
                    }
                    if let (Event::Metric { data, .. }, false) = (&mut e, user.is_admin()) {
                        hide_error(data);
                    }
                    let data = serde_json::to_string(&e).unwrap_or_default();
                    let ev = SseEvent::default().data(data);
                    return Some((Ok::<_, Infallible>(ev), (st, user, rx, allowed, refreshed)));
                }
                Err(RecvError::Lagged(_)) => {
                    // 消息积压：通知前端全量刷新
                    let ev = SseEvent::default().data(r#"{"type":"resync"}"#);
                    return Some((Ok::<_, Infallible>(ev), (st, user, rx, allowed, refreshed)));
                }
                Err(RecvError::Closed) => return None,
            }
        }
    });
    let sse: Sse<_> = Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)));
    ([("x-accel-buffering", "no"), ("cache-control", "no-cache")], sse)
}
