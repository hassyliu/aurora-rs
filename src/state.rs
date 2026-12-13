use std::ops::Deref;
use std::sync::Arc;

use crate::auth::LoginGuard;
use crate::config::Config;
use crate::db::Db;
use crate::events::Events;
use crate::metrics::LiveStatus;
use crate::ssh::SshPool;
use crate::tools::ToolCache;
use crate::worker::Worker;

/// 后台任务与 API 共享的核心组件
#[derive(Clone)]
pub struct Core {
    pub db: Db,
    pub cfg: Arc<Config>,
    pub ssh: SshPool,
    pub tools: ToolCache,
    pub events: Events,
    pub live: LiveStatus,
}

#[derive(Clone)]
pub struct AppState {
    pub core: Core,
    pub worker: Worker,
    pub login_guard: LoginGuard,
}

impl Deref for AppState {
    type Target = Core;
    fn deref(&self) -> &Core {
        &self.core
    }
}
