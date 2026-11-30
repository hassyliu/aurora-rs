//! 实时事件总线：后台任务状态变化通过 SSE 推送给前端，前端据此刷新数据。

use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// 服务器信息变化（连接状态、系统信息、工具版本等）
    Server { server_id: i64 },
    /// 端口转发规则状态变化
    Rule { server_id: i64, port_id: i64, status: String },
    /// 端口列表 / 端口用量变化
    Ports { server_id: i64 },
    /// 最新监控数据
    Metric { server_id: i64, online: bool, data: Value },
    /// 用户列表变化（用量、分配）
    Users,
}

#[derive(Clone)]
pub struct Events {
    tx: broadcast::Sender<Event>,
}

impl Events {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self { tx }
    }

    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}
