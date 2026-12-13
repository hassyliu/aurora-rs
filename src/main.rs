//! 极光面板（Rust 版）—— 多服务器端口转发 / 租用管理面板。
//!
//! 单个二进制：内嵌前端、SQLite 数据库、SSH 执行与后台任务，无需 Docker / Postgres / Redis / Ansible。

mod api;
mod apps;
mod auth;
mod config;
mod db;
mod dns;
mod error;
mod events;
mod import;
mod metrics;
mod remote;
mod ssh;
mod state;
mod tools;
mod traffic;
mod validate;
mod web;
mod worker;

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::db::Db;
use crate::state::{AppState, Core};

#[derive(Parser)]
#[command(name = "aurora", version, about = "极光面板 Rust 版：多服务器端口转发 / 租用管理面板")]
struct Cli {
    #[command(flatten)]
    config: Config,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// 启动面板（默认）
    Serve,
    /// 创建超级管理员（已存在则提升为超级管理员并重置密码）
    CreateAdmin {
        #[arg(long)]
        email: String,
        /// 不提供时从环境变量 AURORA_ADMIN_PASSWORD 读取
        #[arg(long, env = "AURORA_ADMIN_PASSWORD", hide_env_values = true)]
        password: String,
    },
    /// 重置用户密码
    ResetPassword {
        #[arg(long)]
        email: String,
        #[arg(long, env = "AURORA_NEW_PASSWORD", hide_env_values = true)]
        password: String,
    },
    /// 从旧版面板的 pg_dump 备份导入数据
    Import {
        /// pg_dump 生成的 .sql 文件
        file: std::path::PathBuf,
        /// 清空现有数据后导入
        #[arg(long)]
        force: bool,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_env("AURORA_LOG").unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .init();

    let mut cli = Cli::parse();
    cli.config.prepare()?;
    let cfg = cli.config;
    let db = Db::open(&cfg.db_path())?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
            rt.block_on(serve(cfg, db))
        }
        Command::CreateAdmin { email, password } => {
            if password.len() < 8 {
                bail!("密码至少 8 位");
            }
            let hash = auth::hash_password(&password)?;
            db.call_sync(|c| {
                match db::get_user_by_email(c, &email)? {
                    Some(u) => {
                        c.execute(
                            "UPDATE users SET hashed_password = ?1, is_superuser = 1, is_active = 1 WHERE id = ?2",
                            rusqlite::params![hash, u.id],
                        )?;
                        println!("已将 {email} 设为超级管理员并重置密码");
                    }
                    None => {
                        c.execute(
                            "INSERT INTO users (email, hashed_password, is_superuser) VALUES (?1, ?2, 1)",
                            rusqlite::params![email.trim(), hash],
                        )?;
                        println!("已创建超级管理员 {email}");
                    }
                }
                Ok(())
            })
        }
        Command::ResetPassword { email, password } => {
            if password.len() < 8 {
                bail!("密码至少 8 位");
            }
            let hash = auth::hash_password(&password)?;
            db.call_sync(|c| {
                let n = c.execute(
                    "UPDATE users SET hashed_password = ?1 WHERE lower(email) = lower(?2)",
                    rusqlite::params![hash, email.trim()],
                )?;
                if n == 0 {
                    bail!("用户 {email} 不存在");
                }
                println!("已重置 {email} 的密码");
                Ok(())
            })
        }
        Command::Import { file, force } => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("无法读取 {}", file.display()))?;
            if force {
                if let Some(p) = db.call_sync(|c| db::backup_before_overwrite(c, &cfg.db_path()))? {
                    println!("现有数据已备份到 {}", p.display());
                }
            }
            let s = db.call_sync(|c| import::import(c, &text, force))?;
            println!(
                "导入完成：用户 {}，服务器 {}，服务器用户 {}，端口 {}，端口用户 {}，用量 {}，规则 {}",
                s.users, s.servers, s.server_users, s.ports, s.port_users, s.usages, s.rules
            );
            if s.skipped_rules > 0 {
                println!("已跳过 {} 条使用已移除功能（brook / caddy / ehco 等）的规则，对应端口保留为未配置", s.skipped_rules);
            }
            println!("提示：请先停止旧面板（docker-compose down），再启动新面板，避免两个面板同时管理同一批服务器。");
            Ok(())
        }
    }
}

async fn serve(cfg: Config, db: Db) -> Result<()> {
    let has_users: i64 = db.call(|c| Ok(c.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?)).await?;
    let core = Core {
        ssh: ssh::SshPool::new(cfg.global_ssh_key_paths(), db.clone()),
        db,
        tools: tools::ToolCache::new(cfg.tools_dir(), cfg.tools_base_url.clone()),
        events: events::Events::new(),
        live: metrics::LiveStatus::default(),
        cfg: Arc::new(cfg),
    };
    let worker = worker::Worker::new(core.clone());
    worker.start_schedulers();
    let state = AppState { core, worker, login_guard: auth::LoginGuard::default() };

    let app = api::router()
        .fallback(web::serve)
        .layer(CompressionLayer::new())
        .layer(CorsLayer::permissive())
        .with_state(state.clone());

    let listen = state.cfg.listen.clone();
    let listener = tokio::net::TcpListener::bind(&listen).await.with_context(|| format!("无法监听 {listen}"))?;
    tracing::info!("极光面板 v{} 已启动：http://{listen}", env!("CARGO_PKG_VERSION"));
    tracing::info!("数据目录：{}", state.cfg.data_dir.display());
    if has_users == 0 {
        tracing::warn!("还没有任何用户，请先创建管理员：aurora create-admin --email <邮箱> --password <密码>");
    }
    // 登录限速需要知道来源地址
    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("正在退出…");
    // SSE 长连接不会自己断开，优雅关停会一直等下去；给普通请求 3 秒收尾后强制退出
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        std::process::exit(0);
    });
}
