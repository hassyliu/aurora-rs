//! 后台任务（取代旧版 huey + Redis + Ansible worker 容器）。
//!
//! 每台服务器一个串行队列：同一台机器上的操作按顺序执行（与 Ansible 按主机执行的效果一致），
//! 不同服务器之间并行。另有定时任务：流量统计、DDNS、iperf 到期、监控采集、数据清理。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use std::sync::Mutex;
use tokio::sync::mpsc;

use crate::apps::{self, BuildCtx};
use crate::db::{self, Port, Rule, Server};
use crate::dns;
use crate::events::Event;
use crate::metrics;
use crate::remote;
use crate::ssh::{Session, tail};
use crate::state::Core;
use crate::tools;
use crate::traffic::{self, LimitAction};

#[derive(Debug, Clone)]
pub enum Job {
    /// 初始化服务器（安装依赖、同步脚本、采集系统信息）
    Init,
    /// 重新连接并刷新系统信息
    Connect,
    /// 部署端口规则
    ApplyRule { port_id: i64 },
    /// 清理端口（停止服务、删除 iptables 规则）
    CleanPort { port_num: i64, update_traffic: bool },
    /// 根据端口配置下发 tc 限速
    Tc { port_id: i64 },
    /// 删除端口时移除 tc 限速
    RemoveTc { port_num: i64 },
    /// 清零端口用量
    ResetUsage { port_id: i64 },
    /// 流量统计（并检查限额、修复未运行的服务）
    Traffic,
    /// 重新部署服务器上的所有规则
    SyncRules,
    /// 删除服务器时清理被控机
    CleanServer { server: Box<Server> },
}

#[derive(Clone)]
pub struct Worker {
    core: Core,
    queues: Arc<Mutex<HashMap<i64, mpsc::UnboundedSender<Job>>>>,
    pending_traffic: Arc<Mutex<HashSet<i64>>>,
}

impl Worker {
    pub fn new(core: Core) -> Self {
        Self { core, queues: Arc::new(Mutex::new(HashMap::new())), pending_traffic: Arc::new(Mutex::new(HashSet::new())) }
    }

    /// 提交任务到服务器队列（同步函数：避免与队列循环形成递归 future，影响 Send 推导）
    pub fn submit(&self, server_id: i64, job: Job) {
        if matches!(job, Job::Traffic) && !lock(&self.pending_traffic).insert(server_id) {
            return; // 已有排队中的流量统计任务
        }
        let mut q = lock(&self.queues);
        if let Some(tx) = q.get(&server_id) {
            match tx.send(job) {
                Ok(()) => return,
                Err(e) => {
                    // 队列已关闭（服务器被删除后），重新建立
                    let job = e.0;
                    q.insert(server_id, self.spawn_queue(server_id));
                    let _ = q[&server_id].send(job);
                    return;
                }
            }
        }
        let tx = self.spawn_queue(server_id);
        let _ = tx.send(job);
        q.insert(server_id, tx);
    }

    fn spawn_queue(&self, server_id: i64) -> mpsc::UnboundedSender<Job> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(self.clone().run_queue(server_id, rx));
        tx
    }

    async fn run_queue(self, server_id: i64, mut rx: mpsc::UnboundedReceiver<Job>) {
        while let Some(job) = rx.recv().await {
            if matches!(job, Job::Traffic) {
                lock(&self.pending_traffic).remove(&server_id);
            }
            let name = format!("{job:?}").chars().take(80).collect::<String>();
            let started = std::time::Instant::now();
            if let Err(e) = self.handle(server_id, job).await {
                tracing::warn!("服务器 {server_id} 任务 {name} 失败：{e:#}");
            } else {
                tracing::debug!("服务器 {server_id} 任务 {name} 完成，用时 {:?}", started.elapsed());
            }
        }
    }

    async fn handle(&self, server_id: i64, job: Job) -> Result<()> {
        match job {
            Job::CleanServer { server } => return self.clean_server(*server).await,
            Job::ApplyRule { port_id } => return self.apply_rule(server_id, port_id).await,
            _ => {}
        }
        let Some(server) = self.core.db.call(move |c| db::get_server(c, server_id)).await? else {
            return Ok(());
        };
        match job {
            Job::Init => self.init(&server).await,
            Job::Connect => self.connect(&server).await,
            Job::CleanPort { port_num, update_traffic } => self.clean_port(&server, port_num, update_traffic).await,
            Job::Tc { port_id } => self.tc(&server, port_id).await,
            Job::RemoveTc { port_num } => {
                let sess = self.session(&server).await?;
                remote::tc(&sess, &[port_num.to_string()]).await?;
                Ok(())
            }
            Job::ResetUsage { port_id } => self.reset_usage(&server, port_id).await,
            Job::Traffic => self.traffic(&server).await,
            Job::SyncRules => {
                let rules = self.core.db.call(move |c| db::list_rules_for_server(c, server_id)).await?;
                for (p, _) in rules {
                    self.mark_pending(server_id, p.id).await;
                    self.apply_rule(server_id, p.id).await.ok();
                }
                Ok(())
            }
            Job::ApplyRule { .. } | Job::CleanServer { .. } => unreachable!(),
        }
    }

    async fn session(&self, server: &Server) -> Result<Session> {
        match self.core.ssh.session(server).await {
            Ok(s) => Ok(s),
            Err(e) => {
                // 连接失败写入 system.msg，前端显示为"连接失败"
                let msg = format!("{e:#}");
                let id = server.id;
                let m = msg.clone();
                self.core
                    .db
                    .call(move |c| {
                        db::patch_server_config(c, id, |cfg| {
                            let mut sys = cfg.get("system").and_then(|v| v.as_object()).cloned().unwrap_or_default();
                            sys.insert("msg".into(), json!(m));
                            cfg.insert("system".into(), Value::Object(sys));
                        })
                    })
                    .await?;
                self.core.events.send(Event::Server { server_id: id });
                Err(anyhow!(msg))
            }
        }
    }

    async fn save_facts(&self, server_id: i64, facts: Value, init_hash: Option<String>) -> Result<()> {
        self.core
            .db
            .call(move |c| {
                db::patch_server_config(c, server_id, |cfg| {
                    cfg.insert("system".into(), facts);
                    if let Some(h) = init_hash {
                        cfg.insert("init".into(), json!(h));
                    }
                })
            })
            .await?;
        self.core.events.send(Event::Server { server_id });
        Ok(())
    }

    async fn init(&self, server: &Server) -> Result<()> {
        let sess = self.session(server).await?;
        let mut log = Vec::new();
        remote::init_server(&sess, &mut log).await?;
        let facts = remote::facts(&sess).await?;
        self.save_facts(server.id, facts, Some(remote::scripts_hash())).await?;
        tracing::info!("服务器 {} 初始化完成", server.name);
        metrics::collect(&self.core, server).await;
        Ok(())
    }

    async fn connect(&self, server: &Server) -> Result<()> {
        let sess = self.session(server).await?;
        if server.cfg_str("init") != Some(remote::scripts_hash().as_str()) {
            let mut log = Vec::new();
            remote::init_server(&sess, &mut log).await?;
        }
        let facts = remote::facts(&sess).await?;
        self.save_facts(server.id, facts, Some(remote::scripts_hash())).await?;
        metrics::collect(&self.core, server).await;
        Ok(())
    }

    pub async fn mark_pending(&self, server_id: i64, port_id: i64) {
        let _ = self.core.db.call(move |c| db::set_rule_status(c, port_id, "pending")).await;
        self.core.events.send(Event::Rule { server_id, port_id, status: "pending".into() });
    }

    async fn set_status(&self, server_id: i64, port_id: i64, status: &str) {
        let s = status.to_string();
        let _ = self.core.db.call(move |c| db::set_rule_status(c, port_id, &s)).await;
        self.core.events.send(Event::Rule { server_id, port_id, status: status.into() });
    }

    /// 部署一条规则：成功 → active；失败 → failed，错误写入 config.error，过程日志写入 log。
    async fn apply_rule(&self, server_id: i64, port_id: i64) -> Result<()> {
        let loaded = self
            .core
            .db
            .call(move |c| {
                let Some(server) = db::get_server(c, server_id)? else { return Ok(None) };
                let Some(port) = db::get_port(c, port_id)? else { return Ok(None) };
                let Some(rule) = db::get_rule_by_port(c, port_id)? else { return Ok(None) };
                let all = db::list_rules_for_server(c, server_id)?;
                Ok(Some((server, port, rule, all)))
            })
            .await?;
        let Some((server, port, rule, all)) = loaded else { return Ok(()) };
        self.set_status(server_id, port_id, "applying").await;
        let mut log = vec![format!("[{}] 部署 {} 到端口 {}", chrono::Local::now().format("%F %T"), rule.method, port.num)];
        let result = self.apply_rule_inner(&server, &port, &rule, &all, &mut log).await;
        let (status, error) = match &result {
            Ok(()) => ("active", None),
            Err(e) => ("failed", Some(format!("{e:#}"))),
        };
        if let Some(e) = &error {
            log.push(format!("失败：{e}"));
        } else {
            log.push("部署成功".into());
        }
        let log_text = tail(&log.join("\n"), 60_000);
        let st = status.to_string();
        self.core
            .db
            .call(move |c| {
                if let Some(r) = db::get_rule_by_port(c, port_id)? {
                    let mut cfg = db::obj(&r.config);
                    match error {
                        Some(e) => cfg.insert("error".into(), json!(e)),
                        None => cfg.remove("error"),
                    };
                    c.execute(
                        "UPDATE forward_rules SET status = ?1, config = ?2, log = ?3, updated_at = ?4 WHERE port_id = ?5",
                        rusqlite::params![st, Value::Object(cfg), log_text, db::now(), port_id],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.core.events.send(Event::Rule { server_id, port_id, status: status.into() });
        self.core.events.send(Event::Ports { server_id });
        result
    }

    async fn apply_rule_inner(
        &self,
        server: &Server,
        port: &Port,
        rule: &Rule,
        all: &[(Port, Rule)],
        log: &mut Vec<String>,
    ) -> Result<()> {
        if server.method_disabled(&rule.method) {
            anyhow::bail!("该服务器已禁用 {}", rule.method);
        }
        let sess = self.session(server).await?;
        let custom_dns = self.core.cfg.dns_server.clone();

        if rule.method == "iptables" {
            let addr = rule.cfg_str("remote_address").unwrap_or_default();
            let ip = dns::resolve(&addr, custom_dns.as_deref()).await.with_context(|| format!("无法解析目标地址 {addr}"))?;
            self.update_rule_cfg(port.id, vec![("remote_ip".into(), json!(ip))]).await?;
            let t = rule.cfg_str("type").unwrap_or_else(|| "ALL".into()).to_uppercase();
            let args = apps::iptables_forward_args(port.num, &t, &ip, rule.cfg_i64("remote_port").unwrap_or(0));
            log.push(format!("iptables.sh {}", args.join(" ")));
            let out = remote::iptables(&sess, &args).await?;
            self.record_traffic(server.id, &out.stdout, true).await?;
            log.push(tail(&out.combined(), 4000));
            out.ensure_success("设置 iptables 转发")?;
            return Ok(());
        }

        // v2ray 使用 caddy 提供 TLS 时，先更新 caddy 配置（与旧版 rule_runner 一致）
        if rule.method == "v2ray" {
            if let Some(proxy_port_id) = rule.cfg_i64("reverse_proxy") {
                if let Some((pp, pr)) = all.iter().find(|(p, r)| p.id == proxy_port_id && r.method == "caddy") {
                    log.push(format!("更新 caddy 反向代理（端口 {}）", pp.num));
                    if let Err(e) = self.deploy_app(&sess, server, pp, pr, all, log).await {
                        log.push(format!("caddy 更新失败：{e:#}"));
                    }
                }
            }
        }
        self.deploy_app(&sess, server, port, rule, all, log).await
    }

    async fn deploy_app(
        &self,
        sess: &Session,
        server: &Server,
        port: &Port,
        rule: &Rule,
        all: &[(Port, Rule)],
        log: &mut Vec<String>,
    ) -> Result<()> {
        let custom_dns = self.core.cfg.dns_server.clone();
        let spec = apps::build(&BuildCtx { server, port, rule, server_rules: all, custom_dns: custom_dns.as_deref() }).await?;
        if !spec.rule_updates.is_empty() {
            self.update_rule_cfg(port.id, spec.rule_updates.clone()).await?;
        }
        let tool = tools::get(spec.tool).with_context(|| format!("未知工具 {}", spec.tool))?;
        // 与旧版一致：服务器 config 中没有版本记录时安装 / 更新工具
        let fresh = self.core.db.call({
            let id = server.id;
            move |c| db::get_server(c, id)
        });
        let current = fresh.await?.and_then(|s| s.cfg_str(tool.key).map(String::from));
        if current.is_none() {
            log.push(format!("安装 {}", tool.key));
            let version = tools::ensure_installed(sess, &self.core.tools, tool, server.arch(), log).await?;
            log.push(format!("{} 版本：{version}", tool.key));
            let (id, key) = (server.id, tool.key.to_string());
            self.core
                .db
                .call(move |c| db::patch_server_config(c, id, |cfg| {
                    cfg.insert(key, json!(version));
                }))
                .await?;
            self.core.events.send(Event::Server { server_id: server.id });
        }
        if spec.traffic_meter {
            let args = vec!["monitor".to_string(), port.num.to_string(), spec.remote_ip.clone()];
            let out = remote::iptables(sess, &args).await?;
            self.record_traffic(server.id, &out.stdout, true).await?;
            if !out.success() {
                log.push(format!("流量统计规则设置失败：{}", tail(&out.combined(), 1000)));
            }
        }
        let res = remote::deploy_service(sess, port.num, &spec, log).await;
        if res.is_err() {
            // 启动失败时清除版本记录，下次部署会重新安装工具（与旧版一致）
            let (id, key) = (server.id, tool.key.to_string());
            let _ = self.core.db.call(move |c| db::patch_server_config(c, id, |cfg| {
                cfg.insert(key, json!(""));
            })).await;
        }
        res
    }

    async fn update_rule_cfg(&self, port_id: i64, updates: Vec<(String, Value)>) -> Result<()> {
        self.core
            .db
            .call(move |c| {
                if let Some(r) = db::get_rule_by_port(c, port_id)? {
                    let mut cfg = db::obj(&r.config);
                    for (k, v) in updates {
                        cfg.insert(k, v);
                    }
                    db::update_rule_config(c, port_id, &Value::Object(cfg))?;
                }
                Ok(())
            })
            .await
    }

    /// 写入流量计数并检查限额
    async fn record_traffic(&self, server_id: i64, output: &str, accumulate: bool) -> Result<()> {
        let parsed = traffic::parse_traffic(output);
        let actions = self
            .core
            .db
            .call(move |c| {
                traffic::apply_traffic(c, server_id, &parsed, accumulate)?;
                traffic::check_server_limits(c, server_id)
            })
            .await?;
        self.core.events.send(Event::Ports { server_id });
        self.core.events.send(Event::Users);
        for a in actions {
            match a {
                LimitAction::ApplyTc { port_id } => {
                    tracing::info!("端口 {port_id} 达到限额，应用限速");
                    self.submit(server_id, Job::Tc { port_id });
                }
                LimitAction::CleanPort { port_id, port_num } => {
                    tracing::info!("端口 {port_id} 达到限额，删除规则");
                    self.core.events.send(Event::Rule { server_id, port_id, status: "deleted".into() });
                    // 放回队列末尾执行，避免在 apply 过程中嵌套清理
                    self.submit(server_id, Job::CleanPort { port_num, update_traffic: false });
                }
            }
        }
        Ok(())
    }

    async fn clean_port(&self, server: &Server, port_num: i64, update_traffic: bool) -> Result<()> {
        let sess = self.session(server).await?;
        let out = remote::iptables(&sess, &["list".into(), port_num.to_string()]).await?;
        if update_traffic {
            self.record_traffic(server.id, &out.stdout, true).await?;
        }
        remote::iptables(&sess, &["delete".into(), port_num.to_string()]).await?;
        remote::iptables(&sess, &["delete_service".into(), port_num.to_string()]).await?;
        remote::remove_service_files(&sess, port_num).await?;
        self.core.events.send(Event::Ports { server_id: server.id });
        Ok(())
    }

    async fn tc(&self, server: &Server, port_id: i64) -> Result<()> {
        let Some(port) = self.core.db.call(move |c| db::get_port(c, port_id)).await? else { return Ok(()) };
        let mut args = Vec::new();
        if let Some(e) = port.cfg_i64("egress_limit").filter(|v| *v > 0) {
            args.push(format!("-e={e}kbit"));
        }
        if let Some(i) = port.cfg_i64("ingress_limit").filter(|v| *v > 0) {
            args.push(format!("-i={i}kbit"));
        }
        args.push(port.num.to_string());
        let sess = self.session(server).await?;
        remote::tc(&sess, &args).await?;
        Ok(())
    }

    async fn reset_usage(&self, server: &Server, port_id: i64) -> Result<()> {
        let Some(port) = self.core.db.call(move |c| db::get_port(c, port_id)).await? else { return Ok(()) };
        // 先在队列中清零计数器，再清零数据库，保证与流量统计任务不会交错
        if let Ok(sess) = self.session(server).await {
            let _ = remote::iptables(&sess, &["reset".into(), port.num.to_string()]).await;
        }
        self.core
            .db
            .call(move |c| db::save_usage(c, &db::PortUsage { port_id, ..Default::default() }))
            .await?;
        self.core.events.send(Event::Ports { server_id: server.id });
        self.core.events.send(Event::Users);
        Ok(())
    }

    async fn traffic(&self, server: &Server) -> Result<()> {
        let sess = self.session(server).await?;
        let out = remote::iptables(&sess, &["list_all".into()]).await?;
        self.record_traffic(server.id, &out.stdout, false).await?;
        // 修复未在运行的应用服务（与旧版 correct_running_services 一致）
        let rules_out = remote::iptables(&sess, &["list_rules".into()]).await?;
        let running = remote::running_ports(&rules_out.stdout);
        let id = server.id;
        let rules = self.core.db.call(move |c| db::list_rules_for_server(c, id)).await?;
        for (p, r) in rules {
            if r.method != "iptables"
                && r.is_active
                && r.status != "pending"
                && r.status != "applying"
                && !running.contains(&p.num)
            {
                tracing::info!("服务器 {} 端口 {} 的 {} 未运行，重新部署", server.name, p.num, r.method);
                self.mark_pending(server.id, p.id).await;
                self.submit(server.id, Job::ApplyRule { port_id: p.id });
            }
        }
        Ok(())
    }

    async fn clean_server(&self, server: Server) -> Result<()> {
        let res = async {
            let sess = self.core.ssh.session(&server).await?;
            remote::clean_server(&sess).await
        }
        .await;
        self.core.ssh.invalidate(server.id).await;
        self.core.live.remove(server.id).await;
        lock(&self.queues).remove(&server.id);
        res.map(|_| ())
    }

    // -----------------------------------------------------------------------
    // 定时任务
    // -----------------------------------------------------------------------

    pub fn start_schedulers(&self) {
        let w = self.clone();
        tokio::spawn(async move { w.on_startup().await });

        let w = self.clone();
        let every = self.core.cfg.traffic_interval.max(60);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(every));
            t.tick().await;
            loop {
                t.tick().await;
                for s in w.active_servers().await {
                    w.submit(s.id, Job::Traffic);
                }
            }
        });

        let w = self.clone();
        let every = self.core.cfg.ddns_interval.max(30);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(every));
            loop {
                t.tick().await;
                if let Err(e) = w.ddns().await {
                    tracing::warn!("DDNS 检查失败：{e:#}");
                }
            }
        });

        let w = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(60));
            loop {
                t.tick().await;
                if let Err(e) = w.expire_rules().await {
                    tracing::warn!("到期规则检查失败：{e:#}");
                }
            }
        });

        let w = self.clone();
        let every = self.core.cfg.metrics_interval.max(10);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(every));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                t.tick().await;
                for s in w.active_servers().await {
                    let core = w.core.clone();
                    tokio::spawn(async move { metrics::collect(&core, &s).await });
                }
            }
        });

        let w = self.clone();
        let keep = self.core.cfg.metrics_retention_days.max(1) as i64 * 86400;
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(3600));
            loop {
                t.tick().await;
                let cutoff = db::now() - keep;
                let _ = w.core.db.call(move |c| {
                    c.execute("DELETE FROM server_metrics WHERE time < ?1", [cutoff])?;
                    Ok(())
                }).await;
            }
        });
    }

    async fn active_servers(&self) -> Vec<Server> {
        self.core.db.call(|c| db::list_servers(c, true)).await.unwrap_or_default()
    }

    async fn on_startup(&self) {
        let hash = remote::scripts_hash();
        for s in self.active_servers().await {
            // 脚本版本变化（或从旧版导入）后重新同步
            if s.cfg_str("init") != Some(hash.as_str()) {
                self.submit(s.id, Job::Init);
            }
        }
        // 上次退出时未完成的规则重新部署
        if let Ok(rules) = self.core.db.call(|c| db::list_all_rules(c)).await {
            for (p, r) in rules {
                if r.status == "pending" || r.status == "applying" {
                    self.submit(p.server_id, Job::ApplyRule { port_id: p.id });
                }
            }
        }
    }

    async fn ddns(&self) -> Result<()> {
        let rules = self.core.db.call(|c| db::list_all_rules(c)).await?;
        let custom = self.core.cfg.dns_server.clone();
        for (p, r) in rules {
            if !matches!(r.method.as_str(), "iptables" | "brook" | "tiny_port_mapper") || r.status != "active" {
                continue;
            }
            let (Some(addr), Some(old_ip)) = (r.cfg_str("remote_address"), r.cfg_str("remote_ip")) else { continue };
            if dns::is_ip(&addr) {
                continue;
            }
            if let Some(ip) = dns::resolve(&addr, custom.as_deref()).await {
                if ip != old_ip {
                    tracing::info!("域名 {addr} 解析变化：{old_ip} → {ip}，更新端口 {}", p.num);
                    self.mark_pending(p.server_id, p.id).await;
                    self.submit(p.server_id, Job::ApplyRule { port_id: p.id });
                }
            }
        }
        Ok(())
    }

    async fn expire_rules(&self) -> Result<()> {
        let now = db::now() as f64;
        let expired = self
            .core
            .db
            .call(move |c| {
                let mut out = Vec::new();
                for (p, r) in db::list_all_rules(c)? {
                    if let Some(t) = r.config.get("expire_time").and_then(|v| v.as_f64()) {
                        if now > t {
                            db::delete_rule(c, p.id)?;
                            out.push(p);
                        }
                    }
                }
                Ok(out)
            })
            .await?;
        for p in expired {
            tracing::info!("端口 {} 的规则已到期，清理", p.num);
            self.core.events.send(Event::Rule { server_id: p.server_id, port_id: p.id, status: "deleted".into() });
            self.submit(p.server_id, Job::CleanPort { port_num: p.num, update_traffic: true });
        }
        Ok(())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
