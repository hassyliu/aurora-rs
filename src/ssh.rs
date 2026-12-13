//! SSH 执行层（取代旧版的 Ansible）。
//!
//! - 每台服务器复用一条长连接（监控和操作共用，按需重连）
//! - 非 root 用户自动通过 sudo 提权（有 sudo 密码时用 `sudo -S`）
//! - 脚本先写入远端临时文件再执行，避免脚本内命令误读 stdin

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::Mutex;

use crate::db::{self, Db, Server};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// 连接 + 认证的总时限：认证阶段卡住时不能把这台服务器的任务队列一直堵住
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);

/// 首次信任（TOFU）：第一次连接时记录主机密钥指纹，之后指纹变化就拒绝连接，防止中间人。
struct ClientHandler {
    expected: Option<String>,
    seen: Arc<std::sync::Mutex<Option<String>>>,
}

pub fn host_key_fingerprint(key: &PublicKeyOrCertificate) -> String {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data().fingerprint(HashAlg::Sha256).to_string(),
        PublicKeyOrCertificate::Certificate(c) => c.public_key().fingerprint(HashAlg::Sha256).to_string(),
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fp = host_key_fingerprint(key);
        let ok = self.expected.as_deref().is_none_or(|e| e == fp);
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(fp);
        }
        Ok(ok)
    }
}

/// 连接参数（用于判断缓存的连接是否仍然有效）
#[derive(Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    user: String,
    password: Option<String>,
    sudo_password: Option<String>,
    key: Option<String>,
}

impl Target {
    fn from_server(s: &Server) -> Self {
        Self {
            host: s.ssh_host.trim().trim_start_matches('[').trim_end_matches(']').to_string(),
            port: u16::try_from(s.ssh_port).unwrap_or(22),
            user: if s.ssh_user.trim().is_empty() { "root".into() } else { s.ssh_user.trim().to_string() },
            password: s.ssh_password.clone().filter(|p| !p.is_empty()),
            sudo_password: s.sudo_password.clone().filter(|p| !p.is_empty()),
            key: s.ssh_key.clone().filter(|k| !k.trim().is_empty()),
        }
    }
}

struct Conn {
    target: Target,
    handle: Handle<ClientHandler>,
    host_key: Option<String>,
}

#[derive(Clone)]
pub struct SshPool {
    db: Db,
    global_keys: Arc<Vec<PathBuf>>,
    conns: Arc<Mutex<HashMap<i64, Arc<Conn>>>>,
    /// 每台服务器一个连接锁，避免并发建立多条连接
    connecting: Arc<Mutex<HashMap<i64, Arc<Mutex<()>>>>>,
}

#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    pub code: Option<u32>,
    pub stdout: String,
    pub stderr: String,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub fn combined(&self) -> String {
        let mut s = self.stdout.trim_end().to_string();
        let e = self.stderr.trim_end();
        if !e.is_empty() {
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(e);
        }
        s
    }

    pub fn ensure_success(self, what: &str) -> Result<Self> {
        if self.success() {
            Ok(self)
        } else {
            bail!("{what}失败（退出码 {:?}）：{}", self.code, tail(&self.combined(), 3000))
        }
    }
}

pub fn tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

/// 单引号转义，用于拼接远端 shell 命令
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

impl SshPool {
    pub fn new(global_keys: Vec<PathBuf>, db: Db) -> Self {
        Self {
            db,
            global_keys: Arc::new(global_keys),
            conns: Arc::new(Mutex::new(HashMap::new())),
            connecting: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 服务器连接信息变更或删除时调用
    pub async fn invalidate(&self, server_id: i64) {
        // 先放开连接表的锁再断开，避免一台服务器卡住时影响其他服务器
        let conn = self.conns.lock().await.remove(&server_id);
        if let Some(c) = conn {
            let _ = c.handle.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }

    pub async fn session(&self, server: &Server) -> Result<Session> {
        let target = Target::from_server(server);
        if let Some(c) = self.cached(server.id, &target).await {
            return Ok(Session { conn: c });
        }
        let lock = {
            let mut m = self.connecting.lock().await;
            m.entry(server.id).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
        };
        let _g = lock.lock().await;
        if let Some(c) = self.cached(server.id, &target).await {
            return Ok(Session { conn: c });
        }
        let expected = server.cfg_str("host_key").map(String::from);
        let conn = tokio::time::timeout(LOGIN_TIMEOUT, self.connect(target, expected.clone()))
            .await
            .map_err(|_| anyhow!("SSH 登录超时（{}s）", LOGIN_TIMEOUT.as_secs()))??;
        let conn = Arc::new(conn);
        // 首次连接：记录主机密钥指纹
        if expected.is_none() {
            if let Some(fp) = conn.host_key.clone() {
                let id = server.id;
                let fp2 = fp.clone();
                self.db
                    .call(move |c| {
                        db::patch_server_config(c, id, |cfg| {
                            cfg.insert("host_key".into(), serde_json::json!(fp2));
                        })
                    })
                    .await?;
                tracing::info!("服务器 {} 首次连接，已记录主机密钥 {fp}", server.name);
            }
        }
        self.conns.lock().await.insert(server.id, conn.clone());
        Ok(Session { conn })
    }

    async fn cached(&self, id: i64, target: &Target) -> Option<Arc<Conn>> {
        let mut m = self.conns.lock().await;
        match m.get(&id) {
            Some(c) if c.target == *target && !c.handle.is_closed() => Some(c.clone()),
            Some(_) => {
                m.remove(&id);
                None
            }
            None => None,
        }
    }

    async fn connect(&self, target: Target, expected: Option<String>) -> Result<Conn> {
        let config = Arc::new(client::Config {
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 4,
            nodelay: true,
            ..Default::default()
        });
        let addr = (target.host.clone(), target.port);
        let seen = Arc::new(std::sync::Mutex::new(None));
        let handler = ClientHandler { expected: expected.clone(), seen: seen.clone() };
        let res = tokio::time::timeout(CONNECT_TIMEOUT, client::connect(config, addr, handler))
            .await
            .map_err(|_| anyhow!("连接 {}:{} 超时", target.host, target.port))?;
        let seen_fp = seen.lock().ok().and_then(|s| s.clone());
        let mut handle = match res {
            Ok(h) => h,
            Err(e) => {
                if let (Some(exp), Some(got)) = (&expected, &seen_fp) {
                    if exp != got {
                        bail!(
                            "主机密钥与首次连接时记录的不一致，已拒绝连接（可能是中间人攻击，也可能是服务器重装了系统）。\
                             记录的是 {exp}，现在是 {got}。确认是重装后，请在服务器设置里重置主机密钥"
                        );
                    }
                }
                return Err(anyhow::Error::new(e).context(format!("无法连接 {}:{}", target.host, target.port)));
            }
        };
        let host_key = seen_fp;

        let mut errors: Vec<String> = Vec::new();

        // 1. 服务器单独配置的私钥
        if let Some(k) = &target.key {
            match decode_secret_key(k.trim(), None) {
                Ok(key) => {
                    if try_key(&mut handle, &target.user, key).await? {
                        return Ok(Conn { target, handle, host_key });
                    }
                    errors.push("私钥认证被拒绝".into());
                }
                Err(e) => errors.push(format!("私钥格式无效：{e}")),
            }
        }
        // 2. 密码
        if let Some(p) = &target.password {
            let r = handle.authenticate_password(target.user.clone(), p.clone()).await?;
            if r.success() {
                return Ok(Conn { target, handle, host_key });
            }
            errors.push("密码认证被拒绝".into());
        }
        // 3. 面板全局私钥
        for path in self.global_keys.iter() {
            if !path.exists() {
                continue;
            }
            match load_secret_key(path, None) {
                Ok(key) => {
                    if try_key(&mut handle, &target.user, key).await? {
                        return Ok(Conn { target, handle, host_key });
                    }
                    errors.push(format!("全局私钥 {} 被拒绝", path.display()));
                }
                Err(e) => errors.push(format!("无法读取私钥 {}：{e}", path.display())),
            }
        }
        if errors.is_empty() {
            errors.push("未配置 SSH 密码或私钥".into());
        }
        bail!("SSH 认证失败（{}@{}:{}）：{}", target.user, target.host, target.port, errors.join("；"))
    }
}

async fn try_key(handle: &mut Handle<ClientHandler>, user: &str, key: russh::keys::PrivateKey) -> Result<bool> {
    let hash = handle.best_supported_rsa_hash().await?.flatten();
    let r = handle
        .authenticate_publickey(user.to_string(), PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await?;
    Ok(r.success())
}

pub struct Session {
    conn: Arc<Conn>,
}

impl Session {
    fn is_root(&self) -> bool {
        self.conn.target.user == "root"
    }

    /// 以 root 身份执行命令。`stdin` 会在命令启动后写入并关闭。
    pub async fn exec(&self, cmd: &str, stdin: Option<&[u8]>, timeout: Duration) -> Result<ExecOutput> {
        let mut input: Vec<u8> = Vec::new();
        let full_cmd = if self.is_root() {
            cmd.to_string()
        } else if let Some(pw) = &self.conn.target.sudo_password {
            // sudo -S 从 stdin 读取第一行作为密码，其余内容交给命令；
            // -k 忽略凭据缓存，保证每次都会读取密码行（否则密码会被当成命令输入）
            input.extend_from_slice(pw.as_bytes());
            input.push(b'\n');
            format!("sudo -k -S -p '' sh -c {}", sh_quote(cmd))
        } else {
            format!("sudo -n sh -c {}", sh_quote(cmd))
        };
        if let Some(s) = stdin {
            input.extend_from_slice(s);
        }
        tokio::time::timeout(timeout, self.raw_exec(&full_cmd, &input))
            .await
            .map_err(|_| anyhow!("远端命令执行超时（{}s）", timeout.as_secs()))?
    }

    async fn raw_exec(&self, cmd: &str, input: &[u8]) -> Result<ExecOutput> {
        let mut ch = self.conn.handle.channel_open_session().await.context("无法打开 SSH 通道")?;
        ch.exec(true, cmd).await?;
        if !input.is_empty() {
            ch.data(input).await?;
        }
        ch.eof().await?;
        let mut out = ExecOutput::default();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data)
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => out.code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        out.stdout = String::from_utf8_lossy(&stdout).into_owned();
        out.stderr = String::from_utf8_lossy(&stderr).into_owned();
        Ok(out)
    }

    /// 上传脚本到远端临时文件并用 `interp`（bash/sh）执行。
    pub async fn run_script(&self, interp: &str, script: &str, args: &[String], timeout: Duration) -> Result<ExecOutput> {
        let args = args.iter().map(|a| sh_quote(a)).collect::<Vec<_>>().join(" ");
        let cmd = format!(
            "t=$(mktemp /tmp/aurora.XXXXXX) && cat > \"$t\" && {interp} \"$t\" {args} < /dev/null; r=$?; rm -f \"$t\"; exit $r"
        );
        self.exec(&cmd, Some(script.as_bytes()), timeout).await
    }

    /// 写入远端文件（先写临时文件再原子替换）。
    pub async fn write_file(&self, path: &str, content: &[u8], mode: &str) -> Result<()> {
        let q = sh_quote(path);
        let cmd = format!(
            "mkdir -p \"$(dirname {q})\" && t=$(mktemp {q}.XXXXXX) && cat > \"$t\" && chmod {mode} \"$t\" && mv -f \"$t\" {q}"
        );
        self.exec(&cmd, Some(content), Duration::from_secs(600))
            .await?
            .ensure_success(&format!("写入 {path} "))?;
        Ok(())
    }
}
