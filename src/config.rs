use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Args;

/// 默认的被控机工具下载源：0.18.9 后端仓库中随附的二进制（与旧版完全一致）。
pub const DEFAULT_TOOLS_BASE_URL: &str = "https://pub-d9adb6a4dea04600a796af7cf3d810e4.r2.dev/pf";

#[derive(Args, Debug, Clone)]
pub struct Config {
    /// 数据目录（数据库、密钥、工具缓存）
    #[arg(long, env = "AURORA_DATA_DIR", default_value = "./data", global = true)]
    pub data_dir: PathBuf,

    /// 监听地址
    #[arg(long, env = "AURORA_LISTEN", default_value = "0.0.0.0:8000")]
    pub listen: String,

    /// JWT 签名密钥；不设置时自动生成并保存在数据目录
    #[arg(long, env = "AURORA_SECRET_KEY", hide_env_values = true)]
    pub secret_key: Option<String>,

    /// 流量统计间隔（秒）
    #[arg(long, env = "AURORA_TRAFFIC_INTERVAL", alias = "traffic-interval-seconds", default_value_t = 600)]
    pub traffic_interval: u64,

    /// DDNS 检查间隔（秒）
    #[arg(long, env = "AURORA_DDNS_INTERVAL", default_value_t = 120)]
    pub ddns_interval: u64,

    /// 服务器监控采集间隔（秒）
    #[arg(long, env = "AURORA_METRICS_INTERVAL", default_value_t = 60)]
    pub metrics_interval: u64,

    /// 监控数据保留天数
    #[arg(long, env = "AURORA_METRICS_RETENTION_DAYS", default_value_t = 7)]
    pub metrics_retention_days: u64,

    /// 被控机工具二进制下载源（可换成镜像）
    #[arg(long, env = "AURORA_TOOLS_BASE_URL", default_value = DEFAULT_TOOLS_BASE_URL)]
    pub tools_base_url: String,

    /// 全局 SSH 私钥路径（服务器未单独配置密钥/密码时使用）
    #[arg(long, env = "AURORA_SSH_KEY")]
    pub ssh_key: Option<PathBuf>,

    /// 自定义 DNS 服务器（ip 或 ip:port），解析转发目标域名时优先使用
    #[arg(long, env = "AURORA_DNS_SERVER")]
    pub dns_server: Option<String>,
}

impl Config {
    pub fn prepare(&mut self) -> Result<()> {
        let existed = self.data_dir.exists();
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("无法创建数据目录 {}", self.data_dir.display()))?;
        // 目录里有 SSH 凭据和登录密钥。只收紧面板自己新建的目录，已有目录的权限由管理员决定
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        let _ = existed;
        std::fs::create_dir_all(self.tools_dir())?;
        if self.dns_server.is_none() {
            // 兼容旧版环境变量
            if let Ok(v) = std::env::var("DNS_SERVER") {
                if !v.trim().is_empty() {
                    self.dns_server = Some(v.trim().to_string());
                }
            }
        }
        if self.secret_key.is_none() {
            self.secret_key = Some(load_or_create_secret(&self.data_dir.join("secret.key"))?);
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("aurora.db")
    }

    pub fn tools_dir(&self) -> PathBuf {
        self.data_dir.join("tools")
    }

    pub fn secret(&self) -> &[u8] {
        self.secret_key.as_deref().unwrap_or("").as_bytes()
    }

    /// 全局私钥候选：显式配置 > 数据目录 ssh_key > ~/.ssh/id_ed25519 > ~/.ssh/id_rsa
    pub fn global_ssh_key_paths(&self) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(p) = &self.ssh_key {
            v.push(p.clone());
        }
        v.push(self.data_dir.join("ssh_key"));
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            v.push(home.join(".ssh/id_ed25519"));
            v.push(home.join(".ssh/id_rsa"));
        }
        v
    }
}

fn load_or_create_secret(path: &Path) -> Result<String> {
    if let Ok(s) = std::fs::read_to_string(path) {
        let s = s.trim().to_string();
        if s.len() >= 32 {
            return Ok(s);
        }
    }
    let bytes: [u8; 32] = rand::random();
    let s = hex::encode(bytes);
    std::fs::write(path, &s).with_context(|| format!("无法写入 {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(s)
}
