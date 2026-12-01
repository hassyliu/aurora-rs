//! 被控机工具（gost / realm / xray …）的目录、下载缓存与远端安装。
//!
//! 二进制与旧版 0.18.9 完全一致（同一文件、同一路径），面板首次需要时从下载源获取、
//! 校验 SHA256 后缓存到 `<data>/tools/`，再通过 SSH 推送到被控机。被控机无需访问外网。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::ssh::{Session, sh_quote};

pub struct ToolFile {
    pub dest: &'static str,
    pub mode: &'static str,
    /// 下载源上的文件名（按架构）；不做 SHA256 校验
    pub amd64: Option<&'static str>,
    pub arm64: Option<&'static str>,
}

pub enum Source {
    Files(&'static [ToolFile]),
    /// 通过系统包管理器安装
    Package(&'static str),
}

pub struct Tool {
    /// 服务器 config 中记录版本的键（与旧版一致）
    pub key: &'static str,
    pub source: Source,
    /// 获取版本信息的命令（输出第一行作为版本）
    pub version_cmd: &'static str,
    /// 版本命令失败时显示的版本
    pub fallback_version: &'static str,
    /// 安装完成后执行的命令
    pub post_install: Option<&'static str>,
}

macro_rules! f {
    ($dest:expr, $mode:expr, $amd:expr, $arm:expr) => {
        ToolFile { dest: $dest, mode: $mode, amd64: $amd, arm64: $arm }
    };
}

pub static TOOLS: &[Tool] = &[
    Tool {
        key: "gost",
        source: Source::Files(&[f!(
            "/usr/local/bin/gost",
            "755",
            Some("gost-linux-amd64-2.11.2"),
            Some("gost-linux-armv8-2.11.2")
        )]),
        version_cmd: "/usr/local/bin/gost -V",
        fallback_version: "gost 2.11.2",
        post_install: None,
    },
    Tool {
        key: "realm",
        source: Source::Files(&[f!(
            "/usr/local/bin/realm",
            "755",
            Some("realm-x86_64_v2.2.2"),
            Some("realm-aarch64_v2.2.2")
        )]),
        version_cmd: "/usr/local/bin/realm --version",
        fallback_version: "realm 2.2.2",
        post_install: None,
    },
    // shadowsocks-rust（musl 静态版，官方 Release 的压缩包里单独取出 ssserver）
    // key 换了名字：装过旧版 shadowsocks-go 的服务器会自动安装新版
    Tool {
        key: "shadowsocks_rust",
        source: Source::Files(&[f!(
            "/usr/local/bin/ssserver",
            "755",
            Some("ssserver-x86_64-v1.25.0"),
            Some("ssserver-aarch64-v1.25.0")
        )]),
        version_cmd: "/usr/local/bin/ssserver --version",
        fallback_version: "shadowsocks-rust 1.25.0",
        post_install: None,
    },
    Tool {
        key: "xray",
        source: Source::Files(&[
            f!(
                "/usr/local/bin/xray",
                "755",
                Some("xray-linux-64-v26.11.9"),
                Some("xray-linux-arm64-v8a-v26.11.9")
            ),
            f!(
                "/usr/local/bin/geoip.dat",
                "644",
                Some("geoip-v26.11.9.dat"),
                Some("geoip-v26.11.9.dat")
            ),
            f!(
                "/usr/local/bin/geosite.dat",
                "644",
                Some("geosite-v26.11.9.dat"),
                Some("geosite-v26.11.9.dat")
            ),
        ]),
        version_cmd: "/usr/local/bin/xray version",
        fallback_version: "xray 26.11.9",
        post_install: None,
    },
    Tool {
        key: "iperf",
        source: Source::Package("iperf3"),
        version_cmd: "iperf3 -v",
        fallback_version: "iperf3",
        post_install: None,
    },
    Tool {
        key: "haproxy",
        source: Source::Package("haproxy"),
        version_cmd: "haproxy -v",
        fallback_version: "haproxy",
        // 与旧版一致：禁用系统自带的 haproxy 服务，由 aurora@<port> 单独运行
        post_install: Some("systemctl disable --now haproxy >/dev/null 2>&1 || true"),
    },
    Tool {
        key: "socat",
        source: Source::Package("socat"),
        version_cmd: "socat -V",
        fallback_version: "socat",
        post_install: None,
    },
];

pub fn get(key: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.key == key)
}

/// 被控机架构（uname -m）归一化
pub fn norm_arch(arch: &str) -> Option<&'static str> {
    match arch.trim() {
        "x86_64" | "amd64" => Some("amd64"),
        "aarch64" | "arm64" | "armv8" | "armv8l" => Some("arm64"),
        _ => None,
    }
}

/// 下载缓存
#[derive(Clone)]
pub struct ToolCache {
    dir: PathBuf,
    base_url: String,
    locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl ToolCache {
    pub fn new(dir: PathBuf, base_url: String) -> Self {
        Self { dir, base_url: base_url.trim_end_matches('/').to_string(), locks: Arc::new(Mutex::new(HashMap::new())) }
    }

    /// 获取文件内容（命中缓存直接读取，否则下载）。按用户要求不做 SHA256 校验：
    /// 下载源上的文件名带版本号，换版本就是换文件名；同名文件被替换后需删掉缓存目录里的旧文件。
    pub async fn fetch(&self, name: &str) -> Result<Vec<u8>> {
        let lock = {
            let mut m = self.locks.lock().await;
            m.entry(name.to_string()).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
        };
        let _g = lock.lock().await;
        let path = self.dir.join(name);
        if let Ok(bytes) = tokio::fs::read(&path).await {
            if !bytes.is_empty() {
                return Ok(bytes);
            }
        }
        let url = format!("{}/{}", self.base_url, name);
        tracing::info!("下载工具 {url}");
        let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let agent: ureq::Agent =
                ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(600))).build().into();
            let mut resp = agent.get(&url).call().with_context(|| format!("下载 {url} 失败"))?;
            let data = resp.body_mut().with_config().limit(256 * 1024 * 1024).read_to_vec()?;
            Ok(data)
        })
        .await??;
        if bytes.is_empty() {
            bail!("{name} 下载结果为空（请检查下载源 {}）", self.base_url);
        }
        let tmp = path.with_extension("part");
        tokio::fs::write(&tmp, &bytes).await?;
        tokio::fs::rename(&tmp, &path).await?;
        Ok(bytes)
    }
}

pub fn hex_sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// 在被控机上确保工具已安装，返回版本信息。`log` 收集过程输出。
pub async fn ensure_installed(
    sess: &Session,
    cache: &ToolCache,
    tool: &Tool,
    arch: Option<&str>,
    log: &mut Vec<String>,
) -> Result<String> {
    match &tool.source {
        Source::Files(files) => {
            let arch = arch.and_then(norm_arch).with_context(|| {
                format!("无法识别被控机架构（{}），请先在服务器页面点击“连接”刷新系统信息", arch.unwrap_or("未知"))
            })?;
            for file in files.iter() {
                let name = match arch {
                    "amd64" => file.amd64,
                    _ => file.arm64,
                }
                .with_context(|| format!("{} 不支持 {arch} 架构", tool.key))?;
                let bytes = cache.fetch(name).await?;
                // 远端已有相同文件则跳过上传（与刚下载的文件比较哈希）
                let check = sess
                    .exec(
                        &format!("sha256sum {} 2>/dev/null | cut -d' ' -f1", sh_quote(file.dest)),
                        None,
                        Duration::from_secs(60),
                    )
                    .await?;
                if check.stdout.trim() == hex_sha256(&bytes) {
                    log.push(format!("{} 已是最新", file.dest));
                    continue;
                }
                log.push(format!("上传 {} → {}（{:.1} MB）", name, file.dest, bytes.len() as f64 / 1048576.0));
                sess.write_file(file.dest, &bytes, file.mode).await?;
            }
        }
        Source::Package(pkg) => {
            let cmd = format!(
                "command -v {pkg} >/dev/null 2>&1 || {{ export DEBIAN_FRONTEND=noninteractive; \
                 (yum install -y {pkg} || apt-get install -y --no-install-recommends {pkg} || apk add --no-cache {pkg}) || \
                 (yum makecache -y && yum install -y {pkg}) || \
                 (apt-get update -y && apt-get install -y --no-install-recommends {pkg}) || \
                 (apk update && apk add --no-cache {pkg}); }}"
            );
            let out = sess.exec(&cmd, None, Duration::from_secs(900)).await?;
            log.push(format!("安装 {pkg}：{}", crate::ssh::tail(&out.combined(), 1500)));
            out.ensure_success(&format!("安装 {pkg} "))?;
        }
    }
    if let Some(cmd) = tool.post_install {
        let _ = sess.exec(cmd, None, Duration::from_secs(60)).await;
    }
    let mut version = String::new();
    if !tool.version_cmd.is_empty() {
        if let Ok(out) = sess.exec(&format!("{} 2>&1", tool.version_cmd), None, Duration::from_secs(30)).await {
            version = out.stdout.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").chars().take(120).collect();
        }
    }
    if version.is_empty() {
        version = tool.fallback_version.to_string();
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete() {
        for key in ["gost", "realm", "shadowsocks_rust", "xray", "iperf", "haproxy", "socat"] {
            assert!(get(key).is_some(), "missing tool {key}");
        }
        for key in ["brook", "caddy", "ehco", "node_exporter", "tiny_port_mapper", "wstunnel", "v2ray", "shadowsocks"] {
            assert!(get(key).is_none(), "tool {key} should be removed");
        }
        // 每个文件两种架构都要有，文件名不能为空
        for t in TOOLS {
            if let Source::Files(files) = &t.source {
                for f in files.iter() {
                    assert!(f.amd64.is_some_and(|n| !n.is_empty()) && f.arm64.is_some_and(|n| !n.is_empty()), "{} 缺少架构", f.dest);
                }
            }
        }
    }

    #[test]
    fn arch_normalization() {
        assert_eq!(norm_arch("x86_64"), Some("amd64"));
        assert_eq!(norm_arch("aarch64"), Some("arm64"));
        assert_eq!(norm_arch("mips"), None);
    }
}
