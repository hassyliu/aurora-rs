//! 被控机工具（gost / realm / v2ray …）的目录、下载缓存与远端安装。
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
    /// (文件名, sha256)
    pub amd64: Option<(&'static str, &'static str)>,
    pub arm64: Option<(&'static str, &'static str)>,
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
        key: "brook",
        source: Source::Files(&[f!(
            "/usr/local/bin/brook",
            "755",
            Some(("brook_linux_amd64_v20220406", "8ea27effcddff1590bbd9ea65b1c7020aa40ee7c7bd14ce2f729835392db587d")),
            Some(("brook_linux_arm64_v20220406", "8f46f95b9f959125acdd329dd4b6e54cd36814ea4ab6f648ec03bb4460e8c35b"))
        )]),
        version_cmd: "/usr/local/bin/brook -v",
        fallback_version: "brook v20220406",
        post_install: None,
    },
    Tool {
        key: "caddy",
        source: Source::Files(&[f!(
            "/usr/local/bin/caddy",
            "755",
            Some(("caddy_2.4.5_linux_amd64", "5ed34fdd0dc6088ab8db9a428612adbe419384b5b6c6a4bf4f647929869f19cb")),
            None
        )]),
        version_cmd: "/usr/local/bin/caddy version",
        fallback_version: "v2.4.5",
        post_install: None,
    },
    Tool {
        key: "ehco",
        source: Source::Files(&[f!(
            "/usr/local/bin/ehco",
            "755",
            Some(("ehco_1.1.1_linux_amd64", "e241b9b894ea9a1c6c23f03d42d11bf806f706fa9bc712f8d542f734f9690804")),
            Some(("ehco_1.1.1_linux_arm64", "de0eeeb5e74d9f4adbfa6ad6e00a627fe893e47499960d6d683923faec1b2f53"))
        )]),
        version_cmd: "/usr/local/bin/ehco -v",
        fallback_version: "ehco 1.1.1",
        post_install: None,
    },
    Tool {
        key: "gost",
        source: Source::Files(&[f!(
            "/usr/local/bin/gost",
            "755",
            Some(("gost-linux-amd64-2.11.2", "64e8d02bfe9c2f674c1f5fcd56a02b6fb30eb5e3abc8e9d13ab22d296cab12d7")),
            Some(("gost-linux-armv8-2.11.2", "8d237f8a818ca59b35ec6faf6ceff7ae82ffad3240ec0de0938b5b3d9012fff0"))
        )]),
        version_cmd: "/usr/local/bin/gost -V",
        fallback_version: "gost 2.11.2",
        post_install: None,
    },
    Tool {
        key: "node_exporter",
        source: Source::Files(&[f!(
            "/usr/local/bin/node_exporter",
            "755",
            Some(("node_exporter_linux-amd64_v1.1.1", "7b1285e8e9c4ce75c67d83246b713b54f2689dd3b72405078feff471afad4d25")),
            Some(("node_exporter_linux-arm64_v1.1.1", "e96568a264781f4b5cfeffa8b545393ca83899ac0c020b4a6d328f77dc9a988b"))
        )]),
        version_cmd: "/usr/local/bin/node_exporter --version",
        fallback_version: "node_exporter 1.1.1",
        post_install: None,
    },
    Tool {
        key: "realm",
        source: Source::Files(&[f!(
            "/usr/local/bin/realm",
            "755",
            Some(("realm-x86_64_v2.2.2", "20b0635cdc3482b3465e0647d69d60e29b3ecb27a52ed89a954afeaea10851c8")),
            Some(("realm-aarch64_v2.2.2", "8bd5a94769b352bba0f3a3783c40a720a729463e48f224d7b9c53e9af44bbf9e"))
        )]),
        version_cmd: "/usr/local/bin/realm --version",
        fallback_version: "realm 2.2.2",
        post_install: None,
    },
    Tool {
        key: "shadowsocks",
        source: Source::Files(&[
            f!(
                "/usr/local/bin/shadowsocks_go",
                "755",
                Some(("shadowsocks-server-linux-amd64_1.2.1", "c587808ea2d6489b20a99ad0ca74c04519efd7cdb4de2fc3c9de3de6573220c1")),
                Some(("shadowsocks-server-linux-arm64_1.2.2", "6055e40833e07b3e12d890d85d87cd472dcfa015cb1f942b078b2c93eccee682"))
            ),
            f!(
                "/usr/local/bin/shadowsocks_go2",
                "755",
                Some(("shadowsocks2-linux-amd64-v0.1.5", "067b763db48a07d281506f8b8a5bf479821e4e981d1292145f8994a00da4458a")),
                Some(("shadowsocks2-linux-arm64-v0.1.5", "4e9c48f6948b34d59635ffbb11a522fd13e65f2fe70db8fdbdfc9ca2e309c990"))
            ),
        ]),
        version_cmd: "",
        fallback_version: "go-shadowsocks2 v0.1.5 / shadowsocks-go 1.2",
        post_install: None,
    },
    Tool {
        key: "tiny_port_mapper",
        source: Source::Files(&[f!(
            "/usr/local/bin/tiny_port_mapper",
            "755",
            Some(("tinymapper_amd64_20200818.0", "3e794ab595fe7350c97b660bd9ed826fb78a18497e6321c48bee68e319de7ae2")),
            Some(("tinymapper_arm_20200818.0", "573cd49e3e3ba3fb2db33362e6a61c1d34ffa662d149077afaeaad5882254273"))
        )]),
        version_cmd: "",
        fallback_version: "tinyPortMapper 20200818.0",
        post_install: None,
    },
    Tool {
        key: "v2ray",
        source: Source::Files(&[
            f!(
                "/usr/local/bin/xray",
                "755",
                Some(("xray-linux-64_v1.5.3", "e08aea1e9e831aee3a1d17c933f492c8a757554b58706aeeb6f5f85418b4ecbc")),
                Some(("xray-linux-arm64-v1.5.3", "29ca968f0970d030b7df58e1fd3a8dced82abb606a731d3ef4de85df503757a4"))
            ),
            f!(
                "/usr/local/bin/v2ray",
                "755",
                Some(("v2ray-linux-64_v4.44.0", "34ea3827b60d8961c5bf417fd68fe57b4edf4a9b739bc79b6a546eeb9e175b89")),
                Some(("v2ray-linux-arm64-v8a_v4.44.0", "d40b977e36d37ef8cda25171984ea521bf81337b2b65106321296d359137a9c3"))
            ),
            f!(
                "/usr/local/bin/v2ctl",
                "755",
                Some(("v2ctl-linux-64_v4.44.0", "402cd9fa9cc49361cda65cdd7578fc6f67540d77c061d9086aab86e8f36c8f1b")),
                Some(("v2ctl-linux-arm64-v8a_v4.44.0", "21a10338461faed4c2d17331e47746de0c6d3d8458e6eda767a42c526c32d254"))
            ),
            f!(
                "/usr/local/bin/geoip.dat",
                "644",
                Some(("geoip.dat", "7cc3d27ae1c59062148d4968f8d98eff9038212111e0bb129f46831198a0750b")),
                Some(("geoip.dat", "7cc3d27ae1c59062148d4968f8d98eff9038212111e0bb129f46831198a0750b"))
            ),
            f!(
                "/usr/local/bin/geosite.dat",
                "644",
                Some(("geosite.dat", "d39a595800d57b8fcfa5924db69b9ab3f1f798cbdaf449afcac78d377ca1c501")),
                Some(("geosite.dat", "d39a595800d57b8fcfa5924db69b9ab3f1f798cbdaf449afcac78d377ca1c501"))
            ),
        ]),
        version_cmd: "/usr/local/bin/v2ray -version",
        fallback_version: "v2ray 4.44.0 / xray 1.5.3",
        post_install: None,
    },
    Tool {
        key: "wstunnel",
        source: Source::Files(&[f!(
            "/usr/local/bin/wstunnel",
            "755",
            Some(("wstunnel-x64-linux_v4.0", "356b16e87c4185a399129be74e0c48976eedc44a95279dd7697613ba6d6a3fbf")),
            Some(("wstunnel-aarch64-linux_v4.0", "06ba6b2efcd371acad812b6246d1b73d7b1d9c272f78e5c5a5598c24b8b87b87"))
        )]),
        version_cmd: "/usr/local/bin/wstunnel -V",
        fallback_version: "wstunnel 4.0",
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

    /// 获取文件内容（命中缓存直接读取，否则下载并校验）。
    pub async fn fetch(&self, name: &str, sha256: &str) -> Result<Vec<u8>> {
        let lock = {
            let mut m = self.locks.lock().await;
            m.entry(name.to_string()).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
        };
        let _g = lock.lock().await;
        let path = self.dir.join(name);
        if let Ok(bytes) = tokio::fs::read(&path).await {
            if hex_sha256(&bytes) == sha256 {
                return Ok(bytes);
            }
            tracing::warn!("缓存文件 {} 校验失败，重新下载", path.display());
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
        let got = hex_sha256(&bytes);
        if got != sha256 {
            bail!("{name} 校验失败：期望 {sha256}，实际 {got}（请检查下载源 {}）", self.base_url);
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
                let (name, sha) = match arch {
                    "amd64" => file.amd64,
                    _ => file.arm64,
                }
                .with_context(|| format!("{} 不支持 {arch} 架构", tool.key))?;
                // 远端已有相同文件则跳过上传（兼容旧版已安装的服务器）
                let check = sess
                    .exec(
                        &format!("sha256sum {} 2>/dev/null | cut -d' ' -f1", sh_quote(file.dest)),
                        None,
                        Duration::from_secs(60),
                    )
                    .await?;
                if check.stdout.trim() == sha {
                    log.push(format!("{} 已是最新", file.dest));
                    continue;
                }
                let bytes = cache.fetch(name, sha).await?;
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
        for key in [
            "brook", "caddy", "ehco", "gost", "node_exporter", "realm", "shadowsocks", "tiny_port_mapper", "v2ray",
            "wstunnel", "iperf", "haproxy", "socat",
        ] {
            assert!(get(key).is_some(), "missing tool {key}");
        }
        for t in TOOLS {
            if let Source::Files(files) = &t.source {
                for f in files.iter() {
                    for (_, sha) in [f.amd64, f.arm64].into_iter().flatten() {
                        assert_eq!(sha.len(), 64);
                    }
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
