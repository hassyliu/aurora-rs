# aurora-rs

[极光面板（Aurora Admin Panel）](https://github.com/Aurora-Admin-Panel) 0.18.9 的 Rust 重写版：多服务器端口转发与端口租用管理面板。

原版需要 Python 后端、worker、nginx、Postgres、Redis 五个容器，外加 Ansible。这个版本是**一个静态二进制**（Linux x86_64，前端已嵌入），数据存在一个 SQLite 文件里，常驻内存约 10 MB。

## 功能

- **服务器**：通过 SSH 管理被控机，实时监控 CPU、内存、磁盘、网速，首次连接时记录主机密钥（TOFU）
- **端口转发**：iptables、gost、realm、socat、HAProxy、iperf3
- **代理**：Shadowsocks（shadowsocks-rust，支持 SS2022 密钥生成与校验）、Xray（入站 / 出站 / 路由三个模块的表单，支持 VLESS + REALITY）
- **工具下载**：被控机所需的二进制默认从 `https://pub-d9adb6a4dea04600a796af7cf3d810e4.r2.dev/pf` 下载并缓存，**不做哈希校验**，请只使用自己信任的下载源；可用 `--tools-base-url` 或 `AURORA_TOOLS_BASE_URL` 改为自己的镜像
- **落地**：把常用的转发目标存成落地并分组。设置转发时直接选择，不用再填 IP 和端口；落地换了地址，所有引用它的转发会自动更新并重新部署。每个用户各自维护自己的落地
- **租户**：把端口分配给用户，支持流量配额、到期时间和限速
- **系统防火墙**：默认不改动被控机上的 firewalld / ufw，需要时在服务器「设置」里打开「由面板关闭系统防火墙」，或自行放行转发端口
- **流量统计**、DDNS 解析、实时状态推送（SSE）
- 浅色 / 深色界面，按 Ctrl+K 打开命令面板

## 兼容旧版

被控机上的服务名（`aurora@<端口>.service`）、配置路径（`/usr/local/etc/aurora/`）和 iptables 计数规则都与 0.18.9 一致，可以直接接管旧版部署的转发。提供从旧版 `pg_dump` 导入数据的命令。

## 构建与部署

见 [deploy/README.md](deploy/README.md)。

技术栈：Rust（axum、rusqlite、russh）+ React 19、TypeScript、Tailwind CSS v4。

## 许可证

MIT。`assets/remote/` 下的被控机脚本来自上游极光面板，版权归 Aurora-Admin-Panel 所有，同样以 MIT 许可证发布。详见 [LICENSE](LICENSE)。
