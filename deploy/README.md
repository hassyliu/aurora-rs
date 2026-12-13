# 极光面板（Rust 版）部署

单个静态二进制（Linux x86_64，内含前端），数据存放在一个目录里（SQLite）。不需要 Docker、Postgres、Redis。

## 构建

只发布 Linux x86_64（静态 musl）。前端必须先构建，产物 `web/dist` 会被嵌入二进制：

```bash
cd web && npm ci && npm run build && cd ..
source ../.toolchain/env.sh          # 便携工具链（rustup + zig + cargo-zigbuild）
cargo zigbuild --release --target x86_64-unknown-linux-musl
# 产物：target/x86_64-unknown-linux-musl/release/aurora
```

## 安装

```bash
mkdir -p /opt/aurora/data
install -m 755 aurora /opt/aurora/aurora
/opt/aurora/aurora --data-dir /opt/aurora/data create-admin --email you@example.com --password '至少8位的密码'
install -m 644 aurora-panel.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now aurora-panel
```

默认只监听 `127.0.0.1:18000`，通过 nginx / Caddy 反代对外。nginx 反代需要关闭缓冲，否则实时刷新会延迟：

```nginx
location / {
    proxy_pass http://127.0.0.1:18000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off;
    proxy_read_timeout 1h;
}
```

登录失败按来源地址限速（10 分钟内 20 次）。面板在反代后面时取 `X-Forwarded-For` 的最后一个地址，所以反代必须像上面那样设置这个请求头，否则所有人会共用反代自己的地址。

## 从 1.1.0 及更早版本升级到 1.2.0

- 升级前先备份数据目录（`/opt/aurora/data`）。数据库结构会自动升级，升级后不能再用旧版本打开
- 所有用户需要重新登录一次
- 面板启动后会自动把新脚本同步到所有被控机。被旧脚本误删的流量统计规则会在下一次流量统计时（默认 10 分钟内）自动补上
- 面板不再关闭被控机的 firewalld / ufw。旧版已经关掉的不会自动打开
- 停用端口会真正停止转发。升级前就已停用、但仍在运行的转发，要重新启用再停用一次（或重新部署）才会停
- 升级前已被到期 / 超额动作改掉的限速，原来的值没有保存，需要手动改回

## 常用参数（启动参数或环境变量）

| 参数 | 环境变量 | 默认 |
|---|---|---|
| `--data-dir` | `AURORA_DATA_DIR` | `./data` |
| `--listen` | `AURORA_LISTEN` | `0.0.0.0:8000` |
| `--traffic-interval` | `AURORA_TRAFFIC_INTERVAL` | 600 秒 |
| `--ddns-interval` | `AURORA_DDNS_INTERVAL` | 120 秒 |
| `--metrics-interval` | `AURORA_METRICS_INTERVAL` | 60 秒 |
| `--metrics-retention-days` | `AURORA_METRICS_RETENTION_DAYS` | 7 天 |
| `--ssh-key` | `AURORA_SSH_KEY` | 依次尝试 `data/ssh_key`、`~/.ssh/id_ed25519`、`~/.ssh/id_rsa` |
| `--dns-server` | `AURORA_DNS_SERVER` | 不设置（DoH + 系统解析） |

日志级别：`AURORA_LOG=debug`。查看日志：`journalctl -u aurora-panel -f`。

## 其他命令

```bash
aurora --data-dir /opt/aurora/data reset-password --email you@example.com --password '新密码'
aurora --data-dir /opt/aurora/data import dump.sql [--force]   # 从旧版 pg_dump 导入；--force 会清空现有数据，清空前自动备份到数据目录
```

## 从旧版（docker-compose）迁移

1. `docker exec aurora-postgres-1 pg_dump -U aurora aurora > dump.sql`
2. **先停止旧面板**（两个面板同时管理同一批服务器会互相覆盖）
3. `aurora --data-dir /opt/aurora/data import dump.sql`
4. 旧版为单台服务器上传的私钥在容器 `/app/ansible/priv_data_dirs/<服务器ID>/env/ssh_key`，导入后在新面板该服务器的「设置」里重新填写私钥
5. 启动新面板，所有用户用原来的密码登录

被控机上的服务名（`aurora@<端口>.service`）、配置路径（`/usr/local/etc/aurora/`）、iptables 计数规则与旧版一致，新面板会直接接管，不需要重新部署。
