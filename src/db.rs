//! SQLite 数据层。单连接 + Mutex，所有访问通过 spawn_blocking 执行。
//! 面板规模（几十台服务器、几百个端口）下，单连接 + WAL 足够且内存占用最小。

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        restrict_permissions(path)?;
        let conn = Connection::open(path).with_context(|| format!("无法打开数据库 {}", path.display()))?;
        Self::init(conn)
    }

    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrate(&conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// 在阻塞线程池中执行数据库操作。
    pub async fn call<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Connection) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard)
        })
        .await
        .context("数据库任务异常退出")?
    }

    /// 同步执行（仅用于命令行子命令等非 async 场景）。
    pub fn call_sync<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Connection) -> Result<R>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

/// 覆盖导入前备份现有数据库（空库不备份），返回备份文件路径
pub fn backup_before_overwrite(c: &Connection, db_path: &Path) -> Result<Option<std::path::PathBuf>> {
    let users: i64 = c.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?;
    if users == 0 {
        return Ok(None);
    }
    let mut name = db_path.as_os_str().to_owned();
    name.push(format!(".before-import-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")));
    let dest = std::path::PathBuf::from(name);
    // 先以 600 建好空文件再写入（VACUUM INTO 允许目标是空文件）
    restrict_permissions(&dest)?;
    c.execute("VACUUM INTO ?1", [dest.to_string_lossy()]).context("备份现有数据库失败")?;
    Ok(Some(dest))
}

/// 数据库里有明文的 SSH 密码和私钥，只允许运行面板的用户读取。
/// 新库先以 600 建好空文件；SQLite 创建 -wal / -shm 时会沿用主文件的权限。
fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("无法打开数据库 {}", path.display()))?;
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            let p = Path::new(&p);
            if p.exists() {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("无法收紧 {} 的权限", p.display()))?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

const SCHEMA_V1: &str = r#"
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    first_name      TEXT,
    last_name       TEXT,
    hashed_password TEXT NOT NULL,
    is_active       INTEGER NOT NULL DEFAULT 1,
    is_ops          INTEGER NOT NULL DEFAULT 0,
    is_superuser    INTEGER NOT NULL DEFAULT 0,
    notes           TEXT,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE servers (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    address       TEXT NOT NULL,
    ssh_host      TEXT NOT NULL,
    ssh_port      INTEGER NOT NULL DEFAULT 22,
    ssh_user      TEXT NOT NULL DEFAULT 'root',
    ssh_password  TEXT,
    sudo_password TEXT,
    ssh_key       TEXT,
    config        TEXT NOT NULL DEFAULT '{}',
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE (ssh_host, ssh_port)
);

CREATE TABLE server_users (
    id        INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    download  INTEGER NOT NULL DEFAULT 0,
    upload    INTEGER NOT NULL DEFAULT 0,
    notes     TEXT,
    config    TEXT NOT NULL DEFAULT '{}',
    UNIQUE (server_id, user_id)
);

CREATE TABLE ports (
    id           INTEGER PRIMARY KEY,
    server_id    INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    num          INTEGER NOT NULL,
    external_num INTEGER,
    config       TEXT NOT NULL DEFAULT '{}',
    notes        TEXT,
    is_active    INTEGER NOT NULL DEFAULT 1,
    UNIQUE (server_id, num),
    UNIQUE (server_id, external_num)
);

CREATE TABLE port_users (
    id      INTEGER PRIMARY KEY,
    port_id INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    config  TEXT NOT NULL DEFAULT '{}',
    UNIQUE (port_id, user_id)
);

CREATE TABLE port_usage (
    port_id             INTEGER PRIMARY KEY REFERENCES ports(id) ON DELETE CASCADE,
    download            INTEGER NOT NULL DEFAULT 0,
    upload              INTEGER NOT NULL DEFAULT 0,
    download_accumulate INTEGER NOT NULL DEFAULT 0,
    upload_accumulate   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE forward_rules (
    id         INTEGER PRIMARY KEY,
    port_id    INTEGER NOT NULL UNIQUE REFERENCES ports(id) ON DELETE CASCADE,
    method     TEXT NOT NULL,
    config     TEXT NOT NULL DEFAULT '{}',
    status     TEXT NOT NULL DEFAULT 'pending',
    is_active  INTEGER NOT NULL DEFAULT 1,
    log        TEXT,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE server_metrics (
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    time        INTEGER NOT NULL,
    cpu         REAL NOT NULL,
    load1       REAL NOT NULL,
    load5       REAL NOT NULL,
    load15      REAL NOT NULL,
    mem_total   INTEGER NOT NULL,
    mem_used    INTEGER NOT NULL,
    swap_total  INTEGER NOT NULL,
    swap_used   INTEGER NOT NULL,
    disk_total  INTEGER NOT NULL,
    disk_used   INTEGER NOT NULL,
    net_rx_bps  REAL NOT NULL,
    net_tx_bps  REAL NOT NULL,
    uptime      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, time)
) WITHOUT ROWID;

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX idx_ports_server ON ports(server_id);
CREATE INDEX idx_port_users_user ON port_users(user_id);
CREATE INDEX idx_server_users_user ON server_users(user_id);
"#;

/// v2：落地（每个用户各自维护；group_name 只用于分类）
const SCHEMA_V2: &str = r#"
CREATE TABLE landings (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    group_name  TEXT NOT NULL DEFAULT '',
    address     TEXT NOT NULL,
    port        INTEGER NOT NULL,
    notes       TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX idx_landings_user ON landings(user_id);
"#;

/// v3：
/// - users.token_key：写进登录令牌，改密码就换一个，旧令牌随之失效；
///   用户 id 会被复用（删除 id 最大的用户后再新建），只认 id 的旧令牌会变成新用户
/// - remote_tasks：还没在被控机上完成的清理 / 限速，失败或面板重启后继续重试
/// - id_floor：已删除服务器用过的最大 id，保证新服务器不复用（队列、连接都以 id 为键）
const SCHEMA_V3: &str = r#"
ALTER TABLE users ADD COLUMN token_key TEXT NOT NULL DEFAULT '';
UPDATE users SET token_key = lower(hex(randomblob(16)));
CREATE TRIGGER users_token_key_insert AFTER INSERT ON users BEGIN
    UPDATE users SET token_key = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;
CREATE TRIGGER users_token_key_password AFTER UPDATE OF hashed_password ON users
WHEN NEW.hashed_password <> OLD.hashed_password BEGIN
    UPDATE users SET token_key = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;

CREATE TABLE remote_tasks (
    server_id  INTEGER NOT NULL,
    port_num   INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (server_id, port_num, kind)
) WITHOUT ROWID;

CREATE TABLE id_floor (
    name TEXT PRIMARY KEY,
    last INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER servers_deleted AFTER DELETE ON servers BEGIN
    INSERT INTO id_floor (name, last) VALUES ('servers', OLD.id)
        ON CONFLICT(name) DO UPDATE SET last = max(last, excluded.last);
    DELETE FROM remote_tasks WHERE server_id = OLD.id;
END;
"#;

fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version < 1 {
        conn.execute_batch(&format!("BEGIN; {SCHEMA_V1} PRAGMA user_version = 1; COMMIT;"))
            .context("初始化数据库结构失败")?;
    }
    if version < 2 {
        conn.execute_batch(&format!("BEGIN; {SCHEMA_V2} PRAGMA user_version = 2; COMMIT;"))
            .context("升级数据库结构（v2 落地）失败")?;
    }
    if version < 3 {
        conn.execute_batch(&format!("BEGIN; {SCHEMA_V3} PRAGMA user_version = 3; COMMIT;"))
            .context("升级数据库结构（v3）失败")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 模型
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    #[serde(skip)]
    pub hashed_password: String,
    pub is_active: bool,
    pub is_ops: bool,
    pub is_superuser: bool,
    pub notes: Option<String>,
    pub created_at: i64,
    /// 登录令牌的绑定值，见 SCHEMA_V3
    #[serde(skip)]
    pub token_key: String,
}

impl User {
    pub const COLS: &'static str =
        "id, email, first_name, last_name, hashed_password, is_active, is_ops, is_superuser, notes, created_at, token_key";

    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            email: r.get(1)?,
            first_name: r.get(2)?,
            last_name: r.get(3)?,
            hashed_password: r.get(4)?,
            is_active: r.get(5)?,
            is_ops: r.get(6)?,
            is_superuser: r.get(7)?,
            notes: r.get(8)?,
            created_at: r.get(9)?,
            token_key: r.get(10)?,
        })
    }

    /// 管理员：超级管理员或运维
    pub fn is_admin(&self) -> bool {
        self.is_superuser || self.is_ops
    }

    pub fn role(&self) -> &'static str {
        if self.is_superuser {
            "admin"
        } else if self.is_ops {
            "ops"
        } else {
            "user"
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Server {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub ssh_host: String,
    pub ssh_port: i64,
    pub ssh_user: String,
    #[serde(skip)]
    pub ssh_password: Option<String>,
    #[serde(skip)]
    pub sudo_password: Option<String>,
    #[serde(skip)]
    pub ssh_key: Option<String>,
    pub config: Value,
    pub is_active: bool,
    pub created_at: i64,
}

impl Server {
    pub const COLS: &'static str = "id, name, address, ssh_host, ssh_port, ssh_user, ssh_password, sudo_password, ssh_key, config, is_active, created_at";

    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            name: r.get(1)?,
            address: r.get(2)?,
            ssh_host: r.get(3)?,
            ssh_port: r.get(4)?,
            ssh_user: r.get(5)?,
            ssh_password: r.get(6)?,
            sudo_password: r.get(7)?,
            ssh_key: r.get(8)?,
            config: r.get(9)?,
            is_active: r.get(10)?,
            created_at: r.get(11)?,
        })
    }

    pub fn cfg_str(&self, key: &str) -> Option<&str> {
        self.config.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    }

    pub fn method_disabled(&self, method: &str) -> bool {
        self.config.get(format!("{method}_disabled")).and_then(|v| v.as_bool()).unwrap_or(false)
    }

    /// 初始化时是否关闭被控机自带的防火墙（firewalld / ufw），默认不动
    pub fn disable_firewall(&self) -> bool {
        self.config.get("disable_firewall").and_then(|v| v.as_bool()).unwrap_or(false)
    }

    pub fn arch(&self) -> Option<&str> {
        self.config.get("system").and_then(|s| s.get("architecture")).and_then(|v| v.as_str())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Port {
    pub id: i64,
    pub server_id: i64,
    pub num: i64,
    pub external_num: Option<i64>,
    pub config: Value,
    pub notes: Option<String>,
    pub is_active: bool,
}

impl Port {
    pub const COLS: &'static str = "id, server_id, num, external_num, config, notes, is_active";
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            server_id: r.get(1)?,
            num: r.get(2)?,
            external_num: r.get(3)?,
            config: r.get(4)?,
            notes: r.get(5)?,
            is_active: r.get(6)?,
        })
    }

    /// 对外展示的端口号（有外部端口时显示外部端口）
    pub fn display_num(&self) -> i64 {
        self.external_num.unwrap_or(self.num)
    }

    pub fn cfg_i64(&self, key: &str) -> Option<i64> {
        self.config.get(key).and_then(|v| v.as_i64())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PortUsage {
    pub port_id: i64,
    pub download: i64,
    pub upload: i64,
    pub download_accumulate: i64,
    pub upload_accumulate: i64,
}

impl PortUsage {
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            port_id: r.get(0)?,
            download: r.get(1)?,
            upload: r.get(2)?,
            download_accumulate: r.get(3)?,
            upload_accumulate: r.get(4)?,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: i64,
    pub port_id: i64,
    pub method: String,
    pub config: Value,
    pub status: String,
    pub is_active: bool,
    #[serde(skip)]
    pub log: Option<String>,
    pub updated_at: i64,
}

impl Rule {
    pub const COLS: &'static str = "id, port_id, method, config, status, is_active, log, updated_at";
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            port_id: r.get(1)?,
            method: r.get(2)?,
            config: r.get(3)?,
            status: r.get(4)?,
            is_active: r.get(5)?,
            log: r.get(6)?,
            updated_at: r.get(7)?,
        })
    }

    pub fn cfg_str(&self, key: &str) -> Option<String> {
        match self.config.get(key) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    }

    pub fn cfg_i64(&self, key: &str) -> Option<i64> {
        match self.config.get(key) {
            Some(Value::Number(n)) => n.as_i64(),
            Some(Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 常用查询
// ---------------------------------------------------------------------------

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn get_user(c: &Connection, id: i64) -> Result<Option<User>> {
    Ok(c.query_row(&format!("SELECT {} FROM users WHERE id = ?1", User::COLS), [id], User::from_row)
        .optional()?)
}

pub fn get_user_by_email(c: &Connection, email: &str) -> Result<Option<User>> {
    Ok(c.query_row(
        &format!("SELECT {} FROM users WHERE lower(email) = lower(?1)", User::COLS),
        [email.trim()],
        User::from_row,
    )
    .optional()?)
}

/// 邮箱是否已被别人占用。登录按不区分大小写匹配，所以这里也必须不区分，
/// 否则把自己的邮箱改成别人的大小写变体就能让对方登录不上
pub fn email_taken(c: &Connection, email: &str, except_id: Option<i64>) -> Result<bool> {
    let n: i64 = c.query_row(
        "SELECT count(*) FROM users WHERE lower(email) = lower(?1) AND id IS NOT ?2",
        params![email.trim(), except_id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// 新服务器使用的 id（不复用已删除的）
pub fn next_server_id(c: &Connection) -> Result<i64> {
    Ok(c.query_row(
        "SELECT max(coalesce((SELECT max(id) FROM servers), 0), coalesce((SELECT last FROM id_floor WHERE name = 'servers'), 0)) + 1",
        [],
        |r| r.get(0),
    )?)
}

// ---- 被控机待办：数据库里已经生效、但还没在被控机上执行成功的操作 ----

/// 停止端口上的转发并清理规则
pub const TASK_CLEAN: &str = "clean";
/// 让 tc 限速与端口配置一致（端口已删除则取消限速）
pub const TASK_TC: &str = "tc";

pub fn add_remote_task(c: &Connection, server_id: i64, port_num: i64, kind: &str) -> Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO remote_tasks (server_id, port_num, kind) VALUES (?1, ?2, ?3)",
        params![server_id, port_num, kind],
    )?;
    Ok(())
}

pub fn finish_remote_task(c: &Connection, server_id: i64, port_num: i64, kind: &str) -> Result<()> {
    c.execute(
        "DELETE FROM remote_tasks WHERE server_id = ?1 AND port_num = ?2 AND kind = ?3",
        params![server_id, port_num, kind],
    )?;
    Ok(())
}

pub fn list_remote_tasks(c: &Connection, server_id: i64) -> Result<Vec<(i64, String)>> {
    let mut st = c.prepare("SELECT port_num, kind FROM remote_tasks WHERE server_id = ?1 ORDER BY created_at, port_num")?;
    Ok(st.query_map([server_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?)
}

pub fn get_server(c: &Connection, id: i64) -> Result<Option<Server>> {
    Ok(c.query_row(&format!("SELECT {} FROM servers WHERE id = ?1", Server::COLS), [id], Server::from_row)
        .optional()?)
}

pub fn list_servers(c: &Connection, only_active: bool) -> Result<Vec<Server>> {
    let sql = format!(
        "SELECT {} FROM servers {} ORDER BY name COLLATE NOCASE",
        Server::COLS,
        if only_active { "WHERE is_active = 1" } else { "" }
    );
    let mut st = c.prepare(&sql)?;
    let rows = st.query_map([], Server::from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn update_server_config(c: &Connection, id: i64, config: &Value) -> Result<()> {
    c.execute("UPDATE servers SET config = ?1 WHERE id = ?2", params![config, id])?;
    Ok(())
}

/// 对服务器 config JSON 做局部修改（读-改-写，在同一把连接锁内完成，避免并发覆盖）。
pub fn patch_server_config(c: &Connection, id: i64, f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Result<()> {
    let Some(server) = get_server(c, id)? else { return Ok(()) };
    let mut cfg = match server.config {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    f(&mut cfg);
    update_server_config(c, id, &Value::Object(cfg))
}

pub fn get_port(c: &Connection, id: i64) -> Result<Option<Port>> {
    Ok(c.query_row(&format!("SELECT {} FROM ports WHERE id = ?1", Port::COLS), [id], Port::from_row)
        .optional()?)
}

pub fn get_port_in_server(c: &Connection, server_id: i64, port_id: i64) -> Result<Option<Port>> {
    Ok(c.query_row(
        &format!("SELECT {} FROM ports WHERE id = ?1 AND server_id = ?2", Port::COLS),
        [port_id, server_id],
        Port::from_row,
    )
    .optional()?)
}

pub fn get_port_by_num(c: &Connection, server_id: i64, num: i64) -> Result<Option<Port>> {
    Ok(c.query_row(
        &format!("SELECT {} FROM ports WHERE server_id = ?1 AND num = ?2", Port::COLS),
        [server_id, num],
        Port::from_row,
    )
    .optional()?)
}

pub fn list_ports(c: &Connection, server_id: i64) -> Result<Vec<Port>> {
    let mut st = c.prepare(&format!("SELECT {} FROM ports WHERE server_id = ?1 ORDER BY num", Port::COLS))?;
    let rows = st.query_map([server_id], Port::from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn update_port_config(c: &Connection, port_id: i64, config: &Value) -> Result<()> {
    c.execute("UPDATE ports SET config = ?1 WHERE id = ?2", params![config, port_id])?;
    Ok(())
}

pub fn get_usage(c: &Connection, port_id: i64) -> Result<PortUsage> {
    Ok(c.query_row(
        "SELECT port_id, download, upload, download_accumulate, upload_accumulate FROM port_usage WHERE port_id = ?1",
        [port_id],
        PortUsage::from_row,
    )
    .optional()?
    .unwrap_or(PortUsage { port_id, ..Default::default() }))
}

pub fn save_usage(c: &Connection, u: &PortUsage) -> Result<()> {
    c.execute(
        "INSERT INTO port_usage (port_id, download, upload, download_accumulate, upload_accumulate)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(port_id) DO UPDATE SET download = excluded.download, upload = excluded.upload,
           download_accumulate = excluded.download_accumulate, upload_accumulate = excluded.upload_accumulate",
        params![u.port_id, u.download, u.upload, u.download_accumulate, u.upload_accumulate],
    )?;
    Ok(())
}

/// 清零用量。不去动被控机上的计数器，而是把它们当前的读数记成负的基线：
/// 用量 = 计数器 + accumulate，所以 SSH 断开时清零同样有效，IPv4 / IPv6 也不会漏
pub fn zero_usage(c: &Connection, port_id: i64) -> Result<()> {
    let u = get_usage(c, port_id)?;
    save_usage(
        c,
        &PortUsage {
            port_id,
            download: 0,
            upload: 0,
            download_accumulate: u.download_accumulate - u.download,
            upload_accumulate: u.upload_accumulate - u.upload,
        },
    )
}

/// 被控机上该端口的计数器已经从 0 开始（规则刚重建或删除）：以当前用量为新基线
pub fn rebase_usage(c: &Connection, server_id: i64, port_num: i64) -> Result<()> {
    c.execute(
        "UPDATE port_usage SET download_accumulate = download, upload_accumulate = upload
         WHERE port_id = (SELECT id FROM ports WHERE server_id = ?1 AND num = ?2)",
        [server_id, port_num],
    )?;
    Ok(())
}

pub fn get_rule_by_port(c: &Connection, port_id: i64) -> Result<Option<Rule>> {
    Ok(c.query_row(&format!("SELECT {} FROM forward_rules WHERE port_id = ?1", Rule::COLS), [port_id], Rule::from_row)
        .optional()?)
}

pub fn list_rules_for_server(c: &Connection, server_id: i64) -> Result<Vec<(Port, Rule)>> {
    let sql = format!(
        "SELECT {}, {} FROM forward_rules r JOIN ports p ON p.id = r.port_id WHERE p.server_id = ?1 ORDER BY p.num",
        prefixed("p", Port::COLS),
        prefixed("r", Rule::COLS)
    );
    let mut st = c.prepare(&sql)?;
    let rows = st
        .query_map([server_id], |r| {
            let port = Port::from_row(r)?;
            let rule = Rule {
                id: r.get(7)?,
                port_id: r.get(8)?,
                method: r.get(9)?,
                config: r.get(10)?,
                status: r.get(11)?,
                is_active: r.get(12)?,
                log: r.get(13)?,
                updated_at: r.get(14)?,
            };
            Ok((port, rule))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn list_all_rules(c: &Connection) -> Result<Vec<(Port, Rule)>> {
    let mut out = Vec::new();
    for s in list_servers(c, true)? {
        out.extend(list_rules_for_server(c, s.id)?);
    }
    Ok(out)
}

pub fn set_rule_status(c: &Connection, port_id: i64, status: &str) -> Result<()> {
    c.execute(
        "UPDATE forward_rules SET status = ?1, updated_at = ?2 WHERE port_id = ?3",
        params![status, now(), port_id],
    )?;
    Ok(())
}

pub fn update_rule_config(c: &Connection, port_id: i64, config: &Value) -> Result<()> {
    c.execute("UPDATE forward_rules SET config = ?1 WHERE port_id = ?2", params![config, port_id])?;
    Ok(())
}

pub fn delete_rule(c: &Connection, port_id: i64) -> Result<()> {
    c.execute("DELETE FROM forward_rules WHERE port_id = ?1", [port_id])?;
    Ok(())
}

/// 超级管理员：全部；运维：被分配服务器上的所有端口；普通用户：分配给自己的端口
pub fn user_can_access_port(c: &Connection, user: &User, port_id: i64) -> Result<bool> {
    if user.is_superuser {
        return Ok(true);
    }
    if user.is_ops {
        let n: i64 = c.query_row(
            "SELECT count(*) FROM ports p JOIN server_users su ON su.server_id = p.server_id WHERE p.id = ?1 AND su.user_id = ?2",
            [port_id, user.id],
            |r| r.get(0),
        )?;
        return Ok(n > 0);
    }
    let n: i64 = c.query_row(
        "SELECT count(*) FROM port_users WHERE port_id = ?1 AND user_id = ?2",
        [port_id, user.id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// 只有超级管理员能访问全部服务器；运维和普通用户都必须被分配到该服务器
pub fn user_can_access_server(c: &Connection, user: &User, server_id: i64) -> Result<bool> {
    if user.is_superuser {
        return Ok(true);
    }
    let n: i64 = c.query_row(
        "SELECT count(*) FROM server_users WHERE server_id = ?1 AND user_id = ?2",
        [server_id, user.id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

pub fn get_setting(c: &Connection, key: &str) -> Result<Option<Value>> {
    let v: Option<String> = c
        .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
        .optional()?;
    Ok(v.and_then(|s| serde_json::from_str(&s).ok()))
}

pub fn set_setting(c: &Connection, key: &str, value: &Value) -> Result<()> {
    c.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value.to_string()],
    )?;
    Ok(())
}

pub fn settings_bool(c: &Connection, key: &str, default: bool) -> bool {
    get_setting(c, key).ok().flatten().and_then(|v| v.as_bool()).unwrap_or(default)
}

fn prefixed(alias: &str, cols: &str) -> String {
    cols.split(',').map(|c| format!("{alias}.{}", c.trim())).collect::<Vec<_>>().join(", ")
}

/// JSON 对象取值辅助
pub fn obj(v: &Value) -> serde_json::Map<String, Value> {
    match v {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    }
}

#[allow(dead_code)]
pub fn empty_obj() -> Value {
    json!({})
}

// ---------------------------------------------------------------------------
// 落地
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Landing {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub group: String,
    pub address: String,
    pub port: i64,
    pub notes: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Landing {
    const COLS: &'static str = "id, user_id, name, group_name, address, port, notes, created_at, updated_at";

    fn from_row(r: &rusqlite::Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            user_id: r.get(1)?,
            name: r.get(2)?,
            group: r.get(3)?,
            address: r.get(4)?,
            port: r.get(5)?,
            notes: r.get(6)?,
            created_at: r.get(7)?,
            updated_at: r.get(8)?,
        })
    }
}

pub fn list_landings(c: &Connection, user_id: i64) -> Result<Vec<Landing>> {
    let mut st = c.prepare(&format!(
        "SELECT {} FROM landings WHERE user_id = ?1 ORDER BY group_name, name COLLATE NOCASE, id",
        Landing::COLS
    ))?;
    Ok(st.query_map([user_id], Landing::from_row)?.collect::<rusqlite::Result<_>>()?)
}

pub fn get_landing(c: &Connection, id: i64) -> Result<Option<Landing>> {
    Ok(c.query_row(&format!("SELECT {} FROM landings WHERE id = ?1", Landing::COLS), [id], Landing::from_row)
        .optional()?)
}

/// 引用某个落地的规则：(server_id, port_id, port_num, server_name)
pub fn landing_usages(c: &Connection, landing_id: i64) -> Result<Vec<(i64, i64, i64, String)>> {
    let mut st = c.prepare(
        "SELECT p.server_id, p.id, coalesce(p.external_num, p.num), s.name
         FROM forward_rules r JOIN ports p ON p.id = r.port_id JOIN servers s ON s.id = p.server_id
         WHERE json_extract(r.config, '$.landing_id') = ?1 ORDER BY s.name, p.num",
    )?;
    Ok(st
        .query_map([landing_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

/// 落地被删除时：规则保留最后的地址，只解除引用
pub fn detach_landing(c: &Connection, landing_id: i64) -> Result<usize> {
    Ok(c.execute(
        "UPDATE forward_rules SET config = json_remove(config, '$.landing_id') WHERE json_extract(config, '$.landing_id') = ?1",
        [landing_id],
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 从 v2 升级：已有用户、规则都保留，并各自得到不同的令牌密钥
    #[test]
    fn upgrades_v2_database() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&format!("{SCHEMA_V1} {SCHEMA_V2} PRAGMA user_version = 2;")).unwrap();
        c.execute_batch("INSERT INTO users (email, hashed_password) VALUES ('a@x', 'h'), ('b@x', 'h');").unwrap();
        migrate(&c).unwrap();
        migrate(&c).unwrap();
        let (a, b) = (get_user(&c, 1).unwrap().unwrap(), get_user(&c, 2).unwrap().unwrap());
        assert_eq!(a.token_key.len(), 32);
        assert_ne!(a.token_key, b.token_key);
    }

    #[test]
    fn token_key_rotation_and_email() {
        let db = Db::open_in_memory().unwrap();
        db.call_sync(|c| {
            c.execute("INSERT INTO users (email, hashed_password) VALUES ('A@x.com', 'h1')", [])?;
            let k1 = get_user(c, 1)?.unwrap().token_key;
            c.execute("UPDATE users SET notes = 'n' WHERE id = 1", [])?;
            assert_eq!(get_user(c, 1)?.unwrap().token_key, k1);
            c.execute("UPDATE users SET hashed_password = 'h2' WHERE id = 1", [])?;
            let k2 = get_user(c, 1)?.unwrap().token_key;
            assert_ne!(k1, k2);
            // 删除后 id 被新用户复用，但旧令牌的密钥对不上
            c.execute("DELETE FROM users WHERE id = 1", [])?;
            c.execute("INSERT INTO users (email, hashed_password) VALUES ('b@x.com', 'h2')", [])?;
            let reused = get_user(c, 1)?.unwrap();
            assert!(!reused.token_key.is_empty() && reused.token_key != k2);

            assert!(email_taken(c, " B@X.com ", None)?);
            assert!(!email_taken(c, "B@x.com", Some(1))?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn server_ids_are_not_reused() {
        let db = Db::open_in_memory().unwrap();
        db.call_sync(|c| {
            let add = |c: &Connection| -> Result<i64> {
                let id = next_server_id(c)?;
                c.execute("INSERT INTO servers (id, name, address, ssh_host) VALUES (?1, 's' || ?1, 'a', 'h' || ?1)", [id])?;
                Ok(id)
            };
            assert_eq!((add(c)?, add(c)?), (1, 2));
            add_remote_task(c, 2, 80, TASK_CLEAN)?;
            add_remote_task(c, 2, 80, TASK_CLEAN)?;
            assert_eq!(list_remote_tasks(c, 2)?.len(), 1);
            c.execute("DELETE FROM servers WHERE id = 2", [])?;
            assert!(list_remote_tasks(c, 2)?.is_empty());
            assert_eq!(add(c)?, 3);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn backup_contains_data() {
        let dir = std::env::temp_dir().join(format!("aurora-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aurora.db");
        {
            let db = Db::open(&path).unwrap();
            db.call_sync(|c| {
                assert!(backup_before_overwrite(c, &path)?.is_none());
                c.execute("INSERT INTO users (email, hashed_password) VALUES ('a@x', 'h')", [])?;
                let bak = backup_before_overwrite(c, &path)?.unwrap();
                let n: i64 = Connection::open(&bak)?.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?;
                assert_eq!(n, 1);
                Ok(())
            })
            .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
