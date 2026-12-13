//! 从旧版（0.18.x，PostgreSQL）导入数据。
//!
//! 输入为旧面板的 pg_dump 纯文本备份（README 中的备份命令即可生成）：
//!   docker-compose exec -T postgres pg_dump -d aurora -U aurora -c > data.sql
//! 解析其中的 `COPY ... FROM stdin;` 数据块，保留原有 id，写入新的 SQLite 数据库。

use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, params};
use serde_json::Value;

/// 一张表的数据：列名 + 行
#[derive(Debug, Default)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

impl Table {
    fn idx(&self, col: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == col)
    }
}

pub struct Row<'a> {
    t: &'a Table,
    r: &'a [Option<String>],
}

impl Row<'_> {
    fn s(&self, col: &str) -> Option<String> {
        self.t.idx(col).and_then(|i| self.r.get(i).cloned().flatten())
    }
    fn i(&self, col: &str) -> Option<i64> {
        self.s(col).and_then(|v| v.trim().parse().ok())
    }
    fn b(&self, col: &str, default: bool) -> bool {
        match self.s(col).as_deref() {
            Some("t") | Some("true") | Some("1") => true,
            Some("f") | Some("false") | Some("0") => false,
            _ => default,
        }
    }
    fn json(&self, col: &str) -> Value {
        self.s(col).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_else(|| Value::Object(Default::default()))
    }
}

/// 解析 pg_dump 输出中的所有 COPY 块。数据块没有正常结束或列数不对说明文件不完整，直接报错
pub fn parse_dump(text: &str) -> Result<HashMap<String, Table>> {
    let mut tables = HashMap::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("COPY ") else { continue };
        let Some((name_part, cols_part)) = rest.split_once(" (") else { continue };
        let name = name_part.rsplit('.').next().unwrap_or(name_part).trim_matches('"').to_string();
        let cols_str = cols_part.split(") FROM stdin").next().unwrap_or("");
        let columns: Vec<String> = cols_str.split(',').map(|c| c.trim().trim_matches('"').to_string()).collect();
        let mut table = Table { columns, rows: vec![] };
        let mut ended = false;
        for data in lines.by_ref() {
            if data == "\\." {
                ended = true;
                break;
            }
            let row: Vec<_> = data.split('\t').map(decode_copy_field).collect();
            if row.len() != table.columns.len() {
                bail!("备份文件已损坏：{name} 表第 {} 行有 {} 列，应为 {} 列", table.rows.len() + 1, row.len(), table.columns.len());
            }
            table.rows.push(row);
        }
        if !ended {
            bail!("备份文件不完整：{name} 表的数据没有正常结束，请重新导出");
        }
        tables.insert(name, table);
    }
    Ok(tables)
}

/// 旧版备份里必须有的表（没有数据的表也会导出空的 COPY 块）
const REQUIRED_TABLES: [&str; 7] = ["user", "server", "server_user", "port", "port_user", "port_usage", "port_forward_rule"];

/// COPY 文本格式字段解码
fn decode_copy_field(f: &str) -> Option<String> {
    if f == "\\N" {
        return None;
    }
    if !f.contains('\\') {
        return Some(f.to_string());
    }
    let mut out: Vec<u8> = Vec::with_capacity(f.len());
    let b = f.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let c = b[i + 1];
            i += 2;
            match c {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'b' => out.push(8),
                b'f' => out.push(12),
                b'v' => out.push(11),
                b'x' => {
                    let mut v = 0u8;
                    let mut n = 0;
                    while n < 2 && i < b.len() && b[i].is_ascii_hexdigit() {
                        v = v * 16 + (b[i] as char).to_digit(16).unwrap_or(0) as u8;
                        i += 1;
                        n += 1;
                    }
                    out.push(v);
                }
                b'0'..=b'7' => {
                    let mut v = (c - b'0') as u32;
                    let mut n = 1;
                    while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                        v = v * 8 + (b[i] - b'0') as u32;
                        i += 1;
                        n += 1;
                    }
                    out.push(v as u8);
                }
                other => out.push(other),
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// 旧版在保存 SSH/sudo 密码前做过转义（为了写入 Ansible 配置），这里还原
fn unescape_old_password(p: Option<String>) -> Option<String> {
    p.map(|s| {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && matches!(chars.peek(), Some('\\') | Some('"')) {
                out.push(chars.next().expect("peeked"));
            } else {
                out.push(c);
            }
        }
        out
    })
    .filter(|s| !s.is_empty())
}

fn rule_status(old: Option<String>) -> &'static str {
    match old.as_deref() {
        Some("successful") | Some("running") => "active",
        Some("failed") | Some("error") => "failed",
        _ => "pending",
    }
}

#[derive(Debug, Default)]
pub struct ImportStats {
    pub users: usize,
    pub servers: usize,
    pub server_users: usize,
    pub ports: usize,
    pub port_users: usize,
    pub usages: usize,
    pub rules: usize,
    /// 已移除的端口功能（brook / caddy / ehco 等）对应的规则，导入时跳过
    pub skipped_rules: usize,
}

pub fn import(c: &mut Connection, text: &str, force: bool) -> Result<ImportStats> {
    // 先完整检查备份，再动现有数据
    let tables = parse_dump(text)?;
    let Some(users) = tables.get("user") else {
        bail!("备份文件中没有找到 user 表，请确认是旧版极光面板的 pg_dump 输出（纯文本格式）");
    };
    let missing: Vec<&str> = REQUIRED_TABLES.into_iter().filter(|t| !tables.contains_key(*t)).collect();
    if !missing.is_empty() {
        bail!("备份文件不完整，缺少这些表：{}。请重新导出整个数据库", missing.join("、"));
    }
    if users.rows.is_empty() {
        bail!("备份文件里没有任何用户，拒绝导入");
    }
    let existing: i64 = c.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?;
    if existing > 0 && !force {
        bail!("当前数据库已有 {existing} 个用户。如需覆盖导入，请加 --force（会清空现有数据）");
    }
    let empty = Table::default();
    let get = |n: &str| tables.get(n).unwrap_or(&empty);
    let rows = |t: &'static str| -> Vec<Row<'_>> {
        let tb = get(t);
        tb.rows.iter().map(|r| Row { t: tb, r }).collect()
    };

    let tx = c.transaction()?;
    if force {
        tx.execute_batch(
            "DELETE FROM forward_rules; DELETE FROM port_usage; DELETE FROM port_users; DELETE FROM ports;
             DELETE FROM server_users; DELETE FROM server_metrics; DELETE FROM servers; DELETE FROM users;",
        )?;
    }
    let mut st = ImportStats::default();

    for r in users.rows.iter().map(|r| Row { t: users, r }) {
        tx.execute(
            "INSERT INTO users (id, email, first_name, last_name, hashed_password, is_active, is_ops, is_superuser, notes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                r.i("id"),
                r.s("email").context("用户缺少 email")?,
                r.s("first_name"),
                r.s("last_name"),
                r.s("hashed_password").unwrap_or_default(),
                r.b("is_active", true),
                r.b("is_ops", false),
                r.b("is_superuser", false),
                r.s("notes"),
            ],
        )?;
        st.users += 1;
    }

    for r in rows("server") {
        let address = r.s("address").unwrap_or_default();
        // 0.18.x 使用 ansible_* 字段；更新的版本使用 host/port/user
        let host = r.s("ansible_host").or_else(|| r.s("host")).filter(|h| !h.is_empty()).unwrap_or_else(|| address.clone());
        let port = r.i("ansible_port").or_else(|| r.i("port")).unwrap_or(22);
        let user = r.s("ansible_user").or_else(|| r.s("user")).filter(|u| !u.is_empty()).unwrap_or_else(|| "root".into());
        let mut config = r.json("config");
        if let Value::Object(m) = &mut config {
            m.remove("init"); // 触发新版脚本同步
            m.remove("services");
        }
        tx.execute(
            "INSERT INTO servers (id, name, address, ssh_host, ssh_port, ssh_user, ssh_password, sudo_password, config, is_active)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                r.i("id"),
                r.s("name").unwrap_or_else(|| address.clone()),
                address,
                host,
                port,
                user,
                unescape_old_password(r.s("ssh_password")),
                unescape_old_password(r.s("sudo_password")),
                config,
                r.b("is_active", true),
            ],
        )?;
        st.servers += 1;
    }

    for r in rows("server_user") {
        tx.execute(
            "INSERT OR IGNORE INTO server_users (id, server_id, user_id, download, upload, notes, config) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![r.i("id"), r.i("server_id"), r.i("user_id"), r.i("download").unwrap_or(0), r.i("upload").unwrap_or(0), r.s("notes"), r.json("config")],
        )?;
        st.server_users += 1;
    }

    // 没有所属服务器的端口不导入，引用它们的数据也一并跳过
    let mut port_ids = std::collections::HashSet::new();
    for r in rows("port") {
        if r.i("server_id").is_none() {
            continue;
        }
        tx.execute(
            "INSERT INTO ports (id, server_id, num, external_num, config, notes, is_active) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![r.i("id"), r.i("server_id"), r.i("num"), r.i("external_num"), r.json("config"), r.s("notes"), r.b("is_active", true)],
        )?;
        port_ids.extend(r.i("id"));
        st.ports += 1;
    }
    let known = |r: &Row| r.i("port_id").is_some_and(|id| port_ids.contains(&id));

    for r in rows("port_user").into_iter().filter(known) {
        tx.execute(
            "INSERT OR IGNORE INTO port_users (id, port_id, user_id, config) VALUES (?1, ?2, ?3, ?4)",
            params![r.i("id"), r.i("port_id"), r.i("user_id"), r.json("config")],
        )?;
        st.port_users += 1;
    }

    for r in rows("port_usage").into_iter().filter(known) {
        tx.execute(
            "INSERT OR REPLACE INTO port_usage (port_id, download, upload, download_accumulate, upload_accumulate) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                r.i("port_id"),
                r.i("download").unwrap_or(0),
                r.i("upload").unwrap_or(0),
                r.i("download_accumulate").unwrap_or(0),
                r.i("upload_accumulate").unwrap_or(0)
            ],
        )?;
        st.usages += 1;
    }

    for r in rows("port_forward_rule").into_iter().filter(known) {
        // SQLAlchemy 的 Enum 列保存的是枚举名（如 IPTABLES / TINY_PORT_MAPPER）
        let method = r.s("method").unwrap_or_default().to_lowercase();
        if !crate::validate::METHODS.contains(&method.as_str()) {
            st.skipped_rules += 1;
            continue;
        }
        let mut config = r.json("config");
        if let Value::Object(m) = &mut config {
            m.remove("runner");
        }
        tx.execute(
            "INSERT OR IGNORE INTO forward_rules (id, port_id, method, config, status, is_active) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![r.i("id"), r.i("port_id"), method, config, rule_status(r.s("status")), r.b("is_active", true)],
        )?;
        st.rules += 1;
    }

    tx.commit()?;
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = "--
-- PostgreSQL database dump
--
COPY public.\"user\" (id, email, first_name, last_name, hashed_password, is_active, is_ops, is_superuser, notes) FROM stdin;
1\tadmin@example.com\t\\N\t\\N\t$2b$12$abc\tt\tf\tt\t\\N
2\tu@example.com\t\\N\t\\N\t$2b$12$def\tt\tf\tf\tline1\\nline2
\\.

COPY public.server (id, name, address, ansible_name, ansible_host, ansible_port, ansible_user, config, ssh_password, sudo_password, is_active) FROM stdin;
3\thk\t1.2.3.4\thk\t1.2.3.4\t22\troot\t{\"system\": {\"architecture\": \"x86_64\"}, \"init\": \"x\", \"gost\": \"gost 2.11.2\"}\tpa\\\\\\\\ss\\\\\"w\t\\N\tt
\\.

COPY public.port (id, external_num, num, server_id, config, notes, is_active) FROM stdin;
5\t\\N\t8080\t3\t{}\t\\N\tt
\\.

COPY public.server_user (id, server_id, user_id, download, upload, notes, config) FROM stdin;
1\t3\t2\t0\t0\t\\N\t{}
\\.

COPY public.port_user (id, port_id, user_id, config) FROM stdin;
\\.

COPY public.port_usage (id, port_id, download, upload, download_accumulate, upload_accumulate, download_checkpoint, upload_checkpoint) FROM stdin;
1\t5\t100\t200\t10\t20\t0\t0
\\.

COPY public.port_forward_rule (id, port_id, config, method, status, is_active) FROM stdin;
9\t5\t{\"remote_address\": \"a.com\", \"remote_port\": 80, \"runner\": \"x\"}\tIPTABLES\tsuccessful\tt
\\.
";

    #[test]
    fn imports_old_dump() {
        let db = crate::db::Db::open_in_memory().unwrap();
        let stats = db.call_sync(|c| import(c, DUMP, false)).unwrap();
        assert_eq!((stats.users, stats.servers, stats.ports, stats.rules), (2, 1, 1, 1));
        db.call_sync(|c| {
            let u = crate::db::get_user(c, 2)?.unwrap();
            assert_eq!(u.notes.as_deref(), Some("line1\nline2"));
            assert!(crate::db::get_user(c, 1)?.unwrap().is_superuser);
            let s = crate::db::get_server(c, 3)?.unwrap();
            // 旧版存储为 pa\\\\ss\\"w（COPY 再转义一层），还原后为 pa\\ss"w
            assert_eq!(s.ssh_password.as_deref(), Some("pa\\ss\"w"));
            assert!(s.config.get("init").is_none());
            assert_eq!(s.cfg_str("gost"), Some("gost 2.11.2"));
            let r = crate::db::get_rule_by_port(c, 5)?.unwrap();
            assert_eq!((r.method.as_str(), r.status.as_str()), ("iptables", "active"));
            assert!(r.config.get("runner").is_none());
            let usage = crate::db::get_usage(c, 5)?;
            assert_eq!((usage.download, usage.upload_accumulate), (100, 20));
            Ok(())
        })
        .unwrap();
        // 已有数据时不加 --force 应拒绝
        assert!(db.call_sync(|c| import(c, DUMP, false)).is_err());
        assert!(db.call_sync(|c| import(c, DUMP, true)).is_ok());
        // 残缺的备份即使加了 --force 也不能动现有数据
        let truncated = &DUMP[..DUMP.find("IPTABLES").unwrap()];
        let no_rules = &DUMP[..DUMP.find("COPY public.port_forward_rule").unwrap()];
        let bad_columns = DUMP.replace("8080\t3\t", "8080\t");
        for bad in [truncated, no_rules, bad_columns.as_str()] {
            assert!(db.call_sync(|c| import(c, bad, true)).is_err());
            assert_eq!(db.call_sync(|c| Ok(crate::db::list_servers(c, false)?.len())).unwrap(), 1);
        }
    }
}
