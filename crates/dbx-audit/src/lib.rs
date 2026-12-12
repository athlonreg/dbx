//! DBX Web 审计核心。
//!
//! 职责单一：接收结构化审计事件，异步落盘为 JSON Lines。
//!
//! # 设计要点
//!
//! - **不阻塞业务**：事件经有界 channel 投递，后台任务批量刷盘；channel 满时丢弃并计数，
//!   绝不 `await` 在请求路径上。
//! - **不落明文凭据**：`actor` 与 `target` 字段允许出现标识，但密码/token 只能以
//!   [`fingerprint`] 的 SHA-256 指纹形式出现。
//! - **不可篡改得过于随意**：按天分文件、追加写、每行独立 JSON，便于外部收集器读取。
//!
//! # 示例
//!
//! ```
//! use dbx_audit::{AuditSink, AuditEvent};
//!
//! # async fn demo() -> std::io::Result<()> {
//! let sink = AuditSink::start("/tmp/dbx-audit").await?;
//! sink.record(AuditEvent::new("alice", "u_1", "connection.create", "ok"));
//! sink.shutdown().await;
//! # Ok(())
//! # }
//! ```

mod event;
mod filter;
mod sink;

pub use event::{AuditEvent, AuditOutcome};
pub use filter::is_audited_action;
pub use sink::{AuditSink, AuditStats};

/// 对敏感值（密码、token）计算 SHA-256 指纹的前 16 位十六进制。
///
/// 审计日志**只允许**以该形式出现凭据；不得直接记录原文。
pub fn fingerprint(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..16].to_string()
}

/// 掩码 SQL 语句中的内联密码字面量。
///
/// 覆盖常见写法：`IDENTIFIED BY 'xxx'`、`PASSWORD = 'xxx'`、`SET PASSWORD='xxx'`。
/// 仅用于审计展示，不改变实际执行的语句。
pub fn mask_inline_secrets(sql: &str) -> String {
    let mut result = sql.to_string();
    for keyword in ["identified by", "password", "pwd"] {
        result = mask_after_keyword(&result, keyword);
    }
    result
}

/// 把 `keyword` 之后的第一个值（带或不带引号）替换为 `***`。
///
/// 处理策略：找到关键字后，跳过空白与 `=`，再按引号或空白/分隔符界定值边界。
/// 已经是 `***` 的值会被跳过，使函数可安全重复调用。
fn mask_after_keyword(sql: &str, keyword: &str) -> String {
    let lower = sql.to_ascii_lowercase();
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find(keyword) {
        let at = cursor + rel;
        let after = at + keyword.len();
        out.push_str(&sql[cursor..after]);

        // 跳过关键字后的空白与等号，记录值起点
        let mut i = after;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'=' | b'\'') {
            out.push(bytes[i] as char);
            i += 1;
        }
        let quoted = sql[after..i].contains('\'');

        // 界定值边界
        let mut j = i;
        while j < bytes.len() {
            let c = bytes[j] as char;
            if quoted {
                if c == '\'' {
                    break;
                }
            } else if c.is_whitespace() || c == ';' || c == ',' {
                break;
            }
            j += 1;
        }

        // 值非空且尚未掩码时才替换
        if j > i && sql[i..j] != *"***" {
            out.push_str("***");
        } else if j > i {
            out.push_str(&sql[i..j]);
        }
        cursor = j;
    }
    out.push_str(&sql[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_truncated() {
        let a = fingerprint("secret-value");
        let b = fingerprint("secret-value");
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert_ne!(a, fingerprint("other-value"));
        assert!(!a.contains("secret"), "指纹不得包含原文");
    }

    #[test]
    fn masks_identified_by_literal() {
        let masked = mask_inline_secrets("CREATE USER x IDENTIFIED BY 'p@ssw0rd'");
        assert!(!masked.contains("p@ssw0rd"), "应掩码内联密码：{masked}");
        assert!(masked.contains("***"));
    }

    #[test]
    fn masks_password_assignment() {
        let masked = mask_inline_secrets("ALTER USER x PASSWORD = \"hunter2\"");
        assert!(!masked.contains("hunter2"), "应掩码内联密码：{masked}");
    }

    #[test]
    fn leaves_ordinary_sql_untouched() {
        let sql = "SELECT id, name FROM users WHERE id = 1";
        assert_eq!(mask_inline_secrets(sql), sql);
    }
}
