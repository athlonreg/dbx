use serde::{Deserialize, Serialize};

/// 审计结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    Ok,
    Denied,
    Error,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Ok => "ok",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Error => "error",
        }
    }

    /// 由 HTTP 状态码推断结果。
    pub fn from_status(status: u16) -> Self {
        if (200..300).contains(&status) {
            AuditOutcome::Ok
        } else if status == 401 || status == 403 {
            AuditOutcome::Denied
        } else {
            AuditOutcome::Error
        }
    }
}

/// 审计事件。
///
/// 字段刻意扁平：便于按 JSON Lines 存储与后续用 `jq` / 列式引擎检索。
/// 敏感值只允许出现 SHA-256 指纹（见 [`crate::fingerprint`]）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// RFC3339 时间戳（带时区）。
    pub ts: String,
    /// 操作者用户 ID；未认证请求不会被记录，所以这里总是有值。
    pub user_id: String,
    pub username: String,
    pub role: String,
    /// 动作标识，形如 `connection.create`、`auth.login`。
    pub action: String,
    /// 目标对象类型（`connection` / `user` / `sql` / ...），无目标时为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub outcome: AuditOutcome,
    /// HTTP 状态码；非 HTTP 触发的事件（如后台任务）为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// 审计安全过滤后的附加信息（已过 allowlist）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

impl AuditEvent {
    /// 构造一个已完成的事件（默认 `ok`）。
    pub fn new(username: &str, user_id: &str, action: &str, outcome: &str) -> Self {
        let outcome = match outcome {
            "denied" => AuditOutcome::Denied,
            "error" => AuditOutcome::Error,
            _ => AuditOutcome::Ok,
        };
        Self {
            ts: chrono::Local::now().to_rfc3339(),
            user_id: user_id.to_string(),
            username: username.to_string(),
            role: String::new(),
            action: action.to_string(),
            target_type: None,
            target_id: None,
            target_name: None,
            method: None,
            path: None,
            outcome,
            status: None,
            client_ip: None,
            duration_ms: None,
            detail: None,
        }
    }

    pub fn with_role(mut self, role: &str) -> Self {
        self.role = role.to_string();
        self
    }

    pub fn with_target(mut self, kind: &str, id: &str) -> Self {
        self.target_type = Some(kind.to_string());
        self.target_id = Some(id.to_string());
        self
    }

    pub fn with_target_name(mut self, name: &str) -> Self {
        self.target_name = Some(name.to_string());
        self
    }

    pub fn with_request(mut self, method: &str, path: &str) -> Self {
        self.method = Some(method.to_string());
        self.path = Some(path.to_string());
        self
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self.outcome = AuditOutcome::from_status(status);
        self
    }

    pub fn with_client_ip(mut self, ip: &str) -> Self {
        self.client_ip = Some(ip.to_string());
        self
    }

    pub fn with_duration_ms(mut self, ms: u64) -> Self {
        self.duration_ms = Some(ms);
        self
    }

    pub fn with_detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = Some(detail);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_from_status() {
        assert_eq!(AuditOutcome::from_status(200), AuditOutcome::Ok);
        assert_eq!(AuditOutcome::from_status(201), AuditOutcome::Ok);
        assert_eq!(AuditOutcome::from_status(401), AuditOutcome::Denied);
        assert_eq!(AuditOutcome::from_status(403), AuditOutcome::Denied);
        assert_eq!(AuditOutcome::from_status(500), AuditOutcome::Error);
    }

    #[test]
    fn builder_chain_sets_fields() {
        let e = AuditEvent::new("alice", "u_1", "connection.create", "ok")
            .with_role("member")
            .with_target("connection", "conn-1")
            .with_target_name("prod-mysql")
            .with_request("POST", "/api/connection/create")
            .with_status(200)
            .with_client_ip("10.0.0.5");

        assert_eq!(e.username, "alice");
        assert_eq!(e.role, "member");
        assert_eq!(e.target_type.as_deref(), Some("connection"));
        assert_eq!(e.target_name.as_deref(), Some("prod-mysql"));
        assert_eq!(e.duration_ms, None);
        assert!(!e.ts.is_empty());
    }

    #[test]
    fn serializes_to_single_line_json() {
        let e = AuditEvent::new("alice", "u_1", "auth.login", "ok").with_status(200);
        let line = serde_json::to_string(&e).unwrap();
        assert!(!line.contains('\n'), "JSON Lines 单条不得含换行");
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["action"], "auth.login");
        assert_eq!(parsed["outcome"], "ok");
    }

    #[test]
    fn optional_fields_omitted() {
        let e = AuditEvent::new("alice", "u_1", "auth.logout", "ok");
        let line = serde_json::to_string(&e).unwrap();
        assert!(!line.contains("target_id"), "空字段应被省略以压缩体积");
    }
}
