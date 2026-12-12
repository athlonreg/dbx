use serde::{Deserialize, Serialize};

use crate::USER_ID_PREFIX;

/// 账号角色。
///
/// - `Admin`：全部功能 + 用户管理 + 查看全量审计。
/// - `Member`：仅本人数据；可查看本人审计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Member,
}

impl Role {
    /// 是否具备管理其它账号的权限。
    pub fn can_manage_users(self) -> bool {
        matches!(self, Role::Admin)
    }

    /// 是否可查看全量（跨用户）审计日志。
    pub fn can_view_all_audit(self) -> bool {
        matches!(self, Role::Admin)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Member => "member",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Role::Admin),
            "member" => Some(Role::Member),
            _ => None,
        }
    }
}

/// 账号状态。禁用后立即失效其全部会话，但保留数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    Active,
    Disabled,
}

impl UserStatus {
    pub fn is_active(self) -> bool {
        matches!(self, UserStatus::Active)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            UserStatus::Active => "active",
            UserStatus::Disabled => "disabled",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "active" => Some(UserStatus::Active),
            "disabled" => Some(UserStatus::Disabled),
            _ => None,
        }
    }
}

/// 用户记录。
///
/// `id` 是稳定标识，**也是该用户数据目录名**（见 `dbx-core::multi_tenant`）。
/// 因此 `id` 一经创建不可变；用户改名只影响 `username`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    /// Argon2 PHC 字符串，形如 `$argon2id$v=19$m=...,t=...,p=...$...`。
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: Role,
    pub status: UserStatus,
    pub created_at: i64,
    pub updated_at: i64,
}

impl User {
    /// 生成一个满足命名规则的新用户 ID。
    pub fn new_id() -> String {
        format!("{USER_ID_PREFIX}{}", uuid::Uuid::new_v4().simple())
    }

    /// 校验用户名：3–32 位，允许字母数字与 `_` `.` `-`，且必须以字母或数字开头。
    ///
    /// 规则刻意保守：用户名会出现在审计日志与管理界面中，避免引入难以转义的字符。
    pub fn validate_username(username: &str) -> bool {
        let username = username.trim();
        if username.len() < 3 || username.len() > 32 {
            return false;
        }
        let mut chars = username.chars();
        match chars.next() {
            Some(first) if first.is_ascii_alphanumeric() => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    }

    pub fn is_active(&self) -> bool {
        self.status.is_active()
    }
}
