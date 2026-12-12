use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand_core::OsRng;

use crate::error::{AuthError, Result};

/// Argon2id 密码哈希器。
///
/// 使用 `argon2` crate 的默认参数（Argon2id、19 版本、随机 salt）。
/// 与上游 `dbx-web/src/auth.rs` 采用的算法一致，便于迁移旧的单密码哈希。
pub struct PasswordHasher;

/// 密码最小长度。与 `AGENTS.md` §7 密码策略对应。
pub const MIN_PASSWORD_LEN: usize = 8;

/// 常见弱口令黑名单（小样本，生产应替换为完整字典）。
const WEAK_PASSWORDS: &[&str] = &[
    "password",
    "12345678",
    "123456789",
    "qwertyui",
    "admin123",
    "password1",
    "11111111",
    "abc12345",
    "letmein1",
    "welcome1",
    "changeme",
    "dbxadmin",
];

impl PasswordHasher {
    /// 生成 PHC 格式的密码哈希。
    pub fn hash(password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Hash(e.to_string()))
    }

    /// 校验明文密码是否匹配 PHC 哈希。
    ///
    /// 返回 `Ok(false)` 表示密码不匹配；返回 `Err` 表示哈希串本身损坏。
    pub fn verify(password: &str, phc: &str) -> Result<bool> {
        let parsed = PasswordHash::new(phc).map_err(|e| AuthError::Hash(e.to_string()))?;
        Ok(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    }

    /// 密码强度校验。
    ///
    /// 规则：长度下限 + 非常见弱口令 + 至少包含两类字符。
    /// 刻意不做"必须含特殊符号"这类会显著增加管理成本的要求。
    pub fn check_strength(password: &str) -> Result<()> {
        if password.len() < MIN_PASSWORD_LEN {
            return Err(AuthError::WeakPassword);
        }
        let lowered = password.to_ascii_lowercase();
        if WEAK_PASSWORDS.contains(&lowered.as_str()) {
            return Err(AuthError::WeakPassword);
        }
        let has_letter = password.chars().any(|c| c.is_ascii_alphabetic());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());
        let classes = [has_letter, has_digit, has_symbol].iter().filter(|v| **v).count();
        if classes < 2 {
            return Err(AuthError::WeakPassword);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_then_verify_round_trip() {
        let hash = PasswordHasher::hash("Correct-Horse-9").unwrap();
        assert!(PasswordHasher::verify("Correct-Horse-9", &hash).unwrap());
        assert!(!PasswordHasher::verify("wrong-password", &hash).unwrap());
    }

    #[test]
    fn hash_uses_argon2id_and_random_salt() {
        let a = PasswordHasher::hash("same-password").unwrap();
        let b = PasswordHasher::hash("same-password").unwrap();
        assert!(a.starts_with("$argon2id$"), "应使用 Argon2id：{a}");
        assert_ne!(a, b, "相同密码应因随机 salt 而产生不同哈希");
    }

    #[test]
    fn verify_rejects_malformed_hash() {
        assert!(PasswordHasher::verify("x", "not-a-phc-string").is_err());
    }

    #[test]
    fn strength_rejects_short_password() {
        assert!(matches!(PasswordHasher::check_strength("Ab1"), Err(AuthError::WeakPassword)));
    }

    #[test]
    fn strength_rejects_common_weak_password() {
        assert!(matches!(PasswordHasher::check_strength("password"), Err(AuthError::WeakPassword)));
        assert!(matches!(PasswordHasher::check_strength("admin123"), Err(AuthError::WeakPassword)));
    }

    #[test]
    fn strength_rejects_single_character_class() {
        assert!(matches!(PasswordHasher::check_strength("abcdefgh"), Err(AuthError::WeakPassword)));
    }

    #[test]
    fn strength_accepts_reasonable_password() {
        assert!(PasswordHasher::check_strength("Passw0rd123").is_ok());
        assert!(PasswordHasher::check_strength("dbx-2026-ops").is_ok());
    }
}
