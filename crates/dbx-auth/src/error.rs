use thiserror::Error;

/// 认证层错误。
///
/// 注意：对外响应时**不要把** [`AuthError::Store`] 的内部字符串直接暴露给客户端，
/// 它们仅用于服务端日志。
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("用户名或密码错误")]
    InvalidCredentials,

    #[error("账号已被禁用")]
    AccountDisabled,

    #[error("用户名已存在")]
    UsernameTaken,

    #[error("用户名不合法")]
    InvalidUsername,

    #[error("密码不符合强度要求")]
    WeakPassword,

    #[error("会话无效或已过期")]
    InvalidSession,

    #[error("存储错误：{0}")]
    Store(String),

    #[error("密码哈希错误：{0}")]
    Hash(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;
