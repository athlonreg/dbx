//! 多用户认证核心。
//!
//! 本 crate 只负责"身份"这件事：用户模型、密码哈希、角色、会话。
//! 它不知道数据库、连接池、路由的存在，也不依赖任何 workspace 内其它 crate。
//!
//! # 边界
//!
//! - **只做认证（Authentication）**：确认"你是谁"。
//! - **不做授权（Authorization）**：某个角色能不能执行某操作，由上层（dbx-web）判定。
//! - **不碰存储实现**：用户与会话的持久化经 [`UserStore`] trait 注入，
//!   Web 端用 SQLite 实现，测试用内存实现。
//!
//! # 快速示例
//!
//! ```
//! use dbx_auth::{UserStore, UserStoreExt, MemoryUserStore, Role, PasswordHasher};
//!
//! # async fn demo() -> Result<(), dbx_auth::AuthError> {
//! let store = MemoryUserStore::new();
//! let hash = PasswordHasher::hash("s3cret-password")?;
//! let user = store.create_user("alice", &hash, Role::Member).await?;
//!
//! // 校验
//! let ok = PasswordHasher::verify("s3cret-password", &user.password_hash)?;
//! assert!(ok);
//! # Ok(())
//! # }
//! ```

mod error;
mod identity;
mod password;
mod session;
mod store;

pub use error::AuthError;
pub use identity::{Role, User, UserStatus};
pub use password::PasswordHasher;
pub use session::{Session, SessionStore};
pub use store::{MemoryUserStore, UserStore, UserStoreExt};

/// 免认证模式下使用的固定 owner 值（与桌面端空 owner 相区分）。
pub const LOCAL_OWNER: &str = "local";

/// 用户 ID 的稳定前缀，便于在数据目录名中识别。
pub const USER_ID_PREFIX: &str = "u_";
