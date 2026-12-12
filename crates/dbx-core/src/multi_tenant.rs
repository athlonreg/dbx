//! 多租户数据隔离：owner 上下文与按用户的数据路由。
//!
//! # 为什么需要它
//!
//! DBX 的 Web 端原本是单租户：一个全局 SQLite（`dbx.db`）承载所有连接、历史、
//! 保存的 SQL 与 AI 配置。要实现"每个人的账号完全独立"，就必须让数据层知道
//! **当前请求属于哪个用户**。
//!
//! # 为什么不用"给每张表加 owner 列"
//!
//! `storage.rs` 有 188 个公开方法与数百条 SQL，逐个追加 `WHERE owner_id = ?`
//! 既容易漏（漏一处即串号），又会与上游高频改动产生大面积 merge 冲突。
//! 本模块采用**每用户一个独立数据库文件**：`<data_dir>/users/<user_id>/dbx.db`。
//! schema 与所有查询**完全复用**上游实现，隔离由"选择哪个文件"完成。
//!
//! # 与上游 owner 机制的关系
//!
//! 上游已用 `tokio::task_local` 传递"会话 owner"（用于隔离会话级临时密码，
//! 见 `crate::connection::session_credentials`）。本模块沿用**同一套 task_local 思路**
//! 传递"用户 owner"，因此：
//!
//! - 路由与存储方法的函数签名**无需改动**；
//! - 深层调用（池创建、后台任务）也能读到当前用户；
//! - 未注入时（桌面端、独立后台任务）取到 `None`，落到默认数据目录，
//!   与任何 Web 用户天然隔离。
//!
//! # 两种 owner 的语义区别（务必区分）
//!
//! | 语义 | 取值 | 用途 |
//! | --- | --- | --- |
//! | 会话 owner | 会话 token | 隔离"本次运行期临时密码"（上游已有） |
//! | 用户 owner | 用户 ID | 隔离业务数据（本模块） |
//!
//! 二者**不可混用**：前者随登出失效，后者随账号存续。
//!
//! # 失败闭合
//!
//! 若 owner 因任何原因丢失（后台任务、异步边界），[`current_user_owner`] 返回 `None`，
//! 调用方应路由到默认目录而非"所有用户共享目录"，因此最坏情况是**读不到数据**，
//! 而不是**读到别人的数据**。

use std::path::{Path, PathBuf};

/// 未认证 / 桌面端使用的 owner 值。
///
/// 与 [`crate::multi_tenant`] 的空 owner 相区分：空字符串表示"桌面端单用户"，
/// 该常量表示"Web 免密码模式下的固定单用户"。两者都映射到默认数据目录。
pub const DEFAULT_OWNER: &str = "";

tokio::task_local! {
    /// 当前请求的用户 owner（用户 ID）。未注入时为未设置，读取返回 `None`。
    static USER_OWNER: Option<String>;
}

/// 读取当前请求的用户 owner。
///
/// - 在 Web 请求处理任务内（中间件已注入）：返回 `Some(user_id)`。
/// - 桌面端 / 后台任务 / 未注入：返回 `None`。
pub fn current_user_owner() -> Option<String> {
    USER_OWNER.try_get().ok().flatten()
}

/// 判断当前是否处于"已认证用户"上下文。
pub fn has_user_owner() -> bool {
    current_user_owner().is_some()
}

/// 在一个 future 的执行期间注入用户 owner。
///
/// Web 鉴权中间件在请求边界调用，包裹下游处理器：
///
/// ```ignore
/// let user = session.user_id.clone();
/// dbx_core::multi_tenant::with_user_owner(Some(user), next.run(req)).await
/// ```
///
/// 传 `None` 表示显式回到"无用户"上下文（如公共接口）。
pub async fn with_user_owner<F, T>(owner: Option<String>, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    USER_OWNER.scope(owner, future).await
}

/// 目录布局约定。
///
/// ```text
/// <data_dir>/
///   dbx.db                  # 默认（桌面端 / 免密码模式）数据
///   users/
///     u_<hex>/dbx.db        # 每个 Web 用户独立的数据
///     u_<hex>/plugins/      # 该用户的插件目录（可选）
/// ```
pub struct TenantLayout<'a> {
    data_dir: &'a Path,
}

impl<'a> TenantLayout<'a> {
    pub fn new(data_dir: &'a Path) -> Self {
        Self { data_dir }
    }

    /// 默认（非 Web 用户）数据目录。
    pub fn default_dir(&self) -> PathBuf {
        self.data_dir.to_path_buf()
    }

    /// 用户子目录根。
    pub fn users_root(&self) -> PathBuf {
        self.data_dir.join("users")
    }

    /// 指定用户的数据目录。
    ///
    /// `owner` 为 `None` 时返回默认目录，保证"未注入 owner"的调用不会误入用户目录。
    pub fn user_dir(&self, owner: Option<&str>) -> PathBuf {
        match owner {
            Some(id) if is_safe_user_id(id) => self.users_root().join(id),
            _ => self.default_dir(),
        }
    }

    /// 指定用户的数据库文件路径。
    pub fn user_db_path(&self, owner: Option<&str>) -> PathBuf {
        let dir = self.user_dir(owner);
        // 默认目录直接复用上游既有的 dbx.db
        if dir == self.default_dir() {
            dir.join("dbx.db")
        } else {
            dir.join("dbx.db")
        }
    }

    /// 指定用户的插件目录。
    pub fn user_plugins_dir(&self, owner: Option<&str>) -> PathBuf {
        let dir = self.user_dir(owner);
        if dir == self.default_dir() {
            self.default_dir().join("plugins")
        } else {
            dir.join("plugins")
        }
    }
}

/// 校验用户 ID 是否可安全用作目录名。
///
/// 只允许 `[A-Za-z0-9_-]`：用户 ID 由 [`dbx_auth::User::new_id`] 生成（`u_` + 十六进制），
/// 但此处仍做严格校验，以防上层传入外部可控字符串导致路径穿越（`../`）。
pub fn is_safe_user_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn owner_is_absent_by_default() {
        assert_eq!(current_user_owner(), None);
        assert!(!has_user_owner());
    }

    #[tokio::test]
    async fn owner_round_trips_inside_scope() {
        with_user_owner(Some("u_abc".to_string()), async {
            assert_eq!(current_user_owner().as_deref(), Some("u_abc"));
            assert!(has_user_owner());
        })
        .await;
        assert_eq!(current_user_owner(), None, "离开作用域后应恢复");
    }

    #[tokio::test]
    async fn nested_scope_isolated() {
        with_user_owner(Some("u_a".to_string()), async {
            assert_eq!(current_user_owner().as_deref(), Some("u_a"));
            with_user_owner(Some("u_b".to_string()), async {
                assert_eq!(current_user_owner().as_deref(), Some("u_b"));
            })
            .await;
            assert_eq!(current_user_owner().as_deref(), Some("u_a"), "内层退出应恢复外层");
        })
        .await;
    }

    #[tokio::test]
    async fn explicit_none_clears_owner() {
        with_user_owner(Some("u_a".to_string()), async {
            with_user_owner(None, async {
                assert_eq!(current_user_owner(), None);
            })
            .await;
        })
        .await;
    }

    #[test]
    fn layout_routes_user_to_subdir() {
        let layout = TenantLayout::new(Path::new("/app/data"));
        assert_eq!(layout.user_dir(Some("u_abc")), PathBuf::from("/app/data/users/u_abc"));
        assert_eq!(layout.user_db_path(Some("u_abc")), PathBuf::from("/app/data/users/u_abc/dbx.db"));
        assert_eq!(layout.user_plugins_dir(Some("u_abc")), PathBuf::from("/app/data/users/u_abc/plugins"));
    }

    #[test]
    fn layout_falls_back_to_default_without_owner() {
        let layout = TenantLayout::new(Path::new("/app/data"));
        assert_eq!(layout.user_dir(None), PathBuf::from("/app/data"));
        assert_eq!(layout.user_db_path(None), PathBuf::from("/app/data/dbx.db"));
        assert_eq!(layout.user_plugins_dir(None), PathBuf::from("/app/data/plugins"));
    }

    #[test]
    fn layout_rejects_unsafe_user_id() {
        let layout = TenantLayout::new(Path::new("/app/data"));
        // 路径穿越、空串、超长、含特殊字符都应回落到默认目录
        for bad in ["../etc", "a/b", "", &"x".repeat(65), "u_abc;rm"] {
            assert_eq!(layout.user_dir(Some(bad)), PathBuf::from("/app/data"), "非法 ID {bad:?} 应回落到默认目录");
        }
    }

    #[test]
    fn safe_user_id_accepts_generated_ids() {
        assert!(is_safe_user_id("u_0123456789abcdef"));
        assert!(is_safe_user_id("local"));
        assert!(!is_safe_user_id(""));
        assert!(!is_safe_user_id("has space"));
        assert!(!is_safe_user_id("has/slash"));
    }
}
