//! 基于 SQLite 的用户存储。
//!
//! 复用上游 `dbx-core` 的 `Storage` 连接（`dbx.db`），在**全局默认库**中保存用户表。
//!
//! # 为什么用户表在全局库，而业务数据在每用户库
//!
//! 用户表是"目录"性质的数据：登录时需要先查它才知道是哪个用户，
//! 因此它必须与 owner 无关、位于全局库。业务数据则按 owner 分库（见
//! `dbx_core::multi_tenant`）。两者职责不同，放置位置也不同。
//!
//! # 表结构
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS web_users (
//!     id            TEXT PRIMARY KEY,
//!     username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
//!     password_hash TEXT NOT NULL,
//!     role          TEXT NOT NULL DEFAULT 'member',
//!     status        TEXT NOT NULL DEFAULT 'active',
//!     created_at    INTEGER NOT NULL,
//!     updated_at    INTEGER NOT NULL
//! );
//! ```
//!
//! `COLLATE NOCASE` 保证用户名大小写不敏感，避免 `Alice` 与 `alice` 并存。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dbx_auth::{AuthError, Role, User, UserStatus, UserStore};
use rusqlite::{params, Connection};

/// SQLite 用户存储。
///
/// 持有 `dbx.db` 路径，每次操作短暂打开连接。用户管理是低频操作
/// （登录 + 偶尔的增删改），无需连接池；这样也避免与上游 `Storage` 的
/// 连接管理产生耦合。
pub struct SqliteUserStore {
    db_path: Arc<std::path::PathBuf>,
}

impl SqliteUserStore {
    pub fn new(db_path: impl Into<std::path::PathBuf>) -> Self {
        Self { db_path: Arc::new(db_path.into()) }
    }

    /// 初始化表结构（幂等）。启动时调用一次。
    pub fn migrate(&self) -> Result<(), AuthError> {
        let conn = self.open()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS web_users (
                id            TEXT PRIMARY KEY,
                username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'member',
                status        TEXT NOT NULL DEFAULT 'active',
                created_at    INTEGER NOT NULL,
                updated_at    INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_web_users_username ON web_users(username);",
        )
        .map_err(|e| AuthError::Store(e.to_string()))?;
        Ok(())
    }

    fn open(&self) -> Result<Connection, AuthError> {
        let conn = Connection::open(self.db_path.as_ref()).map_err(|e| AuthError::Store(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| AuthError::Store(e.to_string()))?;
        Ok(conn)
    }

    fn blocking<T, F>(&self, f: F) -> Pin<Box<dyn Future<Output = Result<T, AuthError>> + Send + '_>>
    where
        T: Send + 'static,
        F: FnOnce(Connection) -> Result<T, AuthError> + Send + 'static,
    {
        let db_path = self.db_path.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let conn = {
                    let c = Connection::open(db_path.as_ref()).map_err(|e| AuthError::Store(e.to_string()))?;
                    c.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| AuthError::Store(e.to_string()))?;
                    c
                };
                f(conn)
            })
            .await
            .map_err(|e| AuthError::Store(e.to_string()))?
        })
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
    }
}

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    let role_str: String = row.get(3)?;
    let status_str: String = row.get(4)?;
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: Role::parse(&role_str).unwrap_or(Role::Member),
        status: UserStatus::parse(&status_str).unwrap_or(UserStatus::Disabled),
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

const SELECT_COLUMNS: &str = "id, username, password_hash, role, status, created_at, updated_at";

impl UserStore for SqliteUserStore {
    fn create_user_impl<'a>(
        &'a self,
        username: &'a str,
        password_hash: &'a str,
        role: Role,
    ) -> Pin<Box<dyn Future<Output = Result<User, AuthError>> + Send + 'a>> {
        let username = username.to_string();
        let password_hash = password_hash.to_string();
        self.blocking(move |conn| {
            let now = SqliteUserStore::now_ms();
            let id = User::new_id();
            conn.execute(
                "INSERT INTO web_users (id, username, password_hash, role, status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?5)",
                params![id, username, password_hash, role.as_str(), now],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE") {
                    AuthError::UsernameTaken
                } else {
                    AuthError::Store(e.to_string())
                }
            })?;
            Ok(User { id, username, password_hash, role, status: UserStatus::Active, created_at: now, updated_at: now })
        })
    }

    fn find_by_username_impl<'a>(
        &'a self,
        username: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<User>, AuthError>> + Send + 'a>> {
        let username = username.to_string();
        self.blocking(move |conn| {
            let sql = format!("SELECT {SELECT_COLUMNS} FROM web_users WHERE username = ?1 LIMIT 1");
            let mut stmt = conn.prepare(&sql).map_err(|e| AuthError::Store(e.to_string()))?;
            let mut rows = stmt.query(params![username]).map_err(|e| AuthError::Store(e.to_string()))?;
            match rows.next().map_err(|e| AuthError::Store(e.to_string()))? {
                Some(row) => Ok(Some(row_to_user(row).map_err(|e| AuthError::Store(e.to_string()))?)),
                None => Ok(None),
            }
        })
    }

    fn find_by_id_impl<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<User>, AuthError>> + Send + 'a>> {
        let id = id.to_string();
        self.blocking(move |conn| {
            let sql = format!("SELECT {SELECT_COLUMNS} FROM web_users WHERE id = ?1 LIMIT 1");
            let mut stmt = conn.prepare(&sql).map_err(|e| AuthError::Store(e.to_string()))?;
            let mut rows = stmt.query(params![id]).map_err(|e| AuthError::Store(e.to_string()))?;
            match rows.next().map_err(|e| AuthError::Store(e.to_string()))? {
                Some(row) => Ok(Some(row_to_user(row).map_err(|e| AuthError::Store(e.to_string()))?)),
                None => Ok(None),
            }
        })
    }

    fn list_impl<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<User>, AuthError>> + Send + 'a>> {
        self.blocking(move |conn| {
            let sql = format!("SELECT {SELECT_COLUMNS} FROM web_users ORDER BY username ASC");
            let mut stmt = conn.prepare(&sql).map_err(|e| AuthError::Store(e.to_string()))?;
            let rows = stmt.query_map([], row_to_user).map_err(|e| AuthError::Store(e.to_string()))?;
            let mut users = Vec::new();
            for row in rows {
                users.push(row.map_err(|e| AuthError::Store(e.to_string()))?);
            }
            Ok(users)
        })
    }

    fn update_password_hash_impl<'a>(
        &'a self,
        id: &'a str,
        password_hash: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'a>> {
        let id = id.to_string();
        let password_hash = password_hash.to_string();
        self.blocking(move |conn| {
            let changed = conn
                .execute(
                    "UPDATE web_users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, password_hash, SqliteUserStore::now_ms()],
                )
                .map_err(|e| AuthError::Store(e.to_string()))?;
            if changed == 0 {
                return Err(AuthError::Store(format!("user {id} not found")));
            }
            Ok(())
        })
    }

    fn update_role_impl<'a>(
        &'a self,
        id: &'a str,
        role: Role,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'a>> {
        let id = id.to_string();
        self.blocking(move |conn| {
            let changed = conn
                .execute(
                    "UPDATE web_users SET role = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, role.as_str(), SqliteUserStore::now_ms()],
                )
                .map_err(|e| AuthError::Store(e.to_string()))?;
            if changed == 0 {
                return Err(AuthError::Store(format!("user {id} not found")));
            }
            Ok(())
        })
    }

    fn update_status_impl<'a>(
        &'a self,
        id: &'a str,
        status: UserStatus,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'a>> {
        let id = id.to_string();
        self.blocking(move |conn| {
            let changed = conn
                .execute(
                    "UPDATE web_users SET status = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, status.as_str(), SqliteUserStore::now_ms()],
                )
                .map_err(|e| AuthError::Store(e.to_string()))?;
            if changed == 0 {
                return Err(AuthError::Store(format!("user {id} not found")));
            }
            Ok(())
        })
    }

    fn delete_impl<'a>(&'a self, id: &'a str) -> Pin<Box<dyn Future<Output = Result<bool, AuthError>> + Send + 'a>> {
        let id = id.to_string();
        self.blocking(move |conn| {
            let changed = conn
                .execute("DELETE FROM web_users WHERE id = ?1", params![id])
                .map_err(|e| AuthError::Store(e.to_string()))?;
            Ok(changed > 0)
        })
    }

    fn count_impl<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<usize, AuthError>> + Send + 'a>> {
        self.blocking(move |conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM web_users", [], |row| row.get(0))
                .map_err(|e| AuthError::Store(e.to_string()))?;
            Ok(count as usize)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbx_auth::{PasswordHasher, UserStoreExt};

    async fn temp_store() -> (SqliteUserStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteUserStore::new(dir.path().join("dbx.db"));
        store.migrate().unwrap();
        (store, dir)
    }

    #[tokio::test]
    async fn create_and_lookup() {
        let (store, _dir) = temp_store().await;
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        let created = store.create_user("alice", &hash, Role::Member).await.unwrap();

        assert!(created.id.starts_with("u_"));
        let by_name = store.find_by_username("alice").await.unwrap().unwrap();
        assert_eq!(by_name.id, created.id);
        let by_id = store.find_by_id(&created.id).await.unwrap().unwrap();
        assert_eq!(by_id.username, "alice");
    }

    #[tokio::test]
    async fn username_unique_and_case_insensitive() {
        let (store, _dir) = temp_store().await;
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        store.create_user("alice", &hash, Role::Member).await.unwrap();

        let err = store.create_user("alice", &hash, Role::Member).await.unwrap_err();
        assert!(matches!(err, AuthError::UsernameTaken));
        let err = store.create_user("ALICE", &hash, Role::Member).await.unwrap_err();
        assert!(matches!(err, AuthError::UsernameTaken), "用户名应大小写不敏感");
    }

    #[tokio::test]
    async fn authenticate_round_trip() {
        let (store, _dir) = temp_store().await;
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        store.create_user("bob", &hash, Role::Admin).await.unwrap();

        let user = store.authenticate("bob", "Passw0rd123").await.unwrap();
        assert_eq!(user.role, Role::Admin);
        assert!(store.authenticate("bob", "wrong").await.is_err());
    }

    #[tokio::test]
    async fn update_role_status_password() {
        let (store, _dir) = temp_store().await;
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        let user = store.create_user("carol", &hash, Role::Member).await.unwrap();

        store.update_role_impl(&user.id, Role::Admin).await.unwrap();
        assert_eq!(store.find_by_id(&user.id).await.unwrap().unwrap().role, Role::Admin);

        store.update_status_impl(&user.id, UserStatus::Disabled).await.unwrap();
        assert!(matches!(store.authenticate("carol", "Passw0rd123").await.unwrap_err(), AuthError::AccountDisabled));

        let new_hash = PasswordHasher::hash("NewPassw0rd").unwrap();
        store.update_password_hash_impl(&user.id, &new_hash).await.unwrap();
        store.update_status_impl(&user.id, UserStatus::Active).await.unwrap();
        assert!(store.authenticate("carol", "NewPassw0rd").await.is_ok());
    }

    #[tokio::test]
    async fn delete_and_count() {
        let (store, _dir) = temp_store().await;
        assert!(store.is_empty().await.unwrap());
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        let user = store.create_user("dave", &hash, Role::Member).await.unwrap();
        assert_eq!(store.count().await.unwrap(), 1);

        assert!(store.delete_impl(&user.id).await.unwrap());
        assert!(!store.delete_impl(&user.id).await.unwrap());
        assert_eq!(store.count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn list_is_sorted_by_username() {
        let (store, _dir) = temp_store().await;
        let hash = PasswordHasher::hash("Passw0rd123").unwrap();
        for name in ["carol", "alice", "bob"] {
            store.create_user(name, &hash, Role::Member).await.unwrap();
        }
        let users = store.list().await.unwrap();
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, vec!["alice", "bob", "carol"]);
    }

    #[test]
    fn migrate_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteUserStore::new(dir.path().join("dbx.db"));
        store.migrate().unwrap();
        store.migrate().unwrap();
    }
}
