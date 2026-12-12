use std::collections::HashMap;
use std::sync::RwLock;

use crate::error::{AuthError, Result};
use crate::identity::{Role, User, UserStatus};
use crate::password::PasswordHasher;

/// 用户存储抽象。
///
/// Web 端用 SQLite 实现（复用 `dbx-core` 的 `Storage`），测试用 [`MemoryUserStore`]。
/// 用 `async_trait` 风格的 `Pin<Box<dyn Future>>` 手工展开，避免引入额外依赖。
pub trait UserStore: Send + Sync {
    fn create_user_impl<'a>(
        &'a self,
        username: &'a str,
        password_hash: &'a str,
        role: Role,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<User>> + Send + 'a>>;

    fn find_by_username_impl<'a>(
        &'a self,
        username: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>>;

    fn find_by_id_impl<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>>;

    fn list_impl<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<User>>> + Send + 'a>>;

    fn update_password_hash_impl<'a>(
        &'a self,
        id: &'a str,
        password_hash: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

    fn update_role_impl<'a>(
        &'a self,
        id: &'a str,
        role: Role,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

    fn update_status_impl<'a>(
        &'a self,
        id: &'a str,
        status: UserStatus,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

    fn delete_impl<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>>;

    fn count_impl<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize>> + Send + 'a>>;
}

/// `UserStore` 的便捷方法层（含业务校验），所有实现自动获得。
pub trait UserStoreExt: UserStore {
    /// 创建用户：校验用户名合法性，并拒绝重复用户名。
    ///
    /// 调用方应先用 [`PasswordHasher::check_strength`] 校验密码强度。
    fn create_user<'a>(
        &'a self,
        username: &'a str,
        password_hash: &'a str,
        role: Role,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<User>> + Send + 'a>> {
        Box::pin(async move {
            if !User::validate_username(username) {
                return Err(AuthError::InvalidUsername);
            }
            if self.find_by_username_impl(username).await?.is_some() {
                return Err(AuthError::UsernameTaken);
            }
            self.create_user_impl(username.trim(), password_hash, role).await
        })
    }

    fn find_by_username<'a>(
        &'a self,
        username: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>> {
        self.find_by_username_impl(username.trim())
    }

    /// 校验一组凭据。
    ///
    /// 返回值刻意合并"用户不存在"与"密码错误"，避免用户名枚举。
    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<User>> + Send + 'a>> {
        Box::pin(async move {
            let user = self.find_by_username_impl(username.trim()).await?.ok_or(AuthError::InvalidCredentials)?;
            if !user.is_active() {
                return Err(AuthError::AccountDisabled);
            }
            let ok = PasswordHasher::verify(password, &user.password_hash)?;
            if !ok {
                return Err(AuthError::InvalidCredentials);
            }
            Ok(user)
        })
    }

    fn find_by_id<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>> {
        self.find_by_id_impl(id)
    }

    fn list<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<User>>> + Send + 'a>> {
        self.list_impl()
    }

    fn count<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize>> + Send + 'a>> {
        self.count_impl()
    }

    /// 是否尚无任何用户（用于判定是否需要初始化管理员）。
    fn is_empty<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async move { Ok(self.count_impl().await? == 0) })
    }
}

impl<T: UserStore + ?Sized> UserStoreExt for T {}

/// 内存实现，用于单元测试与本地联调。
#[derive(Default)]
pub struct MemoryUserStore {
    users: RwLock<HashMap<String, User>>,
    seq: RwLock<u64>,
}

impl MemoryUserStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn now() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
    }
}

impl UserStore for MemoryUserStore {
    fn create_user_impl<'a>(
        &'a self,
        username: &'a str,
        password_hash: &'a str,
        role: Role,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<User>> + Send + 'a>> {
        Box::pin(async move {
            let mut seq = self.seq.write().unwrap_or_else(|e| e.into_inner());
            *seq += 1;
            let _ = *seq;
            let now = Self::now();
            let user = User {
                id: User::new_id(),
                username: username.to_string(),
                password_hash: password_hash.to_string(),
                role,
                status: UserStatus::Active,
                created_at: now,
                updated_at: now,
            };
            self.users.write().unwrap_or_else(|e| e.into_inner()).insert(user.id.clone(), user.clone());
            Ok(user)
        })
    }

    fn find_by_username_impl<'a>(
        &'a self,
        username: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.users.read().unwrap_or_else(|e| e.into_inner());
            Ok(guard.values().find(|u| u.username == username).cloned())
        })
    }

    fn find_by_id_impl<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<User>>> + Send + 'a>> {
        Box::pin(async move { Ok(self.users.read().unwrap_or_else(|e| e.into_inner()).get(id).cloned()) })
    }

    fn list_impl<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<User>>> + Send + 'a>> {
        Box::pin(async move {
            let mut users: Vec<User> = self.users.read().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
            users.sort_by(|a, b| a.username.cmp(&b.username));
            Ok(users)
        })
    }

    fn update_password_hash_impl<'a>(
        &'a self,
        id: &'a str,
        password_hash: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.users.write().unwrap_or_else(|e| e.into_inner());
            let user = guard.get_mut(id).ok_or(AuthError::InvalidCredentials)?;
            user.password_hash = password_hash.to_string();
            user.updated_at = Self::now();
            Ok(())
        })
    }

    fn update_role_impl<'a>(
        &'a self,
        id: &'a str,
        role: Role,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.users.write().unwrap_or_else(|e| e.into_inner());
            let user = guard.get_mut(id).ok_or(AuthError::InvalidCredentials)?;
            user.role = role;
            user.updated_at = Self::now();
            Ok(())
        })
    }

    fn update_status_impl<'a>(
        &'a self,
        id: &'a str,
        status: UserStatus,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.users.write().unwrap_or_else(|e| e.into_inner());
            let user = guard.get_mut(id).ok_or(AuthError::InvalidCredentials)?;
            user.status = status;
            user.updated_at = Self::now();
            Ok(())
        })
    }

    fn delete_impl<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async move { Ok(self.users.write().unwrap_or_else(|e| e.into_inner()).remove(id).is_some()) })
    }

    fn count_impl<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize>> + Send + 'a>> {
        Box::pin(async move { Ok(self.users.read().unwrap_or_else(|e| e.into_inner()).len()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashed(pw: &str) -> String {
        PasswordHasher::hash(pw).unwrap()
    }

    #[tokio::test]
    async fn create_and_find_user() {
        let store = MemoryUserStore::new();
        let user = store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();
        assert!(user.id.starts_with("u_"));
        assert_eq!(store.count().await.unwrap(), 1);
        assert!(store.find_by_username("alice").await.unwrap().is_some());
        assert!(store.find_by_id(&user.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn duplicate_username_rejected() {
        let store = MemoryUserStore::new();
        store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();
        let err = store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap_err();
        assert!(matches!(err, AuthError::UsernameTaken));
    }

    #[tokio::test]
    async fn invalid_username_rejected() {
        let store = MemoryUserStore::new();
        for bad in ["ab", "a b", "1!bad", &"x".repeat(40)] {
            let err = store.create_user(bad, &hashed("Passw0rd1"), Role::Member).await.unwrap_err();
            assert!(matches!(err, AuthError::InvalidUsername), "应拒绝用户名 {bad:?}");
        }
    }

    #[tokio::test]
    async fn authenticate_success_and_failures() {
        let store = MemoryUserStore::new();
        store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();

        assert!(store.authenticate("alice", "Passw0rd1").await.is_ok());
        assert!(matches!(store.authenticate("alice", "wrong").await.unwrap_err(), AuthError::InvalidCredentials));
        assert!(matches!(store.authenticate("nobody", "Passw0rd1").await.unwrap_err(), AuthError::InvalidCredentials));
    }

    #[tokio::test]
    async fn disabled_account_cannot_authenticate() {
        let store = MemoryUserStore::new();
        let user = store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();
        store.update_status_impl(&user.id, UserStatus::Disabled).await.unwrap();
        assert!(matches!(store.authenticate("alice", "Passw0rd1").await.unwrap_err(), AuthError::AccountDisabled));
    }

    #[tokio::test]
    async fn update_role_and_password() {
        let store = MemoryUserStore::new();
        let user = store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();

        store.update_role_impl(&user.id, Role::Admin).await.unwrap();
        assert_eq!(store.find_by_id(&user.id).await.unwrap().unwrap().role, Role::Admin);

        store.update_password_hash_impl(&user.id, &hashed("NewPassw0rd")).await.unwrap();
        assert!(store.authenticate("alice", "NewPassw0rd").await.is_ok());
        assert!(store.authenticate("alice", "Passw0rd1").await.is_err());
    }

    #[tokio::test]
    async fn delete_user() {
        let store = MemoryUserStore::new();
        let user = store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();
        assert!(store.delete_impl(&user.id).await.unwrap());
        assert_eq!(store.count().await.unwrap(), 0);
        assert!(!store.delete_impl(&user.id).await.unwrap());
    }

    #[tokio::test]
    async fn is_empty_reflects_state() {
        let store = MemoryUserStore::new();
        assert!(store.is_empty().await.unwrap());
        store.create_user("alice", &hashed("Passw0rd1"), Role::Member).await.unwrap();
        assert!(!store.is_empty().await.unwrap());
    }

    #[test]
    fn password_hash_not_serialized() {
        let user = User {
            id: "u_1".into(),
            username: "alice".into(),
            password_hash: "$argon2id$secret".into(),
            role: Role::Member,
            status: UserStatus::Active,
            created_at: 0,
            updated_at: 0,
        };
        let json = serde_json::to_string(&user).unwrap();
        assert!(!json.contains("password_hash"), "序列化不得包含密码哈希：{json}");
        assert!(!json.contains("argon2"), "序列化不得泄露哈希内容：{json}");
    }
}
