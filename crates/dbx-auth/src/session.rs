use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::Role;

/// 一个已登录会话。
///
/// 会话只存在于进程内存中：进程重启即全部失效。这样可以避免会话 token 落盘
/// 带来的泄露面，代价是重启后需要重新登录（内部系统可接受）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub user_id: String,
    pub username: String,
    pub role: Role,
    /// 最近一次活跃时间（用于空闲超时判定）。不参与序列化。
    #[serde(skip, default = "Instant::now")]
    pub last_active: Instant,
}

impl Session {
    /// 是否因空闲超时而过期。
    pub fn is_idle_expired(&self, timeout: Option<Duration>) -> bool {
        match timeout {
            Some(t) => self.last_active.elapsed() >= t,
            None => false,
        }
    }
}

/// 会话仓库：`token -> Session`。
///
/// 线程安全的进程内存储；Web 端每个进程一份。
#[derive(Default)]
pub struct SessionStore {
    sessions: RwLock<HashMap<String, Session>>,
    idle_timeout: RwLock<Option<Duration>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置空闲超时；`None` 表示不超时（进程存续期内一直有效）。
    pub fn set_idle_timeout(&self, timeout: Option<Duration>) {
        *self.idle_timeout.write().unwrap_or_else(|e| e.into_inner()) = timeout;
    }

    fn idle_timeout(&self) -> Option<Duration> {
        *self.idle_timeout.read().unwrap_or_else(|e| e.into_inner())
    }

    /// 为某个用户创建会话，返回会话 token。
    pub fn create(&self, user_id: &str, username: &str, role: Role) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        let session = Session {
            token: token.clone(),
            user_id: user_id.to_string(),
            username: username.to_string(),
            role,
            last_active: Instant::now(),
        };
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(token.clone(), session);
        token
    }

    /// 取出会话并刷新其活跃时间（滑动过期）。
    ///
    /// 返回 `None` 表示 token 不存在或已因空闲超时失效（失效的条目会被顺带清除）。
    pub fn touch(&self, token: &str) -> Option<Session> {
        let timeout = self.idle_timeout();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let expired = guard.get(token).is_some_and(|s| s.is_idle_expired(timeout));
        if expired {
            guard.remove(token);
            return None;
        }
        guard.get_mut(token).map(|s| {
            s.last_active = Instant::now();
            s.clone()
        })
    }

    /// 只读查询，不刷新活跃时间。
    pub fn get(&self, token: &str) -> Option<Session> {
        let timeout = self.idle_timeout();
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        guard.get(token).filter(|s| !s.is_idle_expired(timeout)).cloned()
    }

    /// 移除单个会话（登出）。
    pub fn remove(&self, token: &str) -> bool {
        self.sessions.write().unwrap_or_else(|e| e.into_inner()).remove(token).is_some()
    }

    /// 撤销某个用户的全部会话（改密 / 禁用 / 删除账号时调用）。
    ///
    /// 返回被撤销的会话数。
    pub fn revoke_user(&self, user_id: &str) -> usize {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|_, s| s.user_id != user_id);
        before - guard.len()
    }

    /// 撤销某个用户的其它会话，但保留 `keep_token`（改密后保留当前端登录）。
    pub fn revoke_user_except(&self, user_id: &str, keep_token: &str) -> usize {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|token, s| s.user_id != user_id || token == keep_token);
        before - guard.len()
    }

    pub fn count(&self) -> usize {
        self.sessions.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 清除所有会话（管理员全局登出 / 全实例重置）。
    pub fn clear(&self) {
        self.sessions.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_touch_round_trip() {
        let store = SessionStore::new();
        let token = store.create("u_1", "alice", Role::Member);
        let session = store.touch(&token).unwrap();
        assert_eq!(session.user_id, "u_1");
        assert_eq!(session.username, "alice");
        assert_eq!(session.role, Role::Member);
        assert!(store.get(&token).is_some());
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn remove_logs_out_single_session() {
        let store = SessionStore::new();
        let a = store.create("u_1", "alice", Role::Member);
        let b = store.create("u_1", "alice", Role::Member);
        assert!(store.remove(&a));
        assert!(store.get(&a).is_none());
        assert!(store.get(&b).is_some(), "登出一个端不应影响同用户其它端");
    }

    #[test]
    fn revoke_user_clears_only_that_user() {
        let store = SessionStore::new();
        let _a1 = store.create("u_1", "alice", Role::Member);
        let _a2 = store.create("u_1", "alice", Role::Member);
        let bob = store.create("u_2", "bob", Role::Admin);

        assert_eq!(store.revoke_user("u_1"), 2);
        assert_eq!(store.count(), 1);
        assert!(store.get(&bob).is_some(), "不应影响其它用户");
    }

    #[test]
    fn revoke_user_except_keeps_current_token() {
        let store = SessionStore::new();
        let keep = store.create("u_1", "alice", Role::Member);
        let _other = store.create("u_1", "alice", Role::Member);

        assert_eq!(store.revoke_user_except("u_1", &keep), 1);
        assert!(store.get(&keep).is_some());
        assert_eq!(store.count(), 1);
    }

    #[test]
    fn idle_timeout_expires_session() {
        let store = SessionStore::new();
        store.set_idle_timeout(Some(Duration::from_millis(0)));
        let token = store.create("u_1", "alice", Role::Member);
        std::thread::sleep(Duration::from_millis(2));
        assert!(store.touch(&token).is_none(), "空闲超时应使会话失效");
        assert_eq!(store.count(), 0, "失效条目应被清除");
    }

    #[test]
    fn no_timeout_means_session_survives() {
        let store = SessionStore::new();
        store.set_idle_timeout(None);
        let token = store.create("u_1", "alice", Role::Member);
        std::thread::sleep(Duration::from_millis(2));
        assert!(store.touch(&token).is_some());
    }
}
