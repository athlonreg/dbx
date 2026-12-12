//! Web 端多用户认证接线。
//!
//! 本模块是**接缝文件**：它把新增的 [`dbx_auth`] 能力接进上游 `dbx-web`，
//! 而尽量不改动上游既有文件。改动集中在两处：
//!
//! 1. `main.rs` 挂载本模块提供的路由与中间件；
//! 2. `state.rs` 给 `WebState` 增加 [`MultiUserState`] 字段。
//!
//! # 请求链路
//!
//! ```text
//! 浏览器 ──cookie──▶ auth_multi::middleware ──▶ 既有路由（不改）
//!                         │  校验会话
//!                         │  注入用户 owner（task_local）
//!                         └─▶ dbx_core::multi_tenant::with_user_owner(...)
//! ```

use std::sync::Arc;

use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use dbx_auth::{AuthError, Role, SessionStore, User, UserStatus, UserStoreExt};

use crate::state::WebState;

/// 多用户能力在 `WebState` 中的聚合状态。
///
/// 单独抽成一个结构体，是为了让上游 `state.rs` 只需增加**一个**字段
/// （而非散落多个），降低 merge 冲突面。
pub struct MultiUserState {
    /// 用户存储（Web 端为 SQLite 实现）。
    pub users: Arc<dyn dbx_auth::UserStore>,
    /// 进程内会话表（token → 会话）。
    pub sessions: SessionStore,
}

impl MultiUserState {
    pub fn new(users: Arc<dyn dbx_auth::UserStore>, idle_timeout_minutes: Option<u64>) -> Self {
        let sessions = SessionStore::new();
        sessions.set_idle_timeout(idle_timeout_minutes.map(|m| std::time::Duration::from_secs(m.saturating_mul(60))));
        Self { users, sessions }
    }
}

// ---------------------------------------------------------------------------
// 登录防爆破策略
// ---------------------------------------------------------------------------

// 这两个值与上游 `auth.rs` 的 `MAX_ATTEMPTS` / `LOCKOUT_SECS` **必须一致**。
// 上游把它们定义为私有 const，无法从外部读取；为了不改动上游那一行
// （保持零侵入），这里本地再声明一份。
//
// 上游若调整策略，需同步此处的值——`AGENTS.md` 第 4.3 节的自检脚本会检查。
// 两者共用一个 `state.login_rate_limit` 计数与 `state.captchas` 验证码池。
const MAX_ATTEMPTS: u32 = 5;
const LOCKOUT_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// 请求 / 响应 DTO
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub captcha_id: Option<String>,
    #[serde(default)]
    pub captcha_code: Option<String>,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub ok: bool,
    pub user: UserView,
}

#[derive(Serialize)]
pub struct UserView {
    pub id: String,
    pub username: String,
    pub role: String,
    pub status: String,
}

impl From<&User> for UserView {
    fn from(u: &User) -> Self {
        Self {
            id: u.id.clone(),
            username: u.username.clone(),
            role: u.role.as_str().to_string(),
            status: u.status.as_str().to_string(),
        }
    }
}

#[derive(Deserialize)]
pub struct CreateUserBody {
    pub username: String,
    pub password: String,
    /// 可选；缺省为 `member`。
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetPasswordBody {
    pub password: String,
}

/// 首次初始化管理员的请求体。
///
/// 比 [`CreateUserBody`] 多两个验证码字段：`/auth/multi/setup` 是**未认证**入口，
/// 与登录同样需要防自动化脚本。
#[derive(Deserialize)]
pub struct SetupBody {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub captcha_id: Option<String>,
    #[serde(default)]
    pub captcha_code: Option<String>,
}

#[derive(Deserialize)]
pub struct ChangeOwnPasswordBody {
    pub old_password: String,
    pub new_password: String,
}

/// `GET /auth/check` 的多用户版本响应。
///
/// 字段与上游 `auth::AuthCheckResponse` 保持**超集兼容**：前端只需读
/// `authenticated` / `required` / `setup_required` 三个字段即可同时适配
/// 单用户与多用户两种模式。多出的 `mode` 与 `user` 是新增能力，
/// 单用户模式下 `mode = "single"`、`user = None`。
#[derive(Serialize)]
pub struct AuthCheckResponse {
    pub authenticated: bool,
    pub required: bool,
    pub setup_required: bool,
    /// 当前后端运行模式：`"multi"`（多用户）/ `"single"`（上游单密码）。
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserView>,
}

// ---------------------------------------------------------------------------
// 路由
// ---------------------------------------------------------------------------

/// 构建多用户认证路由。
///
/// 挂载方式（在 `main.rs` 的既有 `.route()` 链中追加）：
///
/// ```ignore
/// let api = api
///     .merge(crate::auth_multi::auth_router());
/// ```
///
/// `check` 与 `login` 必须在鉴权中间件之前放行（见 `middleware` 的白名单）。
pub fn auth_router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/auth/multi/login", post(login))
        .route("/auth/multi/logout", post(logout))
        .route("/auth/multi/check", get(check))
        .route("/auth/multi/setup", post(setup))
        .route("/auth/multi/password", post(change_own_password))
        // 用户管理（需 Admin）
        .route("/auth/multi/users", get(list_users).post(create_user))
        .route("/auth/multi/users/{id}", delete(delete_user))
        .route("/auth/multi/users/{id}/password", post(reset_user_password))
        .route("/auth/multi/users/{id}/status", post(set_user_status))
        .route("/auth/multi/users/{id}/role", post(set_user_role))
}

// ---------------------------------------------------------------------------
// 中间件
// ---------------------------------------------------------------------------

/// 多用户鉴权中间件。
///
/// 与上游 `auth::auth_middleware` 的关系：本中间件在 `main.rs` 中**条件替换**
/// 它——启用多用户时挂载本中间件，未启用时挂载上游中间件。二者是「二选一」，
/// 不叠加（上游单密码语义无法通过多用户 token，叠加只会互相否决）。
///
/// 职责：
///
/// 1. 放行白名单路径（login / check / captcha）；
/// 2. 校验会话 token，取到 [`dbx_auth::Session`]；
/// 3. **同时**注入两种 owner：
///    - **凭据 owner**（= 会话 token）：沿用上游语义，隔离 `save_password=false`
///      连接的临时密码，保持 `dbx-core` 既有行为不变；
///    - **用户 owner**（= 用户 ID）：新增语义，使下游数据层按用户路由到
///      `users/<user_id>/` 目录（见 `dbx_core::multi_tenant`）。
///
/// 两者不可混淆：token 标识「一次登录」，user_id 标识「一个账号」。
/// 同一账号在多端登录会有多个 token，但它们共享同一份业务数据。
pub async fn middleware(State(state): State<Arc<WebState>>, req: Request<axum::body::Body>, next: Next) -> Response {
    use crate::auth::middleware_api_path_suffix;

    let Some(multi) = state.multi_user.as_ref() else {
        // 未启用多用户（如 `DBX_DISABLE_PASSWORD=1`）：直接放行，保持上游行为。
        return next.run(req).await;
    };

    // 白名单：登录前的握手接口
    if let Some(suffix) = middleware_api_path_suffix(req.uri().path(), &state.public_base_path) {
        if matches!(
            suffix,
            "auth/multi/login" | "auth/multi/check" | "auth/multi/setup" | "auth/captcha" | "auth/check"
        ) {
            return next.run(req).await;
        }
    } else {
        // 非 API 请求（静态资源）放行
        return next.run(req).await;
    }

    let token = match crate::auth::session_token_from_headers(req.headers()) {
        Some(t) => t,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    let Some(session) = multi.sessions.touch(&token) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    // 外层：凭据 owner（会话 token）——沿用上游语义，隔离临时密码。
    // 内层：用户 owner（用户 ID）——新增语义，隔离业务数据。
    let user_id = session.user_id.clone();
    dbx_core::session_credentials::with_credential_owner(
        Some(token),
        dbx_core::multi_tenant::with_user_owner(Some(user_id), async move { next.run(req).await }),
    )
    .await
}

// ---------------------------------------------------------------------------
// 处理器
// ---------------------------------------------------------------------------

/// 登录。
///
/// 安全要点（与上游 `auth::login` 对齐，缺一不可）：
/// - 验证码闸门：`captcha_mode` 要求时先校验，**在**计数与 Argon2 之前，
///   使机器人无法在未解图的情况下消耗哈希 CPU，也避免五个假验证码把账号锁死；
/// - 速率限制：连续失败达阈值即锁定一段时间，抵御在线爆破；
/// - 失败一律返回 `InvalidCredentials`，不区分"用户不存在"与"密码错误"；
/// - 账号禁用单独返回，便于用户理解（此处不构成枚举风险，因为用户名+密码已正确）。
pub async fn login(State(state): State<Arc<WebState>>, Json(body): Json<LoginBody>) -> Result<Response, StatusCode> {
    let Some(multi) = state.multi_user.as_ref() else {
        return Err(StatusCode::NOT_FOUND);
    };

    // 验证码闸门：放在最前，与上游一致。
    let failed_attempts = state.login_rate_limit.lock().await.fail_count;
    if state.captcha_mode.read().await.requires_challenge(failed_attempts) {
        let captcha_ok = state
            .captchas
            .verify(body.captcha_id.as_deref().unwrap_or_default(), body.captcha_code.as_deref().unwrap_or_default());
        if !captcha_ok {
            return Ok((StatusCode::BAD_REQUEST, Json(json_err("captcha_invalid"))).into_response());
        }
    }

    // 速率限制闸门。
    {
        let rl = state.login_rate_limit.lock().await;
        if let Some(locked_until) = rl.locked_until {
            if locked_until > std::time::Instant::now() {
                let remaining = (locked_until - std::time::Instant::now()).as_secs();
                return Ok((
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({ "error": format!("Please try again in {remaining}s") })),
                )
                    .into_response());
            }
        }
    }

    let user = match multi.users.authenticate(&body.username, &body.password).await {
        Ok(u) => {
            // 成功：清零失败计数。
            let mut rl = state.login_rate_limit.lock().await;
            rl.fail_count = 0;
            rl.locked_until = None;
            u
        }
        Err(AuthError::AccountDisabled) => {
            return Ok((StatusCode::FORBIDDEN, Json(json_err("account_disabled"))).into_response())
        }
        Err(_) => {
            // 失败：累计计数，达阈值则锁定。
            let mut rl = state.login_rate_limit.lock().await;
            rl.fail_count += 1;
            if rl.fail_count >= MAX_ATTEMPTS {
                rl.locked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(LOCKOUT_SECS));
                rl.fail_count = 0;
            }
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    let token = multi.sessions.create(&user.id, &user.username, user.role);
    let cookie = crate::auth::session_cookie(&state, &token);
    let body = Json(LoginResponse { ok: true, user: UserView::from(&user) });
    Ok((StatusCode::OK, [("set-cookie", cookie)], body).into_response())
}

/// 初始化第一个管理员。
///
/// 仅在**系统中尚无任何用户**时可用（`multi.users.is_empty()`）；一旦存在用户，
/// 后续必须由管理员通过 `/auth/multi/users` 创建，本端点返回 `409`。
/// 这样既不引入额外的初始化密钥，又不会留下公开的"创建管理员"后门。
///
/// 第一个用户强制为 `Admin`，避免建出一个无法管理用户系统的孤儿账号。
pub async fn setup(State(state): State<Arc<WebState>>, Json(body): Json<SetupBody>) -> Result<Response, StatusCode> {
    let Some(multi) = state.multi_user.as_ref() else {
        return Err(StatusCode::NOT_FOUND);
    };

    // 初始化闸门：仅在系统中尚无任何用户时可用。先判空再做事，
    // 避免已初始化的部署暴露任何"创建管理员"路径。
    let empty = multi.users.is_empty().await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !empty {
        return Ok((StatusCode::CONFLICT, Json(json_err("already_initialized"))).into_response());
    }

    // 这三个端点都是未认证入口，同样是自动化脚本的靶子：沿用上游验证码策略。
    let failed_attempts = state.login_rate_limit.lock().await.fail_count;
    if state.captcha_mode.read().await.requires_challenge(failed_attempts) {
        let captcha_ok = state
            .captchas
            .verify(body.captcha_id.as_deref().unwrap_or_default(), body.captcha_code.as_deref().unwrap_or_default());
        if !captcha_ok {
            return Ok((StatusCode::BAD_REQUEST, Json(json_err("captcha_invalid"))).into_response());
        }
    }

    if dbx_auth::PasswordHasher::check_strength(&body.password).is_err() {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("weak_password"))).into_response());
    }
    let hash = dbx_auth::PasswordHasher::hash(&body.password).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    match multi.users.create_user(&body.username, &hash, Role::Admin).await {
        Ok(user) => {
            let token = multi.sessions.create(&user.id, &user.username, user.role);
            let cookie = crate::auth::session_cookie(&state, &token);
            let body = Json(LoginResponse { ok: true, user: UserView::from(&user) });
            Ok((StatusCode::CREATED, [("set-cookie", cookie)], body).into_response())
        }
        Err(AuthError::UsernameTaken) => Ok((StatusCode::CONFLICT, Json(json_err("username_taken"))).into_response()),
        Err(AuthError::InvalidUsername) => {
            Ok((StatusCode::BAD_REQUEST, Json(json_err("invalid_username"))).into_response())
        }
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

pub async fn logout(State(state): State<Arc<WebState>>, headers: axum::http::HeaderMap) -> Response {
    if let Some(multi) = state.multi_user.as_ref() {
        if let Some(token) = crate::auth::session_token_from_headers(&headers) {
            multi.sessions.remove(&token);
        }
    }
    let cookie = format!("dbx_session=; Path={}; HttpOnly; Max-Age=0", state.public_base_path);
    (StatusCode::OK, [("set-cookie", cookie)], Json(serde_json::json!({"ok": true}))).into_response()
}

pub async fn check(State(state): State<Arc<WebState>>, req: Request<axum::body::Body>) -> Json<AuthCheckResponse> {
    let Some(multi) = state.multi_user.as_ref() else {
        // 多用户未启用：把请求**原样委托**给上游 `auth::check`，再补上 `mode`。
        // 早期版本在这里无条件返回 `authenticated: true`，会向前端谎报已有会话，
        // 导致多用户关闭时前端跳过登录。此处委托而非手抄，保证语义零漂移。
        let upstream = crate::auth::check(State(state), req).await.0;
        return Json(AuthCheckResponse {
            authenticated: upstream.authenticated,
            required: upstream.required,
            setup_required: upstream.setup_required,
            mode: "single",
            user: None,
        });
    };

    let setup_required = multi.users.count().await.unwrap_or(0) == 0;
    if setup_required {
        return Json(AuthCheckResponse {
            authenticated: false,
            required: true,
            setup_required: true,
            mode: "multi",
            user: None,
        });
    }

    let session = crate::auth::session_token_from_headers(req.headers()).and_then(|t| multi.sessions.touch(&t));

    match session {
        Some(s) => {
            let user = multi.users.find_by_id(&s.user_id).await.ok().flatten();
            Json(AuthCheckResponse {
                authenticated: true,
                required: true,
                setup_required: false,
                mode: "multi",
                user: user.as_ref().map(UserView::from),
            })
        }
        None => Json(AuthCheckResponse {
            authenticated: false,
            required: true,
            setup_required: false,
            mode: "multi",
            user: None,
        }),
    }
}

pub async fn change_own_password(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<ChangeOwnPasswordBody>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    let session = current_session(multi, &headers).ok_or(StatusCode::UNAUTHORIZED)?;

    if dbx_auth::PasswordHasher::check_strength(&body.new_password).is_err() {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("weak_password"))).into_response());
    }

    let user = multi.users.find_by_id(&session.user_id).await.ok().flatten().ok_or(StatusCode::UNAUTHORIZED)?;
    let ok = dbx_auth::PasswordHasher::verify(&body.old_password, &user.password_hash)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !ok {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let hash = dbx_auth::PasswordHasher::hash(&body.new_password).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    multi.users.update_password_hash_impl(&user.id, &hash).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // 改密后撤销该用户其它会话，但保留当前端。
    multi.sessions.revoke_user_except(&user.id, &session.token);

    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
}

pub async fn list_users(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<UserView>>, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    require_admin(multi, &headers)?;
    let users = multi.users.list().await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(users.iter().map(UserView::from).collect()))
}

pub async fn create_user(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<CreateUserBody>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    require_admin(multi, &headers)?;

    if dbx_auth::PasswordHasher::check_strength(&body.password).is_err() {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("weak_password"))).into_response());
    }
    let role = body.role.as_deref().and_then(Role::parse).unwrap_or(Role::Member);
    let hash = dbx_auth::PasswordHasher::hash(&body.password).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    match multi.users.create_user(&body.username, &hash, role).await {
        Ok(user) => {
            let view = UserView::from(&user);
            Ok((StatusCode::CREATED, Json(view)).into_response())
        }
        Err(AuthError::UsernameTaken) => Ok((StatusCode::CONFLICT, Json(json_err("username_taken"))).into_response()),
        Err(AuthError::InvalidUsername) => {
            Ok((StatusCode::BAD_REQUEST, Json(json_err("invalid_username"))).into_response())
        }
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

pub async fn delete_user(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    let admin = require_admin(multi, &headers)?;

    // 不允许管理员删除自己，避免把系统锁死。
    if admin.user_id == id {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("cannot_delete_self"))).into_response());
    }

    let removed = multi.users.delete_impl(&id).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    multi.sessions.revoke_user(&id);
    if removed {
        Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

pub async fn reset_user_password(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(body): Json<ResetPasswordBody>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    require_admin(multi, &headers)?;

    if dbx_auth::PasswordHasher::check_strength(&body.password).is_err() {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("weak_password"))).into_response());
    }
    let hash = dbx_auth::PasswordHasher::hash(&body.password).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    multi.users.update_password_hash_impl(&id, &hash).await.map_err(|_| StatusCode::NOT_FOUND)?;
    // 重置密码后强制该用户全部下线
    multi.sessions.revoke_user(&id);

    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
}

pub async fn set_user_status(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(body): Json<StatusBody>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    let admin = require_admin(multi, &headers)?;
    if admin.user_id == id {
        return Ok((StatusCode::BAD_REQUEST, Json(json_err("cannot_disable_self"))).into_response());
    }
    let status = UserStatus::parse(&body.status).ok_or(StatusCode::BAD_REQUEST)?;
    multi.users.update_status_impl(&id, status).await.map_err(|_| StatusCode::NOT_FOUND)?;
    if !status.is_active() {
        multi.sessions.revoke_user(&id);
    }
    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
}

#[derive(Deserialize)]
pub struct StatusBody {
    pub status: String,
}

#[derive(Deserialize)]
pub struct RoleBody {
    pub role: String,
}

pub async fn set_user_role(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(body): Json<RoleBody>,
) -> Result<Response, StatusCode> {
    let multi = state.multi_user.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    require_admin(multi, &headers)?;
    let role = Role::parse(&body.role).ok_or(StatusCode::BAD_REQUEST)?;
    multi.users.update_role_impl(&id, role).await.map_err(|_| StatusCode::NOT_FOUND)?;
    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
}

// ---------------------------------------------------------------------------
// 辅助
// ---------------------------------------------------------------------------

fn current_session(multi: &MultiUserState, headers: &axum::http::HeaderMap) -> Option<dbx_auth::Session> {
    let token = crate::auth::session_token_from_headers(headers)?;
    multi.sessions.touch(&token)
}

fn require_admin(multi: &MultiUserState, headers: &axum::http::HeaderMap) -> Result<dbx_auth::Session, StatusCode> {
    let session = current_session(multi, headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !session.role.can_manage_users() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(session)
}

fn json_err(code: &str) -> serde_json::Value {
    serde_json::json!({ "error": code })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    async fn web_state() -> (Arc<WebState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app = Arc::new(dbx_core::connection::AppState::new(storage));
        (Arc::new(WebState::for_tests(app, dir.path().to_path_buf())), dir)
    }

    fn check_request(headers: &[(&str, &str)]) -> Request<Body> {
        let mut builder = Request::builder().uri("/api/auth/check").method("GET");
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// 多用户关闭时必须返回 `mode = "single"`，且语义与上游 `auth::check` 完全一致。
    #[tokio::test]
    async fn single_user_mode_reports_mode_and_mirrors_upstream() {
        let (state, _dir) = web_state().await;

        // 未设密码 → setup_required = true（与上游一致，而非早期版本的谎报 authenticated）。
        let response = check(State(state.clone()), check_request(&[])).await.0;
        assert_eq!(response.mode, "single");
        assert!(!response.authenticated);
        assert!(!response.required);
        assert!(response.setup_required);
        assert!(response.user.is_none());

        // 设置了密码但无会话 → required = true, authenticated = false。
        *state.password_hash.write().await = Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string());
        let response = check(State(state.clone()), check_request(&[])).await.0;
        assert_eq!(response.mode, "single");
        assert!(!response.authenticated);
        assert!(response.required);
        assert!(!response.setup_required);

        // 持有合法会话 → authenticated = true。
        state.sessions.write().await.insert("tok-single".to_string());
        let response = check(State(state.clone()), check_request(&[("cookie", "dbx_session=tok-single")])).await.0;
        assert_eq!(response.mode, "single");
        assert!(response.authenticated);
        assert!(response.required);
    }

    /// 禁用密码（`DBX_DISABLE_PASSWORD=1`）时上游返回 `authenticated: true, required: false`。
    #[tokio::test]
    async fn single_user_mode_password_disabled_matches_upstream() {
        let (state, _dir) = web_state().await;
        let mut inner = Arc::try_unwrap(state).map_err(|_| ()).unwrap();
        inner.password_disabled = true;
        let state = Arc::new(inner);

        let response = check(State(state), check_request(&[])).await.0;
        assert_eq!(response.mode, "single");
        assert!(response.authenticated);
        assert!(!response.required);
        assert!(!response.setup_required);
    }

    /// 多用户启用且尚无用户 → setup_required = true, mode = "multi"。
    #[tokio::test]
    async fn multi_user_mode_requires_setup_when_no_users() {
        let (state, dir) = web_state().await;
        let store = crate::user_store_sqlite::SqliteUserStore::new(dir.path().join("dbx.db"));
        store.migrate().unwrap();
        let mut inner = Arc::try_unwrap(state).map_err(|_| ()).unwrap();
        inner.multi_user = Some(Arc::new(MultiUserState::new(Arc::new(store), None)));
        let state = Arc::new(inner);

        let response = check(State(state), check_request(&[])).await.0;
        assert_eq!(response.mode, "multi");
        assert!(!response.authenticated);
        assert!(response.required);
        assert!(response.setup_required);
    }

    /// 多用户启用、有用户但无会话 → required = true, setup_required = false。
    #[tokio::test]
    async fn multi_user_mode_requires_login_once_initialized() {
        let (state, dir) = web_state().await;
        let store = crate::user_store_sqlite::SqliteUserStore::new(dir.path().join("dbx.db"));
        store.migrate().unwrap();
        let hash = dbx_auth::PasswordHasher::hash("Str0ng!Passw0rd").unwrap();
        store.create_user("alice", &hash, Role::Admin).await.unwrap();

        let mut inner = Arc::try_unwrap(state).map_err(|_| ()).unwrap();
        inner.multi_user = Some(Arc::new(MultiUserState::new(Arc::new(store), None)));
        let state = Arc::new(inner);

        let response = check(State(state.clone()), check_request(&[])).await.0;
        assert_eq!(response.mode, "multi");
        assert!(!response.authenticated);
        assert!(response.required);
        assert!(!response.setup_required);
        assert!(response.user.is_none());

        // 建立会话后返回用户信息。
        let multi = state.multi_user.as_ref().unwrap();
        let user = multi.users.find_by_username("alice").await.unwrap().unwrap();
        let token = multi.sessions.create(&user.id, &user.username, user.role);
        let response = check(State(state), check_request(&[("cookie", &format!("dbx_session={token}"))])).await.0;
        assert_eq!(response.mode, "multi");
        assert!(response.authenticated);
        assert_eq!(response.user.as_ref().map(|u| u.username.as_str()), Some("alice"));
    }

    /// 回归：`auth_router()` 的路由表必须能成功构建。
    ///
    /// axum 0.8 要求路径参数写作 `{id}`，写成 `:id` 会在**构建 `Router` 时 panic**
    /// （`Path segments must not start with ':'`）。这类错误 `cargo check` 与普通
    /// 单测都发现不了——只有真正构建一次路由表才暴露；曾经它导致 Web 服务
    /// **启动即崩溃**（`/auth/multi/users/:id` 四个路由）。
    #[test]
    fn auth_router_builds_without_panicking() {
        let _router = auth_router();
    }
}
