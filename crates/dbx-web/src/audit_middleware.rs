//! Web 端审计中间件（二次开发接缝文件）。
//!
//! 把 [`dbx_audit`] 采集能力接进 `dbx-web` 的请求链路：对白名单内的
//! API 落一条 JSON 行审计事件。挂载方式（`main.rs`，与鉴权中间件同层链）：
//!
//! ```ignore
//! .layer(middleware::from_fn_with_state(web_state.clone(), audit_middleware::audit))
//! ```
//!
//! # 在链路中的位置
//!
//! ```text
//! migration_gate ─▶ demo_mode_gate ─▶ auth（鉴权，注入 owner）
//!                                        │
//!                                        ▼
//!                                   audit（本模块，读 owner 落审计）
//!                                        │
//!                                        ▼
//!                                   业务处理器
//! ```
//!
//! 审计必须在鉴权**之后**：这样才能拿到已认证的用户身份（user_id / username /
//! role），而不是把匿名请求也记成某人的操作。
//!
//! # 记录什么 / 不记录什么
//!
//! - 范围由 [`dbx_audit::is_audited_action`] 判定：写操作默认全记录，只排除
//!   确定只读的路径；敏感读（`export/`、`cloud-sync/` 等）额外纳入。
//! - 请求体**永不记录**：其中可能含密码、密钥、SQL 字面量。只记方法、路径、
//!   状态码、耗时、来源 IP。
//! - **例外**：登录类端点（`auth/login`、`auth/setup` 及其多用户版本）在认证
//!   失败时也会记录，且会从请求体中**只取 `username`**——否则"登录失败"这类
//!   最需要留痕的事件将永远无法记录（失败意味着没有会话）。密码永不读取。
//! - 单条事件写入是「尽力而为」：审计 sink 的内部 channel 满时丢弃并计数，
//!   **绝不阻塞业务请求**。审计可用性不得成为业务可用性的前置条件。

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use dbx_audit::AuditEvent;

use crate::state::WebState;

/// 未认证但在审计范围内的端点：登录/初始化。请求体**只从中取用户名**，
/// 密码永不读取、永不落盘。
fn unaudited_identity_endpoint(method: &str, suffix: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        && matches!(suffix, "auth/login" | "auth/multi/login" | "auth/setup" | "auth/multi/setup")
}

/// 归一化后的路径后缀是否属于登录类端点（用于触发"未认证也记录"路径）。
fn is_login_endpoint(method: &str, suffix: &str) -> bool {
    method.eq_ignore_ascii_case("POST") && matches!(suffix, "auth/login" | "auth/multi/login")
}

/// 从 JSON 请求体中**只**取 `username` 字段。
///
/// 刻意不用 `Json<T>` 提取器解整个结构体：审计只需要"谁在尝试"，读取其它字段
/// （尤其是 `password`）会平白扩大敏感数据的暴露面。这里只做最小解析，
/// 遇到任何非 JSON / 非法 UTF-8 一律视为匿名。
fn extract_username(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let username = value.get("username")?.as_str()?.trim();
    if username.is_empty() || username.len() > 128 {
        return None;
    }
    Some(username.to_string())
}

/// 从已认证会话取用户信息；未认证时返回 `None`（不记录）。
struct Actor {
    user_id: String,
    username: String,
    role: String,
}

fn current_actor(state: &WebState, headers: &axum::http::HeaderMap) -> Option<Actor> {
    let multi = state.multi_user.as_ref()?;
    let token = crate::auth::session_token_from_headers(headers)?;
    let session = multi.sessions.touch(&token)?;
    Some(Actor { user_id: session.user_id, username: session.username, role: session.role.as_str().to_string() })
}

/// 从代理头推断客户端 IP。
///
/// 这里刻意**不用** `ConnectInfo<SocketAddr>`：上游以 `axum::serve(listener, app)`
/// 启动，未挂 `into_make_service_with_connect_info`，注入该提取器会让请求直接
/// 500。改为读 `X-Forwarded-For` / `X-Real-IP`——真实部署都在反向代理之后，
/// 这反而是更有用的信号。
///
/// 注意：这两个头**可被伪造**，因此该值仅供审计留痕，**不得**用作任何
/// 访问控制决策的输入。
fn client_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        // X-Forwarded-For 形如 "client, proxy1, proxy2"，取最左（原始客户端）。
        if let Some(first) = forwarded.split(',').next() {
            let first = first.trim();
            if !first.is_empty() {
                return Some(first.to_string());
            }
        }
    }
    headers.get("x-real-ip").and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

/// 审计中间件。
///
/// 只在白名单路径上采集，且只对已认证请求记录。
pub async fn audit(State(state): State<Arc<WebState>>, req: Request<axum::body::Body>, next: Next) -> Response {
    // 未启用审计（未启动 sink）时零开销直通。
    let Some(sink) = state.audit.as_ref().cloned() else {
        return next.run(req).await;
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query_len = req.uri().query().map(|q| q.len()).unwrap_or(0);

    // 归一化路径：去掉 public_base_path 与 /api 前缀，得到与规则同构的后缀。
    let suffix = crate::auth::middleware_api_path_suffix(&path, &state.public_base_path).unwrap_or("").to_string();

    // 不在审计范围内的直接放行，且**不读取请求体**（避免为无关请求付出解析成本）。
    if !dbx_audit::is_audited_action(method.as_str(), &suffix) {
        return next.run(req).await;
    }

    let actor = current_actor(&state, req.headers());
    let ip = client_ip(req.headers());
    let identity_attempt = unaudited_identity_endpoint(method.as_str(), &suffix);
    let login_attempt = is_login_endpoint(method.as_str(), &suffix);
    let start = Instant::now();

    // 登录类端点需要读请求体，以便在**认证失败**时仍能记下尝试的用户名。
    // 全程只取 `username`：不落密码、不落请求体原文。
    let (response, attempted_username) = if identity_attempt {
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
            Ok(bytes) => bytes,
            Err(_) => axum::body::Bytes::new(),
        };
        let username = extract_username(&bytes);
        let rebuilt = Request::from_parts(parts, axum::body::Body::from(bytes));
        (next.run(rebuilt).await, username)
    } else {
        (next.run(req).await, None)
    };

    let status = response.status().as_u16();
    let outcome = if response.status().is_success() {
        "ok"
    } else if response.status() == StatusCode::FORBIDDEN || response.status() == StatusCode::UNAUTHORIZED {
        "denied"
    } else {
        "error"
    };

    // 组装操作者身份：
    // - 已认证 → 用会话里的真实身份；
    // - 登录类端点未认证 → 记录"谁在尝试登录"（user_id 标注为 attempt: 前缀，
    //   明确区别于真实用户 ID，避免后续统计把它们当成有效账号活动）。
    let (user_id, username, role) = match actor {
        Some(actor) => (actor.user_id, actor.username, actor.role),
        None if identity_attempt => {
            let attempted = attempted_username.unwrap_or_else(|| "<unknown>".to_string());
            (format!("attempt:{attempted}"), attempted, String::new())
        }
        // 其它未认证请求不记录：宁可少记，不可错记。
        None => return response,
    };

    let mut event = AuditEvent::new(&username, &user_id, &suffix, outcome);
    event.role = role;
    event.method = Some(method.as_str().to_string());
    event.path = Some(path);
    event.status = Some(status);
    event.client_ip = ip;
    event.duration_ms = Some(start.elapsed().as_millis() as u64);
    // 不落 query string 原文（可能含令牌/敏感参数），只记其长度。
    if query_len > 0 {
        event.detail = Some(serde_json::json!({ "query_len": query_len }));
    }
    if login_attempt {
        // 仅标记事件类别，不含任何凭据。
        event.target_type = Some("session".to_string());
    }

    sink.record(event);
    response
}
