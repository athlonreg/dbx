//! 审计范围判定。
//!
//! # 为什么不是「白名单」
//!
//! 早期实现用一份**手写白名单**（36 个路径后缀）。它有三类系统性缺陷：
//!
//! 1. **与实际 API 面对不上**：白名单里 21 条（如 `connection/create`、
//!    `connection/update`、`connection/delete`）在 `main.rs` 中**根本没有对应路由**
//!    ——真实的保存接口是 `connection/save`。写的时候靠猜，就会持续猜错。
//! 2. **命名风格不一致**：白名单用下划线（`sql_file/execute`、`app_settings/save`），
//!    而真实路由是连字符（`sql-file/execute`、`app-settings/...`），永远匹配不上。
//! 3. **维护成本随上游增长**：上游每新增一个写接口都要手动补白名单，漏了就静默失效。
//!
//! 改为**按语义判定**：写操作（非 GET/HEAD）默认全部审计，只排除**确定只读**的
//! 路径形态；敏感读（导出等）额外纳入。上游新增写接口会**自动**被覆盖。
//!
//! # 判定顺序（顺序即语义，不可调换）
//!
//! 1. 命中 [`SENSITIVE_READ_PREFIXES`] → 审计。必须先于只读词表：`export/query-result`
//!    虽然走 `POST`，但它是数据外带通道。
//! 2. `GET`/`HEAD` → 不审计（敏感读已在第 1 步拦下）。
//! 3. 命中 [`EXPLICIT_WRITE_SEGMENTS`] → 审计。兜住"段名像只读、实为写"的接口
//!    （如 `redis/list-remove` 删的是 Redis 列表元素，不是列表查询）。
//! 4. 一级命名空间在 [`FORCE_AUDIT_NAMESPACES`]（`auth`）→ 审计。账户安全操作
//!    末段常是只读词（`{id}/status`），不能交给只读词表。
//! 5. 一级命名空间在 [`READ_ONLY_NAMESPACES`] → 跳过（纯读取控制面）。
//! 6. 末段命中只读词（[`READ_ONLY_SEGMENTS`] / [`READ_ONLY_SEGMENT_PREFIXES`]）→ 跳过。
//! 7. 其余 → 审计。
//!
//! 第 5、6 步的"只读词表"是本模块**唯一的经验成分**，因此配套
//! `classification_matches_real_route_surface` 测试：它解析 `dbx-web` 的真实路由表，
//! 断言"含明确写动词的路径一律被审计"，防止词表误伤写接口。

/// 纯读取的一级命名空间：只提供读取/元数据/无副作用的解析能力。
const READ_ONLY_NAMESPACES: &[&str] =
    &["dialect", "changelog", "salesforce", "events", "general", "layout", "version", "mcp", "system", "task-runs"];

/// 末段以这些前缀开头 → 只读。
///
/// 覆盖上游"把动词放在段首"的命名习惯：`build-*-sql`（只生成 SQL 文本）、
/// `list-*`、`describe-*`、`test-*`、`get-*` 等。
const READ_ONLY_SEGMENT_PREFIXES: &[&str] = &[
    "build-",
    "generate-",
    "render-",
    "preview-",
    "describe-",
    "inspect-",
    "list-",
    "get-",
    "load-",
    "search-",
    "check-",
    "test-",
    "validate-",
    "count-",
    "stats-",
    "info-",
    "metadata-",
    "find-",
    "aggregate",
    "query-",
    "read-",
    "scan-",
    "resolve-",
    "lookup-",
    "detect-",
    "collect-",
    "capabilities",
    "supports-",
    "prepare-",
    "analyze-",
    "understand-",
    "estimate-",
    "plan-",
    "diff-",
    "review-",
    "rewrite-",
    "preflight-",
    "quote-",
    "progress-",
    "explain",
];

/// 末段恰为这些词 → 只读。
const READ_ONLY_SEGMENTS: &[&str] = &[
    "list",
    "get",
    "load",
    "search",
    "preview",
    "describe",
    "inspect",
    "status",
    "scan",
    "read",
    "check",
    "test",
    "exists",
    "count",
    "stats",
    "summary",
    "info",
    "parameters",
    "quote",
    "peek",
    "fetch",
    "resolve",
    "lookup",
    "detect",
    "collect",
    "installed",
    "dialects",
    "templates",
    "formats",
    "types",
    "drivers",
    "plugins",
    "namespaces",
    "topics",
    "keys",
    "values",
    "fields",
    "schema",
    "tables",
    "columns",
    "indexes",
    "aggregate",
    "explain",
];

/// 段名看似只读、实则会改变状态的接口，强制审计。
///
/// - `redis/list-remove`：删除 Redis 列表元素（不是"列出移除项"）。
/// - `*-find-one-and-update|delete|replace`：MongoDB 的原子写。
/// - `mq/topics/unload`：卸载 topic。
const EXPLICIT_WRITE_SEGMENTS: &[&str] = &[
    "list-remove",
    "list-insert",
    "list-set",
    "list-push",
    "unload",
    "find-one-and-update",
    "find-one-and-delete",
    "find-one-and-replace",
];

/// 强制审计的一级命名空间。
///
/// `auth` 域涵盖登录、初始化管理员、建号、改密、启用/停用等**账户安全操作**。
/// 这些路径的末段常是只读词（`{id}/status`、`{id}/password`），若交给只读词表
/// 判定会被误跳过——账户管理恰恰是最需要留痕的地方，故在此强制审计。
const FORCE_AUDIT_NAMESPACES: &[&str] = &["auth"];

/// 敏感读：即使是 `GET` 也要审计（数据外带通道）。
const SENSITIVE_READ_PREFIXES: &[&str] = &["export/", "cloud-sync/", "migration/", "database-backups/"];

/// 判断一次请求是否需要审计。
///
/// `method` 为 HTTP 方法，`api_suffix` 为**去掉 `/api` 前缀后**的路径后缀
/// （与 `dbx_web::auth::middleware_api_path_suffix` 的归一化结果一致）。
pub fn is_audited_action(method: &str, api_suffix: &str) -> bool {
    let suffix = api_suffix.trim_matches('/');
    if suffix.is_empty() {
        return false;
    }

    // 0) 敏感读前缀优先：与方法是 GET 还是 POST 无关（如 `export/query-result`
    //    也走 POST，但它是数据外带通道）。必须先于只读词表判定。
    if SENSITIVE_READ_PREFIXES.iter().any(|prefix| suffix.starts_with(prefix)) {
        return true;
    }

    // 1) 其余读方法不审计。
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return false;
    }

    let namespace = suffix.split('/').next().unwrap_or("");
    let segment = suffix.rsplit('/').next().unwrap_or("");

    // 2) 显式写操作优先于只读词表。
    if EXPLICIT_WRITE_SEGMENTS.contains(&segment) {
        return true;
    }

    // 3) 认证域：账户安全操作强制审计。
    if FORCE_AUDIT_NAMESPACES.contains(&namespace) {
        return true;
    }

    // 4) 纯读取命名空间。
    if READ_ONLY_NAMESPACES.contains(&namespace) {
        return false;
    }

    // 5) 只读段名。
    if READ_ONLY_SEGMENTS.contains(&segment) {
        return false;
    }
    if READ_ONLY_SEGMENT_PREFIXES.iter().any(|prefix| segment.starts_with(prefix)) {
        return false;
    }

    // 6) 默认：写操作，审计。
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_write_endpoints() {
        assert!(is_audited_action("POST", "connection/save"));
        assert!(is_audited_action("POST", "query/execute-script"));
        assert!(is_audited_action("POST", "redis/execute-command"));
        assert!(is_audited_action("POST", "mongo/drop-database"));
        assert!(is_audited_action("POST", "mq/topics/delete"));
        assert!(is_audited_action("POST", "nacos/configs/publish"));
        assert!(is_audited_action("DELETE", "plugins/repositories/remove"));
        assert!(is_audited_action("PUT", "app-settings/update"));
    }

    #[test]
    fn audits_multi_user_endpoints() {
        // 二次开发新增端点：登录/初始化/建号/改密都必须留痕。
        assert!(is_audited_action("POST", "auth/multi/login"));
        assert!(is_audited_action("POST", "auth/multi/setup"));
        assert!(is_audited_action("POST", "auth/multi/logout"));
        assert!(is_audited_action("POST", "auth/multi/password"));
        assert!(is_audited_action("POST", "auth/multi/users"));
        assert!(is_audited_action("DELETE", "auth/multi/users/u_1"));
        assert!(is_audited_action("POST", "auth/multi/users/u_1/password"));
        assert!(is_audited_action("POST", "auth/multi/users/u_1/status"));
        assert!(is_audited_action("POST", "auth/multi/users/u_1/role"));
    }

    #[test]
    fn skips_read_only_endpoints() {
        assert!(!is_audited_action("GET", "connection/list"));
        assert!(!is_audited_action("GET", "history/list"));
        assert!(!is_audited_action("GET", "schema/tables"));
        assert!(!is_audited_action("GET", "auth/check"));
        // 只读控制面（即使是 POST —— 上游不少只读接口用 POST 传参）。
        assert!(!is_audited_action("POST", "connection/test"));
        assert!(!is_audited_action("POST", "connection/parameters"));
        assert!(!is_audited_action("POST", "query/build-create-table-sql"));
        assert!(!is_audited_action("POST", "mongo/find-documents"));
        assert!(!is_audited_action("POST", "mq/exchanges/list"));
    }

    #[test]
    fn audits_sensitive_reads_even_when_get() {
        assert!(is_audited_action("GET", "export/database/download/e_1"));
        assert!(is_audited_action("GET", "export/table/progress/e_1"));
        assert!(is_audited_action("GET", "cloud-sync/snippet/download"));
        assert!(is_audited_action("POST", "export/query-result"));
    }

    #[test]
    fn explicit_writes_win_over_read_only_words() {
        // `redis/list-remove` 删的是列表元素，段名却以 `list-` 开头。
        assert!(is_audited_action("POST", "redis/list-remove"));
        // MongoDB 原子写：段名含 `find-one`。
        assert!(is_audited_action("POST", "mongo/find-one-and-delete"));
        assert!(is_audited_action("POST", "mongo/find-one-and-update"));
        assert!(is_audited_action("POST", "mongo/find-one-and-replace"));
        assert!(is_audited_action("POST", "mq/topics/unload"));
    }

    #[test]
    fn empty_suffix_is_never_audited() {
        assert!(!is_audited_action("POST", ""));
        assert!(!is_audited_action("GET", "/"));
    }

    /// 对照 `dbx-web` 的真实路由表校验词表：**含明确写动词的路径一律被审计**。
    ///
    /// 这是本模块唯一的经验成分（只读词表）的护栏。词表若误伤写接口，
    /// 该测试会指名道姓地失败，而不是让审计在生产里静默漏记。
    ///
    /// 路由表直接读 `crates/dbx-web/src/main.rs`，与运行期同源。
    #[test]
    fn classification_matches_real_route_surface() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let main_rs = std::path::Path::new(manifest_dir).join("../dbx-web/src/main.rs");
        let source = std::fs::read_to_string(&main_rs)
            .unwrap_or_else(|error| panic!("无法读取 {}: {error}", main_rs.display()));

        // 抓取 `.route("<path>", <method>(` 形态，得到 (路径, 方法)。
        let needle = ".route(\"";
        let mut checked = 0usize;
        let mut violations: Vec<String> = Vec::new();

        for rest in source.split(needle).skip(1) {
            let Some(path_end) = rest.find('"') else { continue };
            let path = &rest[..path_end];
            let after = &rest[path_end + 1..];
            // 之后应形如 `, post(` / `, get(` / `, delete(` / `, put(`
            let Some(comma) = after.find(',') else { continue };
            let tail = after[comma + 1..].trim_start();
            let method: String = tail.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
            if method.is_empty() {
                continue;
            }
            let suffix = path.trim_start_matches('/');
            if suffix.is_empty() {
                continue;
            }
            checked += 1;

            // 只校验读方法之外的、且明显是写操作的路径。
            if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
                continue;
            }
            let lower = suffix.to_ascii_lowercase();
            let looks_write = WRITE_VERBS.iter().any(|verb| lower.contains(verb));
            let looks_read = READ_HINTS.iter().any(|hint| lower.contains(hint));
            let audited = is_audited_action(&method, suffix);
            if looks_write && !looks_read && !audited {
                violations.push(format!("{method} {suffix}"));
            }
        }

        assert!(checked > 500, "路由解析疑似失效，仅解析到 {checked} 条");
        assert!(violations.is_empty(), "以下写操作未被审计（只读词表误伤）：\n  {}", violations.join("\n  "));
    }

    /// 明确的写动词（出现即应为写操作）。
    const WRITE_VERBS: &[&str] = &[
        "save",
        "create",
        "delete",
        "remove",
        "drop",
        "alter",
        "truncate",
        "install",
        "uninstall",
        "upload",
        "rename",
        "restore",
        "reset",
        "change",
        "unlock",
        "acquire",
        "release",
        "apply",
        "put-row",
        "restart",
        "reinstall",
        "revoke",
        "grant",
        "purge",
        "commit",
        "rollback",
        "abort",
        "kill",
        "disable",
        "enable",
        "unbind",
        "publish",
        "replace",
        "forget",
        "migrat",
        "snapshot",
        "disconnect",
        "transfer",
        "execute-command",
        "execute-script",
    ];

    /// 这些词出现说明是只读/纯计算接口，允许不被审计。
    const READ_HINTS: &[&str] = &[
        "build-",
        "generate-",
        "preview",
        "describe",
        "inspect",
        "list",
        "test",
        "check",
        "validate",
        "count-",
        "stats",
        "info",
        "metadata",
        "find-",
        "aggregate",
        "read",
        "scan",
        "resolve",
        "lookup",
        "detect",
        "collect",
        "capabilities",
        "supports-",
        "prepare-",
        "analyze-",
        "plan",
        "diff",
        "review",
        "rewrite",
        "preflight",
        "quote",
        "explain",
        "understand-",
        "estimate-",
        "start-timeout",
    ];
}
