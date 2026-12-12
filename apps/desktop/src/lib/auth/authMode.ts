/**
 * Web 端认证模式探测。
 *
 * 后端在 `GET /api/auth/check` 的响应里附带 `mode` 字段：
 * - `"single"` —— 上游单密码模式（未启用多用户）；
 * - `"multi"`  —— 二次开发的多用户模式。
 *
 * 这里刻意做成"**默认 single**"：任何未显式声明 `mode: "multi"` 的响应
 * （包括旧版后端、字段缺失、类型异常、网络失败）都会停留在上游行为，
 * 保证桌面端与未打补丁的 Web 端不受影响。
 *
 * 该模块只保存"当前会话探测到的模式"，不做持久化——刷新页面后由
 * `checkStartupAuthentication()` 重新探测。
 */

export type AuthMode = "single" | "multi";

let currentMode: AuthMode = "single";

/** 读取当前认证模式（未探测或探测失败时恒为 `"single"`）。 */
export function getAuthMode(): AuthMode {
  return currentMode;
}

export function isMultiUserMode(): boolean {
  return currentMode === "multi";
}

/**
 * 从 `/api/auth/check` 的响应体解析并记录模式。
 *
 * 仅在字段**明确等于字符串 `"multi"`** 时切换到多用户模式；其余一律保持
 * `"single"`，避免后端字段拼写/类型异常导致前端误判。
 */
export function applyAuthModeFromCheckResponse(result: unknown): AuthMode {
  if (result && typeof result === "object" && (result as { mode?: unknown }).mode === "multi") {
    currentMode = "multi";
  } else {
    currentMode = "single";
  }
  return currentMode;
}

/** 供测试使用：重置为上游默认模式。 */
export function resetAuthMode(): void {
  currentMode = "single";
}

/**
 * 把上游的单用户端点路径映射到当前模式对应的路径。
 *
 * 传入形如 `"/api/auth/login"` 的上游路径，多用户模式下返回其
 * `/api/auth/multi/...` 版本；单用户模式下原样返回。
 *
 * 目前仅 `login` / `setup` / `logout` / `change-password` 有对应端点。
 * `check` / `captcha` 复用上游路径（多用户侧同样挂在 `/auth/*` 下，
 * 或由后端 `/api/auth/check` 自动分流）。
 */
const MULTI_ENDPOINT_OVERRIDES: Record<string, string> = {
  "/api/auth/login": "/api/auth/multi/login",
  "/api/auth/setup": "/api/auth/multi/setup",
  "/api/auth/logout": "/api/auth/multi/logout",
  "/api/auth/change-password": "/api/auth/multi/password",
};

export function authEndpoint(upstreamPath: string): string {
  if (currentMode !== "multi") return upstreamPath;
  return MULTI_ENDPOINT_OVERRIDES[upstreamPath] ?? upstreamPath;
}
