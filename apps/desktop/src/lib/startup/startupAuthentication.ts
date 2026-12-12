import { apiUrl } from "@/lib/common/webPath";
import { applyAuthModeFromCheckResponse, authEndpoint } from "@/lib/auth/authMode";

export interface StartupAuthentication {
  required: boolean;
  authenticated: boolean;
  setup_required: boolean;
}

export async function checkStartupAuthentication(signal?: AbortSignal): Promise<StartupAuthentication> {
  const response = await fetch(apiUrl("/api/auth/check"), { credentials: "same-origin", signal });
  if (!response.ok) throw new Error("AUTH_CHECK_FAILED");
  const result: unknown = await response.json();
  if (!result || typeof result !== "object" || !("required" in result) || !("authenticated" in result) || typeof result.required !== "boolean" || typeof result.authenticated !== "boolean") {
    throw new Error("AUTH_CHECK_FAILED");
  }
  // 记录后端报告的模式（`"multi"` / `"single"`），供后续 login/logout/改密端点分流。
  // 字段缺失或异常时 `applyAuthModeFromCheckResponse` 会保持上游单用户行为。
  applyAuthModeFromCheckResponse(result);
  return {
    required: result.required,
    authenticated: result.authenticated,
    setup_required: "setup_required" in result && result.setup_required === true,
  };
}

export async function logoutWeb(): Promise<void> {
  const response = await fetch(apiUrl(authEndpoint("/api/auth/logout")), {
    method: "POST",
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw new Error("AUTH_LOGOUT_FAILED");
  }
}
