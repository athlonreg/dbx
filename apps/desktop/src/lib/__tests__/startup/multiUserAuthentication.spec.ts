// @vitest-environment happy-dom
//
// 二次开发新增：多用户模式下的启动认证分流。
// 放在独立文件，避免改动上游既有的 `startupAuthentication.spec.ts`。

import { afterEach, describe, expect, it, vi } from "vitest";
import { checkStartupAuthentication, logoutWeb } from "@/lib/startup/startupAuthentication";
import { resetAuthMode } from "@/lib/auth/authMode";

afterEach(() => {
  vi.unstubAllGlobals();
  resetAuthMode();
});

describe("multi-user startup authentication routing", () => {
  it('routes logout to /api/auth/multi/logout after a mode: "multi" probe', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ required: true, authenticated: true, setup_required: false, mode: "multi" }) });
    vi.stubGlobal("fetch", fetchMock);
    await checkStartupAuthentication();
    fetchMock.mockClear();
    await logoutWeb();
    expect(fetchMock).toHaveBeenCalledWith("/api/auth/multi/logout", { method: "POST", credentials: "same-origin" });
  });

  it("keeps logout on the upstream endpoint when the probe reports single mode", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ required: true, authenticated: true, setup_required: false, mode: "single" }) });
    vi.stubGlobal("fetch", fetchMock);
    await checkStartupAuthentication();
    fetchMock.mockClear();
    await logoutWeb();
    expect(fetchMock).toHaveBeenCalledWith("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  });

  it("keeps logout on the upstream endpoint when mode is absent", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ required: true, authenticated: false, setup_required: false }) });
    vi.stubGlobal("fetch", fetchMock);
    await checkStartupAuthentication();
    fetchMock.mockClear();
    await logoutWeb();
    expect(fetchMock).toHaveBeenCalledWith("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  });
});
