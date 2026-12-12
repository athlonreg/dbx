import { afterEach, describe, expect, it } from "vitest";
import { applyAuthModeFromCheckResponse, authEndpoint, getAuthMode, isMultiUserMode, resetAuthMode } from "@/lib/auth/authMode";

afterEach(() => resetAuthMode());

describe("auth mode detection", () => {
  it("defaults to the upstream single-user mode before any probe", () => {
    expect(getAuthMode()).toBe("single");
    expect(isMultiUserMode()).toBe(false);
  });

  it('switches to multi only when the backend explicitly reports mode: "multi"', () => {
    for (const response of [
      { required: true, authenticated: false, setup_required: false, mode: "multi" },
      { mode: "multi", extra: 1 },
    ]) {
      resetAuthMode();
      expect(applyAuthModeFromCheckResponse(response)).toBe("multi");
      expect(isMultiUserMode()).toBe(true);
    }
  });

  it("stays on single for missing, mistyped or unknown mode values", () => {
    for (const response of [undefined, null, "multi", {}, { required: true, authenticated: true, setup_required: false }, { mode: "single" }, { mode: "MULTI" }, { mode: 1 }, { mode: true }, { mode: { value: "multi" } }]) {
      resetAuthMode();
      expect(applyAuthModeFromCheckResponse(response)).toBe("single");
      expect(isMultiUserMode()).toBe(false);
    }
  });

  it("returns to single when a later probe omits mode", () => {
    applyAuthModeFromCheckResponse({ mode: "multi" });
    expect(isMultiUserMode()).toBe(true);
    applyAuthModeFromCheckResponse({ required: true, authenticated: true, setup_required: false });
    expect(isMultiUserMode()).toBe(false);
  });

  describe("authEndpoint", () => {
    it("passes upstream paths through untouched in single-user mode", () => {
      for (const path of ["/api/auth/login", "/api/auth/setup", "/api/auth/logout", "/api/auth/change-password", "/api/auth/check", "/api/query/execute"]) {
        expect(authEndpoint(path)).toBe(path);
      }
    });

    it("maps login/setup/logout/change-password to /auth/multi/* in multi-user mode", () => {
      applyAuthModeFromCheckResponse({ mode: "multi" });
      expect(authEndpoint("/api/auth/login")).toBe("/api/auth/multi/login");
      expect(authEndpoint("/api/auth/setup")).toBe("/api/auth/multi/setup");
      expect(authEndpoint("/api/auth/logout")).toBe("/api/auth/multi/logout");
      expect(authEndpoint("/api/auth/change-password")).toBe("/api/auth/multi/password");
    });

    it("leaves paths without a multi equivalent on the upstream route", () => {
      applyAuthModeFromCheckResponse({ mode: "multi" });
      expect(authEndpoint("/api/auth/check")).toBe("/api/auth/check");
      expect(authEndpoint("/api/auth/captcha")).toBe("/api/auth/captcha");
      expect(authEndpoint("/api/connection/list")).toBe("/api/connection/list");
    });
  });
});
