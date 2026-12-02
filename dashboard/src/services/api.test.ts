import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";

describe("dashboard API client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends the signed-in token and parses live backend responses", async () => {
    vi.stubGlobal("localStorage", { getItem: () => "session-token" });
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ status: "healthy" }), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api<{ status: string }>("/api/v1/health")).resolves.toEqual({ status: "healthy" });
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe("Bearer session-token");
  });

  it("surfaces API errors instead of fabricating successful data", async () => {
    vi.stubGlobal("localStorage", { getItem: () => null });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ detail: "No trained model artifact is configured." }), { status: 503 }),
    ));

    await expect(api("/api/v1/models/performance")).rejects.toThrow(
      "No trained model artifact is configured.",
    );
  });
});
