import { it, expect } from "vitest";
import { week, streamAddress } from "./trend";
it("includes leap day and uses UTC boundaries", () => {
  const days = week(Date.parse("2024-03-02T00:01:00+05:30"));
  expect(days).toHaveLength(7);
  expect(days.slice(-2)).toEqual(["2024-02-29", "2024-03-01"]);
});
it("chooses the matching socket protocol without putting credentials in URLs", () => {
  expect(streamAddress("https://example.com")).toBe(
    "wss://example.com/api/v1/stream",
  );
  expect(streamAddress("http://127.0.0.1:8765")).toBe(
    "ws://127.0.0.1:8765/api/v1/stream",
  );
});
