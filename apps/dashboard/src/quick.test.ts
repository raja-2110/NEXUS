import { it, expect } from "vitest";
import { quickCheck } from "../../shared/quick";
it("retains only an origin and signals", () => {
  const result = quickCheck(
    "http://person:secret@127.0.0.1/secret?secret=1#secret",
  );
  expect(result.target).toBe("http://127.0.0.1");
  expect(result.score).toBe(45);
  expect(JSON.stringify(result)).not.toContain("secret");
});
it.each([
  "file:///a",
  "data:text/plain,foo",
  "javascript:foo",
  "https:///x",
  "https://x:0",
  "https://.",
  "https://bad_host",
  "https://foo..com",
  "http://a b",
])("rejects %s", (url) => {
  expect(() => quickCheck(url)).toThrow();
});
it("handles normalized hosts and IPv6", () => {
  expect(quickCheck("https://bücher.example").score).toBe(10);
  expect(quickCheck("https://[::1]").score).toBe(20);
  expect(quickCheck("https://example.org").reasons).toEqual([]);
});
it("distinguishes a misleading subdomain from a real brand and ignores query @ signs", () => {
  expect(
    quickCheck("https://paypal.com.example.org").score,
  ).toBeGreaterThanOrEqual(50);
  expect(
    quickCheck("https://www.paypal.com?email=user@example.org").score,
  ).toBe(0);
  expect(quickCheck("https://notpaypal.com.example.org").score).toBe(0);
  expect(quickCheck("https://www.google.com.au").score).toBe(0);
});
