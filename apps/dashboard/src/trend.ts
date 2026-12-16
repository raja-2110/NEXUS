export function week(through = Date.now()) {
  return Array.from({ length: 7 }, (_, i) =>
    new Date(through - (6 - i) * 86400000).toISOString().slice(0, 10),
  );
}
export function streamAddress(origin: string) {
  return new URL("/api/v1/stream", origin.replace(/^http/, "ws")).href;
}
