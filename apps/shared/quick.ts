// No storage, fetch, browser history, provider calls or reputation inference.
export function quickCheck(raw: string) {
  const value = raw.trim();
  if (
    value.length > 4096 ||
    !/^https?:\/\/[^/]/i.test(value) ||
    /[\s\\\x00-\x1f\x7f]/.test(value)
  )
    throw Error("Enter a full HTTP or HTTPS URL.");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw Error("Check the hostname and port.");
  }
  const host = url.hostname.replace(/\.$/, "");
  if (
    !host ||
    url.port === "0" ||
    (!host.startsWith("[") &&
      (host.length > 253 ||
        host
          .split(".")
          .some(
            (label) =>
              !/^([a-z0-9]|[a-z0-9][a-z0-9-]{0,61}[a-z0-9])$/i.test(label),
          )))
  )
    throw Error("Check the hostname and port.");
  // Only compare a complete leading domain-like path segment. Never return path text.
  const path = url.pathname.replace(/%([0-9a-f]{2})/gi, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
  const named =
    /^\/+((?:www\.)?(?:google|microsoft|paypal|apple|amazon|github)\.com)(?:\/|$)/i
      .exec(path)?.[1]
      .toLowerCase()
      .replace(/^www\./, "");
  const pathAdvisory = Boolean(
    named && host !== named && !host.endsWith("." + named),
  );
  const reasons: { text: string; points: number }[] = [];
  function flag(text: string, points: number) {
    reasons.push({ text, points });
  }
  if (url.protocol === "http:") flag("Unencrypted HTTP", 10);
  if (value.split("/")[2].split(/[?#]/)[0].includes("@"))
    flag("Embedded user information", 15);
  if (host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host))
    flag("Literal IP address", 20);
  else {
    if (
      /(?:^|\.)(?:google|microsoft|paypal|apple|amazon|github)\.com\.[^.]+\./.test(
        host,
      )
    )
      flag("A familiar .com name appears before the actual domain", 50);
    if (host.includes("xn--")) flag("Internationalized domain", 10);
    if (host.split(".").length >= 5) flag("Many subdomains", 10);
    if (/login|verify|secure|wallet|password|account/.test(host))
      flag("Account-related word in hostname", 10);
  }
  if (value.length > 200) flag("Long URL", 10);
  const score = Math.min(
    100,
    reasons.reduce((sum, r) => sum + r.points, 0),
  );
  return {
    target: url.origin,
    pathAdvisory,
    score,
    reasons,
    severity:
      score >= 75
        ? "Critical"
        : score >= 50
          ? "High"
          : score >= 25
            ? "Caution"
            : "Unverified",
  };
}
