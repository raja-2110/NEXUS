export function localUrlAnalysis(url: string) {
  let parsed: URL;
  try { parsed = new URL(url); } catch {
    return { domain: "invalid", classification: "high_risk", risk_score: 100, explanation: "Invalid URL.", evidence: ["URL parsing failed."], indicators: ["invalid_url"] };
  }
  let score = 0;
  const evidence: string[] = [];
  const indicators: string[] = [];
  if (parsed.protocol !== "https:") { score += 20; evidence.push("The URL does not use HTTPS."); indicators.push("non_https"); }
  if (parsed.hostname.split(".").length > 4) { score += 15; evidence.push("The hostname has unusually deep subdomains."); indicators.push("deep_subdomains"); }
  if (/\b(paypal|apple|microsoft|google|amazon|bank)\b/.test(parsed.hostname)) { score += 20; evidence.push("The hostname contains a brand-like term."); indicators.push("brand_impersonation"); }
  for (const tld of [".zip", ".mov", ".xyz", ".top", ".click"]) if (parsed.hostname.endsWith(tld)) { score += 25; evidence.push("The TLD is commonly abused."); indicators.push("suspicious_tld"); }
  const classification = score >= 70 ? "high_risk" : score >= 35 ? "suspicious" : "low_risk";
  if (!evidence.length) evidence.push("No suspicious indicators were detected by limited local analysis.");
  return { domain: parsed.hostname, classification, risk_score: Math.min(score, 100), explanation: `Limited local analysis classified this site as ${classification.replace("_", " ")}.`, evidence, indicators };
}
