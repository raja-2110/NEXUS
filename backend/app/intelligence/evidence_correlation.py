from datetime import datetime, timezone


def correlate_evidence(
    url_analysis: dict,
    certificate: dict | None,
    model_prediction: dict | None = None,
) -> dict:
    reputation = url_analysis.get("reputation", {}) or {}
    threat_status = url_analysis.get("threat_status", "unknown")
    certificate = certificate or {
        "status": "UNKNOWN",
        "issuer": None,
        "subject_alt_names": [],
        "not_after": None,
        "revocation_status": "UNKNOWN",
        "error": "Certificate inspection was not performed.",
    }

    classification = url_analysis.get("classification", "unknown")
    if threat_status == "confirmed_malicious":
        recommended_action = "Do not enter information or download files; verify through an independent trusted source."
    elif classification in {"high_risk", "suspicious"} or (
        model_prediction and model_prediction.get("prediction") == "malicious"
    ):
        recommended_action = "Treat this assessment cautiously, verify the exact domain, and avoid sensitive actions until evidence is reviewed."
    elif certificate.get("status") in {"EXPIRED", "NOT_YET_VALID", "HOSTNAME_MISMATCH", "CHAIN_INVALID", "SELF_SIGNED"}:
        recommended_action = "Do not rely on this certificate; verify the site, issuer, and exact hostname through a trusted source."
    else:
        recommended_action = "No confirmed malicious evidence was found in the available sources; continue to verify identity and avoid sensitive input if unexpected."

    return {
        "assessment_timestamp": datetime.now(timezone.utc).isoformat(),
        "overall_risk_classification": classification,
        "url_heuristics": {
            "classification": classification,
            "risk_score": url_analysis.get("risk_score"),
            "confidence": url_analysis.get("confidence"),
            "confidence_basis": url_analysis.get("confidence_basis"),
            "indicators": url_analysis.get("indicators", []),
            "evidence": url_analysis.get("evidence", []),
        },
        "model_prediction": model_prediction,
        "threat_provider": {
            "status": threat_status,
            "reputation": reputation,
            "findings": [
                indicator for indicator in url_analysis.get("indicators", [])
                if indicator.startswith("threat_provider_")
            ],
        },
        "certificate": certificate,
        "unknown_or_unavailable_evidence": {
            "unknown_reputation": reputation.get("status") == "unknown",
            "certificate_unavailable": certificate.get("status") in {"UNKNOWN", "UNAVAILABLE"},
            "revocation_status": certificate.get("revocation_status", "UNKNOWN"),
        },
        "recommended_user_action": recommended_action,
    }
