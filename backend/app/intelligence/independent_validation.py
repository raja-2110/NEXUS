import hashlib
import json
import zipfile
from pathlib import Path


UCI_327_PAGE = "https://archive.ics.uci.edu/dataset/327/phishing+websites"
UCI_327_ARCHIVE = "https://archive.ics.uci.edu/static/public/327/phishing+websites.zip"
UCI_327_LICENSE = "CC BY 4.0"
NEXUS_FEATURE_MANIFEST = "nexus-url-feature-manifest-v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_candidate(dataset_path: Path) -> dict:
    path = Path(dataset_path)
    digest = sha256_file(path)
    arff_members = []
    with zipfile.ZipFile(path) as archive:
        arff_members = [
            member.filename
            for member in archive.infolist()
            if not member.is_dir() and member.filename.lower().endswith(".arff")
        ]
    compatibility = [
        {"feature": "url_length", "status": "INCOMPATIBLE", "reason": "The independent archive has no raw URLs; coded feature values cannot be mapped to character length."},
        {"feature": "hostname_length", "status": "UNAVAILABLE", "reason": "No raw hostname is preserved."},
        {"feature": "subdomain_count", "status": "INCOMPATIBLE", "reason": "No exact subdomain count; only a coded aggregate feature is present."},
        {"feature": "query_parameter_count", "status": "UNAVAILABLE", "reason": "No raw query or URL is preserved."},
        {"feature": "https", "status": "INCOMPATIBLE", "reason": "SSL-final-state is not equivalent to the observed HTTPS scheme."},
        {"feature": "punycode", "status": "UNAVAILABLE", "reason": "No raw hostname is preserved."},
        {"feature": "suspicious_tld", "status": "UNAVAILABLE", "reason": "No raw hostname/TLD is preserved."},
        {"feature": "brand_similarity", "status": "UNAVAILABLE", "reason": "No raw hostname is preserved."},
        {"feature": "embedded_credentials", "status": "UNAVAILABLE", "reason": "No raw URL/authority is preserved."},
        {"feature": "ip_address_host", "status": "INCOMPATIBLE", "reason": "The archive has a binary aggregate IP-address feature, not a raw IP-host indicator with identical semantics."},
    ]
    evaluation_permitted = False
    reason = (
        "Reliable independent evaluation is not possible: UCI 327 does not preserve raw URLs or the exact "
        "NEXUS 10-feature definitions. Supplying coded aggregate fields or zero placeholders would fabricate "
        "feature values and invalidate the load-the-same-artifact requirement."
    )
    return {
        "dataset": {
            "name": "UCI Phishing Websites",
            "id": 327,
            "source": UCI_327_PAGE,
            "archive": UCI_327_ARCHIVE,
            "license": UCI_327_LICENSE,
            "acquisition_date": "2026-12-02",
            "archive_sha256": digest,
            "preserved_original": str(path),
            "arff_members": arff_members,
            "collection_methodology": "Older UCI phishing website feature collection using PhishTank, MillerSmiles, and Google search operators.",
            "known_instance_count": 11055,
        },
        "feature_manifest_version": NEXUS_FEATURE_MANIFEST,
        "feature_compatibility": compatibility,
        "evaluation": {
            "performed": False,
            "reason": reason,
            "model_retrained": False,
            "model_modified": False,
            "metrics": None,
            "domain_overlap": None,
            "duplicate_urls": None,
            "label_conflicts": None,
            "feature_distribution_shift": None,
        },
    }
