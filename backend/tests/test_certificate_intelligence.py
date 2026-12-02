import shutil
import socket
import socketserver
import ssl
import subprocess
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.intelligence import certificate_intelligence
from app.intelligence.certificate_intelligence import (
    inspect_url,
    resolve_public_addresses,
    validate_destination,
    _parse_openssl_date,
    derive_certificate_status,
    certificate_verification_failure_status,
)
from app.intelligence.evidence_correlation import correlate_evidence
from app.intelligence.independent_validation import validate_candidate


def test_certificate_destination_rejects_http_private_localhost_and_bad_ports():
    with pytest.raises(ValueError, match="only for HTTPS"):
        validate_destination("http://example.com")
    with pytest.raises(PermissionError):
        validate_destination("https://localhost")
    with pytest.raises(PermissionError):
        validate_destination("https://127.0.0.1")
    with pytest.raises(ValueError, match="not supported"):
        validate_destination("https://example.com:22")
    with pytest.raises(ValueError, match="Invalid hostname"):
        validate_destination("https://exa mple.com")


def test_dns_resolution_rejects_private_and_rebinding(monkeypatch):
    def private_result(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
    monkeypatch.setattr("socket.getaddrinfo", private_result)
    with pytest.raises(PermissionError, match="not public"):
        resolve_public_addresses("rebinding.example")


def test_dns_resolution_accepts_only_public_addresses(monkeypatch):
    def public_result(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
        ]
    monkeypatch.setattr("socket.getaddrinfo", public_result)
    assert resolve_public_addresses("example.com") == ["8.8.8.8"]


@pytest.mark.parametrize(
    ("failure", "expected_status"),
    [
        (socket.gaierror("controlled DNS failure"), "UNAVAILABLE"),
        (socket.timeout("controlled timeout"), "UNAVAILABLE"),
    ],
)
def test_certificate_lookup_failures_never_appear_valid(monkeypatch, failure, expected_status):
    def fail_resolution(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(certificate_intelligence, "resolve_public_addresses", fail_resolution)
    result = inspect_url("https://unavailable.example")
    assert result["status"] == expected_status
    assert result["status"] != "VALID"
    assert result["revocation_status"] == "UNKNOWN"


def test_certificate_date_semantics():
    date = _parse_openssl_date("Jun  1 00:00:00 2026 GMT")
    assert date is not None
    assert date.year == 2026


def test_certificate_statuses_remain_distinct():
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    before = now - timedelta(days=10)
    after = now + timedelta(days=10)
    assert derive_certificate_status(now, before, now - timedelta(days=1), False) == "EXPIRED"
    assert derive_certificate_status(now, now + timedelta(days=1), after, False) == "NOT_YET_VALID"
    assert derive_certificate_status(now, before, after, False, hostname_verified=False) == "HOSTNAME_MISMATCH"
    assert derive_certificate_status(now, before, after, False, chain_valid=False) == "CHAIN_INVALID"
    assert derive_certificate_status(now, before, after, True) == "SELF_SIGNED"
    assert derive_certificate_status(now, before, after, False) == "VALID"
    assert certificate_verification_failure_status("certificate has expired") == "EXPIRED"
    assert certificate_verification_failure_status("certificate is not yet valid") == "NOT_YET_VALID"
    assert certificate_verification_failure_status("hostname mismatch") == "HOSTNAME_MISMATCH"
    assert certificate_verification_failure_status("self-signed certificate") == "SELF_SIGNED"
    assert certificate_verification_failure_status("unable to get local issuer certificate") == "CHAIN_INVALID"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL CLI is unavailable")
def test_controlled_tls_handshake_returns_verified_certificate_metadata(tmp_path, monkeypatch):
    def openssl(*arguments):
        subprocess.run(
            ["openssl", *arguments],
            cwd=tmp_path,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "test-ca.key", "-out", "test-ca.pem", "-days", "2",
        "-subj", "/CN=NEXUS Controlled Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "controlled.test.key", "-out", "controlled.test.csr",
        "-subj", "/CN=controlled.test",
    )
    (tmp_path / "extensions.cnf").write_text(
        "subjectAltName=DNS:controlled.test\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", "controlled.test.csr",
        "-CA", "test-ca.pem", "-CAkey", "test-ca.key",
        "-CAcreateserial", "-out", "controlled.test.pem", "-days", "2",
        "-sha256", "-extfile", "extensions.cnf",
    )

    class TLSHandler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with self.server.tls_context.wrap_socket(self.request, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass

    class TLSServer(socketserver.TCPServer):
        allow_reuse_address = True

    server = TLSServer(("127.0.0.1", 0), TLSHandler)
    server.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.tls_context.load_cert_chain(
        tmp_path / "controlled.test.pem",
        tmp_path / "controlled.test.key",
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()

    default_context = ssl.create_default_context

    def test_trust_context(*args, **kwargs):
        context = default_context(*args, **kwargs)
        context.load_verify_locations(cafile=str(tmp_path / "test-ca.pem"))
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname
        return context

    monkeypatch.setattr(certificate_intelligence, "resolve_public_addresses", lambda *_args, **_kwargs: ["127.0.0.1"])
    monkeypatch.setattr(certificate_intelligence.ssl, "create_default_context", test_trust_context)
    try:
        result = certificate_intelligence.inspect_certificate(
            "controlled.test",
            timeout=1,
            port=server.server_address[1],
        )
    finally:
        server.shutdown()
        server.server_close()

    assert result["status"] == "VALID"
    assert result["subject_alt_names"] == ["controlled.test"]
    assert result["not_before"] is not None
    assert result["not_after"] is not None
    assert result["issuer"]


def test_unified_evidence_keeps_sources_independent():
    analysis = {
        "classification": "suspicious",
        "risk_score": 45,
        "confidence": 71,
        "confidence_basis": "heuristic",
        "indicators": ["brand_similarity", "threat_provider_example_confirmed_malicious"],
        "evidence": ["Brand resemblance"],
        "threat_status": "confirmed_malicious",
        "reputation": {"status": "unknown", "source": None},
    }
    certificate = {
        "status": "VALID",
        "issuer": ["Example CA"],
        "subject_alt_names": ["example.com"],
        "not_after": "2027-01-01T00:00:00+00:00",
        "revocation_status": "UNKNOWN",
        "error": None,
    }
    result = correlate_evidence(
        analysis,
        certificate,
        {"prediction": "malicious", "malicious_probability": 0.8, "model_version": "test-model"},
    )
    assert result["url_heuristics"]["classification"] == "suspicious"
    assert result["model_prediction"]["model_version"] == "test-model"
    assert result["certificate"]["status"] == "VALID"
    assert result["unknown_or_unavailable_evidence"]["revocation_status"] == "UNKNOWN"
    assert "Do not" in result["recommended_user_action"]


def test_independent_dataset_validation_refuses_incompatible_features(tmp_path):
    archive = tmp_path / "uci327.zip"
    import zipfile
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("Training Dataset.arff", "@relation test\n")
    report = validate_candidate(archive)
    assert report["evaluation"]["performed"] is False
    assert report["evaluation"]["model_retrained"] is False
    assert report["evaluation"]["model_modified"] is False
    assert all(item["status"] != "COMPATIBLE" for item in report["feature_compatibility"])
