import httpx
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.intelligence.threat_providers import (
    PhishTankProvider,
    ThreatIntelligenceService,
    ThreatObservation,
    ThreatProviderError,
    URLhausProvider,
    create_configured_service,
)


class FakeResponse:
    def __init__(self, payload, status_code=200, headers=None):
        self.payload = payload
        self.status_code = status_code
        self.headers = headers or {}

    def json(self):
        return self.payload


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, data, headers):
        self.calls.append({"url": url, "data": data, "headers": headers})
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def close(self):
        pass


class CountingUnknownProvider:
    name = "fixture"

    def __init__(self):
        self.calls = 0

    def lookup(self, _url):
        self.calls += 1
        return ThreatObservation(
            self.name,
            "unknown",
            "Fixture provider",
            None,
            None,
            "No fixture match; not a benign verdict.",
            "not_listed",
        )


def test_provider_configuration_is_explicit_and_disabled_by_default():
    configuration = Settings(_env_file=None)
    service = create_configured_service(configuration)
    assert configuration.threat_urlhaus_enabled is False
    assert configuration.threat_phishtank_enabled is False
    assert service.lookup("https://example.com")["status"] == "unknown"
    assert service.lookup("https://example.com")["providers"] == []

    with pytest.raises(ValidationError, match="URLhaus is enabled"):
        Settings(_env_file=None, threat_urlhaus_enabled=True)


def test_provider_unavailability_remains_unknown_and_is_exposed():
    client = FakeClient([httpx.ConnectError("network unavailable")])
    provider = URLhausProvider("test-key", max_retries=0, client=client)
    result = ThreatIntelligenceService([provider]).lookup("https://example.com")

    assert result["status"] == "unknown"
    assert result["providers"][0]["status"] == "unavailable"
    assert result["providers"][0]["error_code"] == "transport_error"
    assert "not evidence of a benign domain" in result["note"]


def test_provider_cache_expires_and_is_reproducible():
    now = [10.0]
    provider = CountingUnknownProvider()
    service = ThreatIntelligenceService([provider], cache_ttl_seconds=5, clock=lambda: now[0])

    first = service.lookup("https://example.com")
    cached = service.lookup("https://example.com")
    assert first["status"] == cached["status"] == "unknown"
    assert provider.calls == 1

    now[0] = 15.1
    service.lookup("https://example.com")
    assert provider.calls == 2


def test_urlhaus_match_is_sourced_and_provider_credentials_are_not_in_results():
    client = FakeClient([FakeResponse({
        "query_status": "ok",
        "url_status": "online",
        "threat": "malware_download",
        "date_added": "2026-12-01 10:00:00 UTC",
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
    })])
    provider = URLhausProvider("private-test-key", max_retries=0, client=client)

    observation = provider.lookup("https://malware.example/file")
    assert observation.status == "confirmed_malicious"
    assert observation.source_timestamp == "2026-12-01 10:00:00 UTC"
    assert observation.reference.endswith("/123/")
    assert "private-test-key" not in repr(observation.as_dict())
    assert client.calls[0]["headers"]["Auth-Key"] == "private-test-key"


def test_phishtank_only_confirms_verified_valid_records():
    response = FakeResponse({"results": {
        "in_database": "true",
        "verified": "y",
        "valid": "y",
        "verified_at": "2026-12-01T10:00:00+00:00",
        "phish_detail_page": "https://phishtank.org/phish_detail.php?phish_id=123",
    }})
    provider = PhishTankProvider(
        "optional-test-key",
        max_retries=0,
        client=FakeClient([response]),
    )
    observation = provider.lookup("https://phishing.example/login")
    assert observation.status == "confirmed_malicious"
    assert observation.source_timestamp == "2026-12-01T10:00:00+00:00"

    unverified = PhishTankProvider(
        max_retries=0,
        client=FakeClient([FakeResponse({"results": {
            "in_database": True,
            "verified": False,
            "valid": True,
        }})]),
    ).lookup("https://unverified.example/")
    assert unverified.status == "suspicious"


def test_rate_limit_and_invalid_response_are_not_misreported_as_clean():
    limited = URLhausProvider(
        "test-key",
        max_retries=2,
        client=FakeClient([FakeResponse({}, status_code=509, headers={"Retry-After": "30"})]),
    )
    with pytest.raises(ThreatProviderError) as error:
        limited.lookup("https://example.com")
    assert error.value.code == "rate_limited"
    assert error.value.retry_after_seconds == 30

    malformed = PhishTankProvider(
        max_retries=0,
        client=FakeClient([FakeResponse({"results": {"in_database": True}})]),
    )
    with pytest.raises(ThreatProviderError, match="invalid_response"):
        malformed.lookup("https://example.com")


def test_server_error_retries_only_within_the_configured_limit():
    client = FakeClient([
        FakeResponse({}, status_code=503),
        FakeResponse({"query_status": "no_results"}),
    ])
    provider = URLhausProvider("test-key", max_retries=1, client=client)

    result = provider.lookup("https://example.com")

    assert result.status == "unknown"
    assert len(client.calls) == 2
