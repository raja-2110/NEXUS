import hashlib
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Protocol

import httpx

from app.core.config import Settings, settings
from app.intelligence.url_analysis import analyze_url


ThreatStatus = Literal["confirmed_malicious", "suspicious", "unknown"]


class ThreatProviderError(Exception):
    def __init__(self, code: str, retry_after_seconds: int | None = None):
        super().__init__(code)
        self.code = code
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class ThreatObservation:
    provider: str
    status: ThreatStatus
    attribution: str
    source_timestamp: str | None
    reference: str | None
    evidence: str
    observation: str

    def as_dict(self) -> dict:
        return {
            "provider": self.provider,
            "status": self.status,
            "attribution": self.attribution,
            "source_timestamp": self.source_timestamp,
            "reference": self.reference,
            "evidence": self.evidence,
            "observation": self.observation,
        }


class ThreatProvider(Protocol):
    name: str

    def lookup(self, url: str) -> ThreatObservation: ...


class _JSONPostProvider:
    name = "provider"
    endpoint = ""
    attribution = ""
    user_agent = "NEXUS Threat Intelligence/1.0"

    def __init__(
        self,
        timeout_seconds: float,
        max_retries: int,
        client: httpx.Client | None = None,
    ):
        self.max_retries = max_retries
        self.client = client or httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
        )

    def _post_json(self, data: dict[str, str], headers: dict[str, str] | None = None) -> dict:
        request_headers = {"User-Agent": self.user_agent}
        request_headers.update(headers or {})
        for attempt in range(self.max_retries + 1):
            try:
                response = self.client.post(
                    self.endpoint,
                    data=data,
                    headers=request_headers,
                )
            except httpx.TimeoutException as error:
                if attempt < self.max_retries:
                    time.sleep(min(0.1 * (2 ** attempt), 1.0))
                    continue
                raise ThreatProviderError("timeout") from error
            except httpx.TransportError as error:
                if attempt < self.max_retries:
                    time.sleep(min(0.1 * (2 ** attempt), 1.0))
                    continue
                raise ThreatProviderError("transport_error") from error

            if response.status_code in {429, 509}:
                retry_after = response.headers.get("Retry-After")
                try:
                    retry_after_seconds = max(0, int(retry_after)) if retry_after else None
                except ValueError:
                    retry_after_seconds = None
                raise ThreatProviderError("rate_limited", retry_after_seconds)
            if response.status_code >= 500:
                if attempt < self.max_retries:
                    time.sleep(min(0.1 * (2 ** attempt), 1.0))
                    continue
                raise ThreatProviderError("upstream_error")
            if response.status_code >= 400:
                raise ThreatProviderError("http_error")
            try:
                payload = response.json()
            except ValueError as error:
                raise ThreatProviderError("invalid_response") from error
            if not isinstance(payload, dict):
                raise ThreatProviderError("invalid_response")
            return payload
        raise ThreatProviderError("upstream_error")

    def close(self) -> None:
        self.client.close()


class URLhausProvider(_JSONPostProvider):
    name = "urlhaus"
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    attribution = "URLhaus Community API by abuse.ch"
    source_url = "https://urlhaus.abuse.ch/"

    def __init__(
        self,
        auth_key: str,
        timeout_seconds: float = 4.0,
        max_retries: int = 1,
        client: httpx.Client | None = None,
    ):
        if not auth_key.strip():
            raise ValueError("URLhaus requires an Auth-Key.")
        super().__init__(timeout_seconds, max_retries, client)
        self.auth_key = auth_key

    def lookup(self, url: str) -> ThreatObservation:
        payload = self._post_json({"url": url}, {"Auth-Key": self.auth_key})
        query_status = payload.get("query_status")
        if query_status == "no_results":
            return ThreatObservation(
                self.name,
                "unknown",
                self.attribution,
                None,
                self.source_url,
                "URLhaus returned no matching malware URL; this is not a verified benign verdict.",
                "not_listed",
            )
        if query_status != "ok":
            raise ThreatProviderError("invalid_response")
        url_status = payload.get("url_status")
        threat = payload.get("threat")
        if url_status not in {"online", "offline"} or not isinstance(threat, str) or not threat:
            raise ThreatProviderError("invalid_response")
        reference = payload.get("urlhaus_reference")
        if reference is not None and not isinstance(reference, str):
            raise ThreatProviderError("invalid_response")
        date_added = payload.get("date_added")
        if date_added is not None and not isinstance(date_added, str):
            raise ThreatProviderError("invalid_response")
        return ThreatObservation(
            self.name,
            "confirmed_malicious",
            self.attribution,
            date_added,
            reference or self.source_url,
            f"URLhaus lists this URL as {threat}; reported status: {url_status}.",
            "listed_malware_url",
        )


def _provider_boolean(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"y", "yes", "true", "1"}:
            return True
        if normalized in {"n", "no", "false", "0"}:
            return False
    return None


class PhishTankProvider(_JSONPostProvider):
    name = "phishtank"
    endpoint = "https://checkurl.phishtank.com/checkurl/"
    attribution = "PhishTank API by Cisco"
    source_url = "https://phishtank.org/"

    def __init__(
        self,
        app_key: str | None = None,
        timeout_seconds: float = 4.0,
        max_retries: int = 1,
        client: httpx.Client | None = None,
    ):
        super().__init__(timeout_seconds, max_retries, client)
        self.app_key = app_key

    def lookup(self, url: str) -> ThreatObservation:
        data = {"url": url, "format": "json"}
        if self.app_key:
            data["app_key"] = self.app_key
        payload = self._post_json(data)
        result = payload.get("results")
        if not isinstance(result, dict):
            raise ThreatProviderError("invalid_response")
        in_database = _provider_boolean(result.get("in_database"))
        if in_database is None:
            raise ThreatProviderError("invalid_response")
        if not in_database:
            return ThreatObservation(
                self.name,
                "unknown",
                self.attribution,
                None,
                self.source_url,
                "PhishTank returned no matching phishing record; this is not a verified benign verdict.",
                "not_listed",
            )

        verified = _provider_boolean(result.get("verified"))
        valid = _provider_boolean(result.get("valid"))
        if verified is None or valid is None:
            raise ThreatProviderError("invalid_response")
        reference = result.get("phish_detail_page")
        if reference is not None and not isinstance(reference, str):
            raise ThreatProviderError("invalid_response")
        timestamp = result.get("verified_at") or result.get("submitted_at")
        if timestamp is not None and not isinstance(timestamp, str):
            raise ThreatProviderError("invalid_response")
        if verified and valid:
            status: ThreatStatus = "confirmed_malicious"
            evidence = "PhishTank lists this URL as a verified, currently valid phishing record."
            observation = "listed_verified_valid"
        else:
            status = "suspicious"
            evidence = "PhishTank lists this URL, but the record is not both verified and currently valid."
            observation = "listed_unconfirmed_or_inactive"
        return ThreatObservation(
            self.name,
            status,
            self.attribution,
            timestamp,
            reference or self.source_url,
            evidence,
            observation,
        )


class ThreatIntelligenceService:
    def __init__(
        self,
        providers: list[ThreatProvider],
        cache_ttl_seconds: int = 300,
        clock=time.monotonic,
    ):
        if cache_ttl_seconds < 0:
            raise ValueError("Threat intelligence cache TTL cannot be negative.")
        self.providers = tuple(providers)
        self.cache_ttl_seconds = cache_ttl_seconds
        self.clock = clock
        self._cache: dict[tuple[str, str], tuple[float, ThreatObservation]] = {}
        self._cache_lock = threading.Lock()

    def lookup(self, url: str) -> dict:
        if analyze_url(url)["classification"] == "invalid":
            raise ValueError("A valid HTTP(S) URL is required for threat intelligence lookup.")
        checked_at = datetime.now(timezone.utc).isoformat()
        observations: list[ThreatObservation] = []
        failures: list[dict] = []
        for provider in self.providers:
            key = (provider.name, hashlib.sha256(url.strip().encode("utf-8")).hexdigest())
            with self._cache_lock:
                cached = self._cache.get(key)
                if cached and cached[0] <= self.clock():
                    del self._cache[key]
                    cached = None
            if cached:
                observations.append(cached[1])
                continue
            try:
                observation = provider.lookup(url)
            except ThreatProviderError as error:
                failures.append({
                    "provider": provider.name,
                    "status": "unavailable",
                    "error_code": error.code,
                    "retry_after_seconds": error.retry_after_seconds,
                })
                continue
            observations.append(observation)
            if self.cache_ttl_seconds:
                with self._cache_lock:
                    self._cache[key] = (self.clock() + self.cache_ttl_seconds, observation)

        statuses = {observation.status for observation in observations}
        if "confirmed_malicious" in statuses:
            overall_status: ThreatStatus = "confirmed_malicious"
        elif "suspicious" in statuses:
            overall_status = "suspicious"
        else:
            overall_status = "unknown"
        providers = [observation.as_dict() for observation in observations] + failures
        sources = sorted({observation.attribution for observation in observations})
        evidence = [
            observation.evidence
            for observation in observations
            if observation.status != "unknown"
        ]
        if not self.providers:
            note = "No threat-intelligence providers are enabled; reputation remains unknown."
        elif failures and overall_status == "unknown":
            note = (
                "No reliable reputation verdict was available; one or more providers were unavailable. "
                "Unavailable providers are not evidence of a benign domain."
            )
        elif overall_status == "unknown":
            note = "No provider confirmed a threat; absence from these feeds is not a benign verdict."
        else:
            note = "Reputation reflects sourced provider indicators and is not a guarantee of current site behavior."
        return {
            "status": overall_status,
            "source": sources or None,
            "checked_at": checked_at,
            "source_timestamps": [
                {
                    "provider": observation.provider,
                    "timestamp": observation.source_timestamp,
                }
                for observation in observations
                if observation.source_timestamp
            ],
            "providers": providers,
            "evidence": evidence,
            "note": note,
        }


def create_configured_service(configuration: Settings = settings) -> ThreatIntelligenceService:
    providers: list[ThreatProvider] = []
    if configuration.threat_urlhaus_enabled:
        auth_key = configuration.threat_urlhaus_auth_key
        providers.append(URLhausProvider(
            auth_key.get_secret_value() if auth_key else "",
            configuration.threat_request_timeout_seconds,
            configuration.threat_max_retries,
        ))
    if configuration.threat_phishtank_enabled:
        app_key = configuration.threat_phishtank_app_key
        providers.append(PhishTankProvider(
            app_key.get_secret_value() if app_key else None,
            configuration.threat_request_timeout_seconds,
            configuration.threat_max_retries,
        ))
    return ThreatIntelligenceService(providers, configuration.threat_cache_ttl_seconds)
