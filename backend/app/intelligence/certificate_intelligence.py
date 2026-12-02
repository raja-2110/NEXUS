import ipaddress
import socket
import ssl
import tempfile
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone
from threading import BoundedSemaphore
from urllib.parse import urlsplit


SUPPORTED_PORTS = frozenset({443, 8443})
TIMEOUT_SECONDS = 3.0
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="nexus-dns")
_DNS_CAPACITY = BoundedSemaphore(4)


def _address_is_public(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_global


def resolve_public_addresses(hostname: str, timeout: float = TIMEOUT_SECONDS) -> list[str]:
    if not hostname or any(character.isspace() for character in hostname):
        raise ValueError("Invalid hostname.")
    try:
        ipaddress.ip_address(hostname)
        raise ValueError("Raw IP certificate targets are not accepted.")
    except ValueError as error:
        if str(error) == "Raw IP certificate targets are not accepted.":
            raise
    if not _DNS_CAPACITY.acquire(blocking=False):
        raise socket.timeout("DNS resolver capacity is exhausted.")
    future = _DNS_EXECUTOR.submit(
        socket.getaddrinfo,
        hostname,
        None,
        socket.AF_UNSPEC,
        socket.SOCK_STREAM,
    )
    future.add_done_callback(lambda _future: _DNS_CAPACITY.release())
    try:
        records = future.result(timeout=timeout)
    except FutureTimeout as error:
        raise socket.timeout("DNS resolution timed out.") from error
    except socket.gaierror as error:
        raise socket.gaierror("DNS resolution failed.") from error
    addresses = []
    for _family, _socktype, _proto, _canonname, sockaddr in records:
        address = str(sockaddr[0])
        if not _address_is_public(address):
            raise PermissionError("Destination address is not public.")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise socket.gaierror("DNS resolution returned no addresses.")
    return addresses


def validate_destination(url: str) -> tuple[str, int]:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Certificate inspection is available only for HTTPS destinations.")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise ValueError("Invalid hostname.")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid destination port.") from error
    port = port or 443
    if port not in SUPPORTED_PORTS:
        raise ValueError("Destination port is not supported.")
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".localhost"):
        raise PermissionError("Localhost destinations are not permitted.")
    try:
        ipaddress.ip_address(hostname)
        raise PermissionError("Raw IP destinations are not permitted.")
    except ValueError:
        pass
    resolve_public_addresses(hostname)
    return hostname, port


def _flatten_names(value) -> list[str]:
    if not isinstance(value, (tuple, list)):
        return []
    return [str(item) for item in value if isinstance(item, str)]


def _certificate_names(items) -> list[str]:
    names = []
    if not isinstance(items, (tuple, list)):
        return names
    def visit(value):
        if isinstance(value, str):
            if value not in names:
                names.append(value)
        elif isinstance(value, (tuple, list)):
            for item in value:
                visit(item)
    visit(items)
    return names


def inspect_certificate(hostname: str, timeout: float = TIMEOUT_SECONDS, port: int = 443) -> dict:
    now = datetime.now(timezone.utc)
    addresses = resolve_public_addresses(hostname, timeout)
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    certificate_pem = None
    for address in addresses:
        sock = socket.socket(socket.AF_INET if ":" not in address else socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((address, port))
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                tls.settimeout(timeout)
                der = tls.getpeercert(binary_form=True)
                certificate_pem = ssl.DER_cert_to_PEM_cert(der)
                break
        except ssl.SSLCertVerificationError as error:
            reason = str(error)
            status = certificate_verification_failure_status(reason)
            return {
                "status": status,
                "hostname": hostname,
                "issuer": None,
                "subject": None,
                "subject_alt_names": [],
                "not_before": None,
                "not_after": None,
                "expired": False,
                "not_yet_valid": False,
                "self_signed": False,
                "revocation_status": "UNKNOWN",
                "error": "Certificate verification failed.",
            }
        except (socket.timeout, TimeoutError, OSError) as error:
            continue
        finally:
            if sock.fileno() != -1:
                sock.close()
    else:
        return {
            "status": "UNAVAILABLE",
            "hostname": hostname,
            "issuer": None,
            "subject": None,
            "subject_alt_names": [],
            "not_before": None,
            "not_after": None,
            "expired": False,
            "not_yet_valid": False,
            "self_signed": False,
            "revocation_status": "UNKNOWN",
            "error": "Certificate connection unavailable.",
        }

    if certificate_pem is None:
        raise RuntimeError("TLS handshake completed without returning a certificate.")
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", suffix=".pem") as certificate_file:
        certificate_file.write(certificate_pem)
        certificate_file.flush()
        cert = ssl._ssl._test_decode_cert(certificate_file.name)  # type: ignore[attr-defined]

    issuer_names = _certificate_names(cert.get("issuer", ()))
    subject_names = _certificate_names(cert.get("subject", ()))
    san = cert.get("subjectAltName", ())
    san_names = [value for kind, value in san if kind.lower() == "dns"] if isinstance(san, tuple) else []

    not_before = _parse_openssl_date(cert.get("notBefore"))
    not_after = _parse_openssl_date(cert.get("notAfter"))
    expired = bool(not_after and now > not_after)
    not_yet_valid = bool(not_before and now < not_before)
    self_signed = issuer_names == subject_names and bool(issuer_names)
    status = derive_certificate_status(
        now,
        not_before,
        not_after,
        self_signed,
        chain_valid=True,
        hostname_verified=True,
    )
    return {
        "status": status,
        "hostname": hostname,
        "issuer": issuer_names,
        "subject": subject_names,
        "subject_alt_names": san_names,
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "self_signed": self_signed,
        "revocation_status": "UNKNOWN",
        "error": None,
    }


def _parse_openssl_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def derive_certificate_status(
    now: datetime,
    not_before: datetime | None,
    not_after: datetime | None,
    self_signed: bool,
    chain_valid: bool = True,
    hostname_verified: bool = True,
) -> str:
    if not chain_valid:
        return "CHAIN_INVALID"
    if not hostname_verified:
        return "HOSTNAME_MISMATCH"
    if not_after and now > not_after:
        return "EXPIRED"
    if not_before and now < not_before:
        return "NOT_YET_VALID"
    if self_signed:
        return "SELF_SIGNED"
    return "VALID"


def certificate_verification_failure_status(reason: str) -> str:
    normalized = reason.casefold()
    if "hostname" in normalized or "doesn't match" in normalized or "not valid for" in normalized:
        return "HOSTNAME_MISMATCH"
    if "expired" in normalized or "has expired" in normalized:
        return "EXPIRED"
    if "not yet valid" in normalized or "not valid yet" in normalized:
        return "NOT_YET_VALID"
    if "self signed" in normalized or "self-signed" in normalized:
        return "SELF_SIGNED"
    return "CHAIN_INVALID"


def inspect_url(url: str, timeout: float = TIMEOUT_SECONDS) -> dict:
    try:
        hostname, port = validate_destination(url)
        return inspect_certificate(hostname, timeout, port)
    except PermissionError as error:
        return _error_result("", "UNAVAILABLE", "Destination is blocked by certificate safety policy.")
    except ValueError as error:
        return _error_result("", "UNKNOWN", str(error))
    except socket.gaierror:
        return _error_result("", "UNAVAILABLE", "DNS resolution or certificate connection failed.")
    except (socket.timeout, TimeoutError):
        return _error_result("", "UNAVAILABLE", "DNS resolution or certificate connection timed out.")
    except OSError:
        return _error_result("", "UNAVAILABLE", "Certificate connection unavailable.")


def _error_result(hostname: str, status: str, error: str) -> dict:
    return {
        "status": status,
        "hostname": hostname,
        "issuer": None,
        "subject": None,
        "subject_alt_names": [],
        "not_before": None,
        "not_after": None,
        "expired": False,
        "not_yet_valid": False,
        "self_signed": False,
        "revocation_status": "UNKNOWN",
        "error": error,
    }
