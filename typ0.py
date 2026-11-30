#!/usr/bin/env python3
"""Find DNS, web, and certificate information for likely typosquatted domains."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from http.client import HTTPException
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

STEP_NAMES = ("generate", "dns", "geo", "http", "cert", "rdap")
# ``rdap`` sends discovered domains to their registries, so it is opt-in.
DEFAULT_STEPS = STEP_NAMES[:-1]
RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_MAX_WORKERS = 4
# Marketplaces that domains offered for sale redirect to.
PARKING_HOSTS = ("afternic.com", "dan.com", "hugedomains.com", "sedo.com")
CONFUSABLES_URL = "https://www.unicode.org/Public/security/latest/confusables.txt"
TLD_LIST_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
DEFAULT_MAX_WORKERS = 8
# Cloudflare statuses meaning that its edge could not reach the real site.
ORIGIN_ERROR_STATUSES = frozenset((*range(520, 528), 530))
# Common generic and country-code TLDs used for broad typosquatting checks.
TOP_TLDS = (
    "com",
    "fr",
    "net",
    "org",
    "de",
    "uk",
    "cn",
    "ru",
    "nl",
    "eu",
    "info",
    "xyz",
    "io",
    "co",
    "app",
)
# Public suffixes made of two labels. This is a deliberately short list, not
# the full Public Suffix List.
_DOUBLE_SUFFIX_NAMES = (
    "co.uk org.uk me.uk ac.uk gov.uk com.au net.au org.au co.nz co.jp ne.jp or.jp "
    "com.br com.cn net.cn org.cn com.mx com.ar com.tr co.in co.za co.kr com.hk "
    "com.sg com.tw co.il com.ua asso.fr gouv.fr"
)
DOUBLE_SUFFIXES = frozenset(_DOUBLE_SUFFIX_NAMES.split())
# Neighboring keys on a French AZERTY keyboard.
AZERTY_NEIGHBORS = {
    "a": "zq",
    "z": "aes",
    "e": "zrd",
    "r": "etf",
    "t": "ryg",
    "y": "tuh",
    "u": "yij",
    "i": "uok",
    "o": "ipl",
    "p": "om",
    "q": "asw",
    "s": "qdzx",
    "d": "sfec",
    "f": "dgrv",
    "g": "fhtb",
    "h": "gjyn",
    "j": "hku",
    "k": "jli",
    "l": "kmo",
    "m": "lp",
    "w": "qx",
    "x": "wcs",
    "c": "xvd",
    "v": "cbf",
    "b": "vng",
    "n": "bh",
}
# Letter sequences that look like another letter, in both directions.
SEQUENCE_LOOKALIKES = (
    ("rn", "m"),
    ("m", "rn"),
    ("vv", "w"),
    ("w", "vv"),
    ("cl", "d"),
    ("d", "cl"),
)
VOWELS = "aeiou"
# QWERTY neighbors.
KEYBOARD_NEIGHBORS = {
    "q": "was",
    "w": "qes",
    "e": "wrs",
    "r": "etf",
    "t": "rgy",
    "y": "tuh",
    "u": "yij",
    "i": "uko",
    "o": "ipl",
    "p": "ol",
    "a": "qwsz",
    "s": "awedx",
    "d": "serfc",
    "f": "drtg",
    "g": "ftyhb",
    "h": "gyujn",
    "j": "huikm",
    "k": "jiol",
    "l": "kop",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}
# Common substitutions where a letter and a digit look similar in a domain
# name. Each replacement is applied one character at a time.
CHARACTER_LOOKALIKES = {
    "a": "4",
    "e": "3",
    "g": "9",
    "i": "1",
    "l": "1",
    "o": "0",
    "s": "5",
    "t": "7",
    "b": "8",
}
# These terms are common in deceptive lookalike domains. They are kept small
# and explicit so candidate generation remains predictable.
COMMON_DOMAIN_TERMS = ("account", "login", "secure", "support", "verify")
LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ProgressCallback = Callable[[int, int], None]


def validate_ascii_labels(labels: list[str]) -> None:
    """Reject empty, non-LDH, and overlong hostname labels."""

    for label in labels:
        if not LABEL_PATTERN.fullmatch(label):
            raise ValueError(f"invalid domain label: {label!r}")


def validate_tld_suffix(tld: str) -> None:
    """Validate a single-label or multi-label TLD suffix."""

    labels = tld.split(".")
    if not labels or any(not label for label in labels):
        raise ValueError(f"invalid TLD: {tld!r}")
    try:
        validate_ascii_labels(labels)
    except ValueError as exc:
        raise ValueError(f"invalid TLD: {tld!r}") from exc
    final_label = labels[-1]
    if len(final_label) < 2 or final_label.isdigit():
        raise ValueError(f"invalid TLD: {tld!r}")


def validate_ascii_domain(domain: str) -> None:
    """Validate the ASCII/IDNA form of a complete domain name."""

    if len(domain) > 253:
        raise ValueError("the domain name is too long")
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError("the domain must contain a hostname and a TLD")
    validate_ascii_labels(labels)
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError("the domain must contain a hostname and a TLD")


def split_domain(domain: str) -> tuple[str, str]:
    """Return the registered label and the suffix, ignoring any subdomain."""

    labels = domain.split(".")
    suffix_length = (
        2 if len(labels) > 2 and ".".join(labels[-2:]) in DOUBLE_SUFFIXES else 1
    )
    return labels[-suffix_length - 1], ".".join(labels[-suffix_length:])


def sanitize(text: str) -> str:
    """Replace control and format characters before printing remote data."""

    return "".join(character if character.isprintable() else "?" for character in text)


def ensure_public_host(host: str, port: int = 443) -> None:
    """Refuse hosts resolving to loopback, private, or reserved addresses.

    The connection resolves the name again, so this does not stop DNS rebinding.
    """

    for *_, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if not ip_address(sockaddr[0]).is_global:
            raise ValueError(f"refusing non-public address {sockaddr[0]} for {host}")


class PublicRedirectHandler(HTTPRedirectHandler):
    """Follow redirects only to HTTP(S) URLs on public addresses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlparse(newurl)
        if target.scheme not in {"http", "https"} or not target.hostname:
            raise ValueError(f"refusing redirect to {newurl!r}")
        ensure_public_host(
            target.hostname, target.port or (443 if target.scheme == "https" else 80)
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_public(request: Request, timeout: float) -> Any:
    """Open an untrusted URL with redirect checks."""

    return build_opener(PublicRedirectHandler).open(request, timeout=timeout)


@dataclass
class DomainResult:
    """All observations collected for one generated domain."""

    domain: str
    unicode_domain: str | None = None
    records: dict[str, list[str]] = field(default_factory=dict)
    email_capable: bool | None = None
    locations: dict[str, dict[str, Any]] = field(default_factory=dict)
    http: dict[str, Any] = field(default_factory=dict)
    certificate: dict[str, Any] = field(default_factory=dict)
    rdap: dict[str, Any] = field(default_factory=dict)
    mutation: str | None = None
    name_proximity: float | None = None
    exposure: float | None = None
    review_score: int | None = None
    review_priority: str | None = None
    review_reasons: list[str] = field(default_factory=list)


class TitleParser(HTMLParser):
    """Extract the text inside an HTML document's ``title`` element."""

    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.in_title = tag.lower() == "title"

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def normalize_domain(value: str) -> str:
    """Return a lowercase ASCII (IDNA) hostname from user input.

    Prefixing a schemeless value with ``//`` lets ``urlparse`` treat it as a
    network location, so inputs such as ``example.com`` and
    ``https://example.com/path`` can share the same parsing code.
    """

    candidate = value.strip()
    if "://" not in candidate:
        candidate = f"//{candidate}"
    parsed = urlparse(candidate)
    domain = (parsed.hostname or "").rstrip(".").lower()
    if not domain or "." not in domain:
        raise ValueError("the domain must contain a hostname and a TLD")
    try:
        ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not valid domains")
    # IDNA converts internationalized hostnames to the ASCII form accepted by
    # DNS tools and network libraries.
    return to_idna_domain(domain)


def load_confusables(url: str = CONFUSABLES_URL) -> dict[str, set[str]]:
    """Download Unicode's confusables data and keep useful single characters.

    The source is a semi-colon-separated file with hexadecimal code points.
    We only keep mappings that can replace one source character with one
    printable ASCII letter or digit; this bounds the number of candidates.
    """

    request = Request(url, headers={"User-Agent": "typ0/1.0"})
    with urlopen(request, timeout=15) as response:
        content = response.read(8_000_000).decode("utf-8-sig")

    mappings: dict[str, set[str]] = {}
    for line in content.splitlines():
        line = line.strip()
        # Comments and blank lines are not mapping records.
        if not line or line.startswith("#"):
            continue
        fields = line.split("#", 1)[0].split(";")
        if len(fields) < 2:
            continue
        try:
            # A mapping may contain several code points, hence the join.
            source = "".join(chr(int(value, 16)) for value in fields[0].split())
            target = "".join(chr(int(value, 16)) for value in fields[1].split())
        except ValueError:
            continue
        if (
            len(source) == 1
            and len(target) == 1
            and target.isascii()
            and target.isalnum()
            and source != target
            and all(character.isprintable() for character in source)
        ):
            mappings.setdefault(target, set()).add(source)
    if not mappings:
        raise ValueError("Unicode confusables source did not contain valid mappings")
    return mappings


def to_idna_domain(domain: str) -> str:
    """Encode and validate a domain one label at a time."""

    labels = domain.split(".")
    if any(not label for label in labels):
        raise ValueError(f"invalid generated internationalized domain: {domain}")
    try:
        encoded_domain = ".".join(
            label.encode("idna").decode("ascii") for label in labels
        )
    except UnicodeError as exc:
        raise ValueError(
            f"invalid generated internationalized domain: {domain}"
        ) from exc
    encoded_domain = encoded_domain.lower()
    validate_ascii_domain(encoded_domain)
    return encoded_domain


def load_tlds(url: str = TLD_LIST_URL) -> list[str]:
    """Load one TLD per line from an IANA-compatible text resource."""

    request = Request(url, headers={"User-Agent": "typ0/1.0"})
    with urlopen(request, timeout=15) as response:
        content = response.read(500_000).decode("utf-8-sig")
    tlds: list[str] = []
    for line in content.splitlines():
        tld = line.strip().strip(".").lower()
        if not tld or tld.startswith("#"):
            continue
        validate_tld_suffix(tld)
        tlds.append(tld)
    if not tlds:
        raise ValueError("TLD source did not contain valid TLDs")
    return list(dict.fromkeys(tlds))


def parse_tlds(value: str) -> list[str]:
    """Parse a comma-separated TLD argument and preserve its input order."""

    tlds: list[str] = []
    for raw_tld in value.split(","):
        tld = raw_tld.strip().strip(".").lower()
        if not tld:
            continue
        validate_tld_suffix(tld)
        tlds.append(tld)
    if not tlds:
        raise ValueError("at least one TLD must be provided")
    return list(dict.fromkeys(tlds))


def generate_candidates(
    domain: str,
    tlds: list[str],
    confusables_url: str = CONFUSABLES_URL,
    progress: ProgressCallback | None = None,
) -> dict[str, str]:
    """Generate a mapping of IDNA candidates to their display forms.

    The mutation rules deliberately operate on the registered label only, in its
    Unicode form. It is then combined with each requested TLD, allowing the same
    typo pattern to be checked across several namespaces.
    """

    registered_label, suffix = split_domain(domain)
    name = display_label(registered_label)
    # The unchanged name covers the same label registered under another TLD.
    candidates: set[str] = {name}
    confusables = load_confusables(confusables_url)

    for index in range(len(name)):
        # Deletion, duplication, keyboard-neighbor replacement, and swapping
        # model common typing mistakes.
        candidates.add(name[:index] + name[index + 1 :])
        candidates.add(name[:index] + name[index] + name[index:])
        if name[index] in VOWELS:
            for replacement in VOWELS:
                candidates.add(name[:index] + replacement + name[index + 1 :])
        if name[index].isalpha():
            for replacement in KEYBOARD_NEIGHBORS.get(
                name[index], ""
            ) + AZERTY_NEIGHBORS.get(name[index], ""):
                candidates.add(name[:index] + replacement + name[index + 1 :])
            for replacement in CHARACTER_LOOKALIKES.get(name[index], ""):
                candidates.add(name[:index] + replacement + name[index + 1 :])
        if index + 1 < len(name) and name[index] != name[index + 1]:
            swapped = list(name)
            swapped[index], swapped[index + 1] = swapped[index + 1], swapped[index]
            candidates.add("".join(swapped))
    for sequence, replacement in SEQUENCE_LOOKALIKES:
        for match in re.finditer(f"(?={sequence})", name):
            start = match.start()
            candidates.add(name[:start] + replacement + name[start + len(sequence) :])
    for index in range(1, len(name)):
        candidates.add(name[:index] + "-" + name[index:])
    for character in "0123456789":
        candidates.add(name + character)
    for term in COMMON_DOMAIN_TERMS:
        candidates.add(f"{term}-{name}")
        candidates.add(f"{name}-{term}")
    for index, character in enumerate(name):
        for replacement in confusables.get(character, ()):
            candidates.add(name[:index] + replacement + name[index + 1 :])

    # DNS labels cannot start or end with a hyphen and are limited to 63
    # characters, so reject those before trying every TLD.
    candidate_names = sorted(
        candidate
        for candidate in candidates
        if candidate
        and len(candidate) <= 63
        and not candidate.startswith("-")
        and not candidate.endswith("-")
    )
    valid: dict[str, str] = {}
    total_candidates = len(candidate_names) * len(tlds)
    if progress:
        progress(0, total_candidates)
    processed = 0
    for candidate in candidate_names:
        for tld in tlds:
            unicode_domain = f"{candidate}.{tld}"
            try:
                valid[to_idna_domain(unicode_domain)] = unicode_domain
            except ValueError:
                # Some Unicode substitutions cannot be represented as IDNA.
                pass
            processed += 1
            if progress:
                progress(processed, total_candidates)
    # Neither the input nor its registered domain is a lookalike.
    valid.pop(domain, None)
    valid.pop(f"{registered_label}.{suffix}", None)
    return dict(sorted(valid.items()))


def is_address(value: str, version: int) -> bool:
    """Return whether a value is an IP address of the given version."""

    try:
        return ip_address(value).version == version
    except ValueError:
        return False


def is_missing_name(exc: Exception) -> bool:
    """Return whether the resolver simply found nothing, rather than failing."""

    return isinstance(exc, socket.gaierror) and exc.errno in {
        socket.EAI_NONAME,
        getattr(socket, "EAI_NODATA", socket.EAI_NONAME),
    }


def resolve_dns_record(
    domain: str,
    record_type: str,
    dig_available: bool | None = None,
) -> list[str]:
    """Query one DNS record type using ``dig`` or the standard library.

    ``dig`` is preferred when installed because it exposes all requested
    record types consistently. ``socket`` is used as a dependency-free
    fallback. Callers that already checked for ``dig`` can pass
    ``dig_available`` to avoid repeated ``shutil.which`` calls.
    """

    if record_type not in {"A", "AAAA", "CNAME", "MX", "NS"}:
        raise ValueError(f"unsupported DNS record type: {record_type}")
    if dig_available is None:
        dig_available = shutil.which("dig") is not None
    if dig_available:
        completed = subprocess.run(
            ["dig", "+short", record_type, domain],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or f"dig failed for {domain}")
        values = {
            line.strip().rstrip(".")
            for line in completed.stdout.splitlines()
            if line.strip() and not line.strip().startswith(";")
        }
        if record_type == "MX":
            # A null MX ("0 .", RFC 7505) or a localhost target cannot
            # receive mail from elsewhere.
            values = {
                value
                for value in values
                if len(value.split()) > 1 and value.split()[-1].lower() != "localhost"
            }
        elif record_type in {"A", "AAAA"}:
            # ``dig +short`` also prints the CNAME chain before the addresses.
            version = 4 if record_type == "A" else 6
            values = {value for value in values if is_address(value, version)}
        return sorted(values)

    if record_type == "A":
        family = socket.AF_INET
    elif record_type == "AAAA":
        family = socket.AF_INET6
    elif record_type == "CNAME":
        # The canonical name is the CNAME target; aliases hold the queried name.
        canonical = socket.gethostbyname_ex(domain)[0].rstrip(".")
        return [canonical] if canonical.lower() != domain.lower() else []
    else:
        raise RuntimeError(
            f"{record_type} lookup requires dig when the external resolver is "
            "unavailable"
        )
    values = {
        sockaddr[0].rstrip(".")
        for _family, _kind, _protocol, _canonname, sockaddr in socket.getaddrinfo(
            domain, None, family=family, type=socket.SOCK_STREAM
        )
    }
    return sorted(values)


def has_records(result: DomainResult) -> bool:
    """Return whether DNS found any record, ignoring recorded errors."""

    return any(result.records.get(kind) for kind in ("A", "AAAA", "CNAME", "MX", "NS"))


def resolve_dns(
    domains: list[str],
    unicode_domains: dict[str, str],
    progress: ProgressCallback | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    verbose: bool = False,
    errors: dict[str, list[str]] | None = None,
) -> list[DomainResult]:
    """Resolve candidates and retain only domains with at least one record.

    Failed queries are also added to ``errors``, including those of domains
    that are dropped, so an outage is not mistaken for an empty result.
    """

    results = [DomainResult(domain, unicode_domains.get(domain)) for domain in domains]
    if not results:
        return []

    dig_available = shutil.which("dig") is not None
    record_types = ("A", "AAAA", "CNAME")
    if dig_available:
        record_types += ("MX", "NS")

    def resolve_one(result: DomainResult) -> DomainResult:
        for record_type in record_types:
            try:
                values = resolve_dns_record(result.domain, record_type, dig_available)
            except (
                OSError,
                RuntimeError,
                ValueError,
                subprocess.SubprocessError,
            ) as exc:
                # A failed query is recorded, but one unavailable record type
                # should not prevent the remaining candidates from being used.
                if not is_missing_name(exc):
                    result.records.setdefault("_error", []).append(str(exc))
                continue
            if values:
                result.records[record_type] = values
            if record_type == "MX":
                result.email_capable = bool(values)
        return result

    completed = 0
    with ThreadPoolExecutor(max_workers=min(max_workers, len(results))) as executor:
        futures = {
            executor.submit(resolve_one, result): index
            for index, result in enumerate(results)
        }
        for future in as_completed(futures):
            index = futures[future]
            results[index] = future.result()
            result = results[index]
            if errors is not None and "_error" in result.records:
                errors[result.domain] = result.records["_error"]
            if verbose and has_records(result):
                print(sanitize(f"DNS found: {result.domain} -> {result.records}"))
            completed += 1
            if progress:
                progress(completed, len(results))
    return [result for result in results if has_records(result)]


def lookup_location(ip: str) -> dict[str, Any]:
    """Look up public IP metadata using the ipwho.is JSON API."""

    request = Request(f"https://ipwho.is/{ip}", headers={"User-Agent": "typ0/1.0"})
    with urlopen(request, timeout=10) as response:
        payload = json.load(response)
    if not isinstance(payload, dict):
        raise TypeError("location lookup returned an invalid response")
    if not payload.get("success", False):
        raise RuntimeError(str(payload.get("message", "location lookup failed")))
    return {
        key: payload.get(key)
        for key in ("country", "region", "city", "latitude", "longitude", "isp", "org")
    }


def collect_locations(
    results: list[DomainResult],
    progress: ProgressCallback | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> None:
    """Add geolocation data for public A and AAAA addresses found by DNS."""

    occurrences: dict[str, list[tuple[DomainResult, str]]] = {}
    for result in results:
        for record_type in ("A", "AAAA"):
            for ip in result.records.get(record_type, []):
                try:
                    address = ip_address(ip)
                except ValueError:
                    continue
                if not address.is_global:
                    continue
                occurrences.setdefault(str(address), []).append((result, ip))
    if not occurrences:
        return

    total_ips = len(occurrences)

    def lookup(ip: str) -> tuple[str, dict[str, Any]]:
        try:
            location = lookup_location(ip)
        except (
            URLError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
            HTTPException,
        ) as exc:
            # Keep the failure beside the address so the report remains useful
            # and the rest of the batch can continue.
            location = {"error": str(exc)}
        return ip, location

    if progress:
        progress(0, total_ips)
    with ThreadPoolExecutor(max_workers=min(max_workers, total_ips)) as executor:
        futures = [executor.submit(lookup, ip) for ip in occurrences]
        for processed_ips, future in enumerate(as_completed(futures), 1):
            ip, location = future.result()
            for result, original_ip in occurrences[ip]:
                result.locations[original_ip] = location
            if progress:
                progress(processed_ips, total_ips)


def fetch_site(domain: str) -> dict[str, Any]:
    """Fetch a site's HTTPS homepage and return its status, URL, and title."""

    ensure_public_host(domain)
    request = Request(f"https://{domain}/", headers={"User-Agent": "typ0/1.0"})
    try:
        response = open_public(request, timeout=10)
    except HTTPError as exc:
        # A 403, 404, or 500 still proves that a site answers.
        exc.close()
        site = {"status": exc.code, "url": exc.geturl(), "title": None}
        if exc.code in ORIGIN_ERROR_STATUSES:
            site["error"] = f"origin unreachable (HTTP {exc.code})"
        return site
    with response:
        content = response.read(512_000)
        # Use the server-declared charset when available; replacement keeps a
        # malformed page from aborting the entire discovery run.
        charset = response.headers.get_content_charset() or "utf-8"
        try:
            text = content.decode(charset, errors="replace")
        except (LookupError, ValueError):
            # The charset is remote input and may be unknown or unusable.
            text = content.decode("utf-8", errors="replace")
        parser = TitleParser()
        parser.feed(text)
        return {
            "status": response.status,
            "url": response.geturl(),
            "title": " ".join(" ".join(parser.title_parts).split()) or None,
        }


def collect_http(
    results: list[DomainResult],
    progress: ProgressCallback | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    verbose: bool = False,
) -> None:
    """Probe the HTTPS endpoint for every DNS-discovered domain."""

    if not results:
        return

    def fetch(result: DomainResult) -> tuple[DomainResult, dict[str, Any]]:
        try:
            response = fetch_site(result.domain)
        except (URLError, OSError, ValueError, HTTPException) as exc:
            response = {"error": str(exc)}
            if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
                response["tls_error"] = True
        return result, response

    with ThreadPoolExecutor(max_workers=min(max_workers, len(results))) as executor:
        futures = [executor.submit(fetch, result) for result in results]
        for index, future in enumerate(as_completed(futures), 1):
            result, response = future.result()
            result.http = response
            if verbose and "error" not in response:
                print(
                    f"HTTPS site found: {result.domain} "
                    f"({sanitize(response.get('title') or 'no title')})"
                )
            if progress:
                progress(index, len(results))


def extract_certificate(domain: str) -> dict[str, Any]:
    """Perform a verified TLS handshake and return selected certificate fields."""

    ensure_public_host(domain)
    context = ssl.create_default_context()
    # Passing ``server_hostname`` enables SNI, which is required by many
    # hosting providers to return the certificate for the requested domain.
    with (
        socket.create_connection((domain, 443), timeout=10) as connection,
        context.wrap_socket(connection, server_hostname=domain) as tls_socket,
    ):
        certificate = tls_socket.getpeercert()
    if not certificate:
        raise ValueError("no certificate was presented")
    return {
        "subject": dict(item[0] for item in certificate.get("subject", ())),
        "issuer": dict(item[0] for item in certificate.get("issuer", ())),
        "not_before": certificate.get("notBefore"),
        "not_after": certificate.get("notAfter"),
        "subject_alt_names": [
            value
            for kind, value in certificate.get("subjectAltName", ())
            if kind == "DNS"
        ],
    }


def collect_certificates(
    results: list[DomainResult],
    progress: ProgressCallback | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> None:
    """Collect certificates wherever TLS answered, even with a rejected one."""

    eligible = [
        result
        for result in results
        if "error" not in result.http
        or "status" in result.http
        or result.http.get("tls_error")
    ]
    if not eligible:
        if progress:
            for index in range(1, len(results) + 1):
                progress(index, len(results))
        return

    def fetch(result: DomainResult) -> tuple[DomainResult, dict[str, Any]]:
        try:
            certificate = extract_certificate(result.domain)
        except (OSError, ssl.SSLError, ValueError) as exc:
            certificate = {"error": str(exc)}
        return result, certificate

    completed = 0
    with ThreadPoolExecutor(max_workers=min(max_workers, len(eligible))) as executor:
        futures = {executor.submit(fetch, result): result for result in eligible}
        for future in as_completed(futures):
            result, certificate = future.result()
            result.certificate = certificate
            completed += 1
            if progress:
                progress(completed, len(results))
    if progress:
        for _ in range(len(results) - len(eligible)):
            completed += 1
            progress(completed, len(results))


def load_rdap_bootstrap(url: str = RDAP_BOOTSTRAP_URL) -> dict[str, str]:
    """Map each TLD to its registry RDAP base URL, using the IANA bootstrap."""

    request = Request(url, headers={"User-Agent": "typ0/1.0"})
    with urlopen(request, timeout=15) as response:
        payload = json.loads(response.read(2_000_000))
    services: dict[str, str] = {}
    try:
        for tlds, urls in payload["services"]:
            base = next((item for item in urls if item.startswith("https://")), None)
            if base:
                for tld in tlds:
                    services[tld.lower()] = base.rstrip("/") + "/"
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("invalid RDAP bootstrap file") from exc
    if not services:
        raise ValueError("RDAP bootstrap file did not contain any service")
    return services


def registrar_name(entities: Any) -> str | None:
    """Return the registrar's name from RDAP entities, ignoring other roles."""

    for entity in entities if isinstance(entities, list) else []:
        if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) > 3 and item[0] == "fn":
                    return str(item[3])
    return None


def lookup_rdap(domain: str, base_url: str) -> dict[str, Any]:
    """Read the registration dates and registrar of one domain from its registry."""

    ensure_public_host(urlparse(base_url).hostname or "")
    request = Request(
        f"{base_url}domain/{domain}",
        headers={"User-Agent": "typ0/1.0", "Accept": "application/rdap+json"},
    )
    with open_public(request, timeout=10) as response:
        payload = json.loads(response.read(1_000_000))
    if not isinstance(payload, dict):
        raise TypeError("RDAP lookup returned an invalid response")
    events = {
        event.get("eventAction"): event.get("eventDate")
        for event in payload.get("events", [])
        if isinstance(event, dict)
    }
    return {
        "created": events.get("registration"),
        "expires": events.get("expiration"),
        "registrar": registrar_name(payload.get("entities")),
    }


def collect_rdap(
    results: list[DomainResult],
    progress: ProgressCallback | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> None:
    """Add registration data from each domain's registry."""

    if not results:
        return
    try:
        services = load_rdap_bootstrap()
    except (URLError, OSError, ValueError, HTTPException) as exc:
        for result in results:
            result.rdap = {"error": f"RDAP bootstrap unavailable: {exc}"}
        return

    def fetch(result: DomainResult) -> tuple[DomainResult, dict[str, Any]]:
        domain = ".".join(split_domain(result.domain))
        base_url = services.get(domain.rsplit(".", 1)[-1])
        if base_url is None:
            return result, {"error": "no RDAP service for this TLD"}
        try:
            registration = lookup_rdap(domain, base_url)
        except HTTPError as exc:
            exc.close()
            registration = {"error": str(exc)}
        except (URLError, OSError, TypeError, ValueError, HTTPException) as exc:
            registration = {"error": str(exc)}
        return result, registration

    workers = min(max_workers, RDAP_MAX_WORKERS, len(results))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(fetch, result) for result in results]
        for index, future in enumerate(as_completed(futures), 1):
            result, registration = future.result()
            result.rdap = registration
            if progress:
                progress(index, len(results))


def certificate_covers(source: str, subject_alt_names: list[str]) -> bool:
    """Return whether a certificate SAN covers the source domain."""

    source = source.lower()
    for name in subject_alt_names:
        name = name.lower()
        if name == source:
            return True
        if (
            name.startswith("*.")
            and source.endswith(name[1:])
            and source.count(".") == name.count(".")
        ):
            return True
    return False


def display_label(domain: str) -> str:
    """Return the first label in Unicode form when it is valid IDNA."""

    label = domain.split(".", 1)[0]
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def damerau_levenshtein(first: str, second: str) -> int:
    """Count edits, where swapping two adjacent characters counts as one."""

    rows = [list(range(len(second) + 1))]
    for i, left in enumerate(first, 1):
        row = [i]
        for j, right in enumerate(second, 1):
            cost = min(
                rows[i - 1][j] + 1,
                row[j - 1] + 1,
                rows[i - 1][j - 1] + (left != right),
            )
            if i > 1 and j > 1 and left == second[j - 2] and first[i - 2] == right:
                cost = min(cost, rows[i - 2][j - 2] + 1)
            row.append(cost)
        rows.append(row)
    return rows[-1][-1]


def is_visual_lookalike(source_name: str, candidate_name: str) -> bool:
    """Return whether one ASCII lookalike replacement turns source into candidate."""

    pairs = list(SEQUENCE_LOOKALIKES)
    for letter, digit in CHARACTER_LOOKALIKES.items():
        pairs += [(letter, digit), (digit, letter)]
    return any(
        source_name[:start] + new + source_name[start + len(old) :] == candidate_name
        for old, new in pairs
        for start in range(len(source_name))
        if source_name.startswith(old, start)
    )


def classify_mutation(source_name: str, candidate_name: str) -> tuple[str, float]:
    """Name how a candidate imitates the source, and how deceptive that is."""

    if candidate_name == source_name:
        return "same name on another TLD", 1.0
    if len(candidate_name) == len(source_name) and all(
        new == old or not new.isascii() for old, new in zip(source_name, candidate_name)
    ):
        return "Unicode lookalike", 0.95
    if is_visual_lookalike(source_name, candidate_name):
        return "visual lookalike", 0.9
    for term in COMMON_DOMAIN_TERMS:
        for rest in (
            candidate_name.removeprefix(f"{term}-"),
            candidate_name.removesuffix(f"-{term}"),
        ):
            if rest != candidate_name and (
                rest == source_name or is_visual_lookalike(source_name, rest)
            ):
                return "added security-related term", 0.8
    if candidate_name.count("-") > source_name.count("-") and (
        candidate_name.replace("-", "") == source_name.replace("-", "")
    ):
        return "inserted hyphen", 0.55
    if candidate_name[:-1] == source_name and candidate_name[-1] in "0123456789":
        return "appended digit", 0.5
    distance = damerau_levenshtein(source_name, candidate_name)
    if distance == 1:
        return "single typo", 0.6
    longest = max(len(source_name), len(candidate_name), 1)
    return "distant name", 0.5 * max(1 - distance / longest, 0)


def host_matches(url: str, domains: tuple[str, ...]) -> bool:
    """Return whether a URL's host is one of the domains or below one."""

    host = (urlparse(url).hostname or "").lower()
    return any(host == domain or host.endswith(f".{domain}") for domain in domains)


def mx_hosts(records: list[str]) -> set[str]:
    """Return MX target hosts without their priorities."""

    return {record.split()[-1].lower().rstrip(".") for record in records if record}


def score_domain(
    source: str,
    result: DomainResult,
    source_mx: list[str] | None = None,
    now: float | None = None,
) -> None:
    """Rank review priority as name proximity times exposure, ignoring content."""

    now = time.time() if now is None else now
    source_label, source_suffix = split_domain(source)
    source_registered = f"{source_label}.{source_suffix}"
    # A direct check of the input may carry a subdomain; candidates never do.
    if result.domain == source:
        label, suffix = split_domain(result.domain)
    else:
        label, _, suffix = result.domain.partition(".")
    mutation, proximity = classify_mutation(
        display_label(source_label), display_label(label)
    )
    if suffix not in {source_suffix, "com"}:
        proximity *= 0.85
    reasons = [f"{mutation}: proximity {round(proximity * 100)}%"]

    reachable = bool(result.http) and "error" not in result.http
    certified = bool(result.certificate) and "error" not in result.certificate
    exposure = 0.0
    if has_records(result) or reachable or certified:
        exposure += 0.45
        reasons.append("domain is registered")
    if result.records.get("MX"):
        exposure += 0.25
        reasons.append("MX record found: domain can receive email")
    if reachable:
        exposure += 0.15
        reasons.append("HTTPS site reachable")
    if certified:
        not_before = result.certificate.get("not_before")
        try:
            issued = ssl.cert_time_to_seconds(not_before) if not_before else None
        except ValueError:
            issued = None
        if issued is not None and now - issued < 30 * 86400:
            exposure += 0.15
            reasons.append("certificate issued in the last 30 days")
        names = result.certificate.get("subject_alt_names", [])
        if certificate_covers(source, names) or certificate_covers(
            source_registered, names
        ):
            exposure += 0.2
            reasons.append("source domain appears in certificate SANs")

    factor = 1.0
    try:
        created = date.fromisoformat(str(result.rdap.get("created"))[:10])
    except ValueError:
        pass
    else:
        age = (datetime.fromtimestamp(now, timezone.utc).date() - created).days
        if age < 90:
            exposure += 0.25
            reasons.append("domain registered in the last 90 days")
        elif age > 5 * 365:
            factor *= 0.5
            reasons.append("domain older than five years: probably legitimate")

    url = str(result.http.get("url") or "")
    # A redirect to the source is only reassuring without a separate mail setup:
    # phishing domains often redirect to the real site while using their own MX.
    own_mx = mx_hosts(result.records.get("MX", []))
    if host_matches(url, (source_registered,)) and (
        not own_mx or own_mx == mx_hosts(source_mx or [])
    ):
        factor *= 0.3
        reasons.append("redirects to the source: probably related to it")
    if host_matches(url, PARKING_HOSTS):
        factor *= 0.6
        reasons.append("domain offered for sale")

    exposure = min(exposure, 1.0)
    score = min(round(100 * proximity * exposure * factor), 100)
    result.mutation = mutation
    result.name_proximity = round(proximity, 2)
    result.exposure = round(exposure, 2)
    result.review_score = score
    result.review_priority = (
        "very_high"
        if score >= 70
        else "high" if score >= 45 else "medium" if score >= 25 else "low"
    )
    result.review_reasons = reasons


def score_results(
    source: str, results: list[DomainResult], source_mx: list[str] | None = None
) -> None:
    """Score each result after all requested discovery steps have completed."""

    for result in results:
        score_domain(source, result, source_mx)


def write_report(
    path: Path,
    source: str,
    candidates: list[str],
    results: list[DomainResult],
    steps: tuple[str, ...],
    confusables_url: str,
    tlds: list[str],
    dns_errors: dict[str, list[str]] | None = None,
) -> None:
    """Serialize the run in a stable, human-readable JSON report."""

    discovered_domains = []
    for result in results:
        item = asdict(result)
        item["locations"] = dict(sorted(item["locations"].items()))
        discovered_domains.append(item)
    report = {
        "tool": "typ0",
        "source_domain": source,
        "steps": list(steps),
        "confusables_source": confusables_url,
        "tlds": tlds,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "discovered_domains": discovered_domains,
        "dns_errors": dict(sorted((dns_errors or {}).items())),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.tmp")
    try:
        temporary_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
        )
        temporary_path.replace(path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise


def parse_args() -> argparse.Namespace:
    """Build the command-line interface and parse its arguments."""

    parser = argparse.ArgumentParser(description="Detect likely typosquatted domains.")
    parser.add_argument("domain", help="Domain to test, with or without a scheme")
    parser.add_argument(
        "-o", "--output", required=True, type=Path, help="JSON report path"
    )
    parser.add_argument(
        "--steps",
        nargs="+",
        choices=STEP_NAMES,
        default=list(DEFAULT_STEPS),
        help="Steps to run (default: all except rdap)",
    )
    parser.add_argument(
        "--confusables-url",
        default=CONFUSABLES_URL,
        help="Unicode confusables.txt URL (default: official Unicode source)",
    )
    tld_group = parser.add_mutually_exclusive_group()
    tld_group.add_argument(
        "--top-tlds",
        action="store_true",
        help="test the source TLD plus the 15 most common TLDs",
    )
    tld_group.add_argument(
        "--tlds",
        help="comma-separated TLDs to test instead of the source TLD (for example: com,fr,net)",
    )
    tld_group.add_argument(
        "--all-tlds",
        action="store_true",
        help="test candidates against all TLDs from the official IANA list",
    )
    parser.add_argument(
        "--tld-list-url",
        default=TLD_LIST_URL,
        help="IANA TLD list URL used with --all-tlds",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help=f"maximum number of concurrent network tasks (default: {DEFAULT_MAX_WORKERS})",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="display intermediate results and the final summary",
    )
    return parser.parse_args()


def print_step(step_number: int, total_steps: int, name: str, message: str) -> None:
    """Print a consistently formatted workflow step heading."""

    print(f"[{step_number}/{total_steps}] {name}: {message}")


class ProgressBar:
    """Render a lightweight terminal progress bar without extra dependencies."""

    def __init__(self, label: str, total: int, width: int = 30) -> None:
        self.label = label
        self.total = total
        self.width = width
        self.last_rendered = -1

    def update(self, current: int, total: int | None = None) -> None:
        if total is not None:
            self.total = total
        completed = min(current, self.total)
        # Rendering every item can be expensive for a large TLD set, so cap
        # updates at roughly one percent while always showing the endpoints.
        render_interval = max(self.total // 100, 1)
        if (
            completed != self.total
            and completed != 0
            and completed - self.last_rendered < render_interval
        ):
            return
        ratio = completed / self.total if self.total else 1
        filled = int(self.width * ratio)
        bar = "#" * filled + "-" * (self.width - filled)
        print(
            f"\r    {self.label}: [{bar}] {completed}/{self.total}",
            end="",
            flush=True,
        )
        self.last_rendered = completed

    def finish(self) -> None:
        self.update(self.total)
        print()


def run_with_progress(
    label: str,
    total: int,
    operation: Callable[[ProgressCallback], Any],
) -> Any:
    """Run an operation with a callback that updates one shared progress bar."""

    progress_bar = ProgressBar(label, total)
    result = operation(lambda current, total: progress_bar.update(current, total))
    progress_bar.finish()
    return result


def print_summary(
    source: str,
    candidates: list[str],
    results: list[DomainResult],
    steps: tuple[str, ...],
) -> None:
    """Print the small set of findings most useful at the end of a run."""

    dns_domains = [result for result in results if has_records(result)]
    email_domains = [result for result in results if result.records.get("MX")]
    https_domains = [
        result for result in results if result.http and "error" not in result.http
    ]
    certificate_domains = [
        result
        for result in results
        if result.certificate and "error" not in result.certificate
    ]

    print("\nSummary")
    print(f"  Source domain: {source}")
    print(f"  Candidates generated: {len(candidates)}")
    if "dns" in steps:
        print(f"  Domains with DNS records: {len(dns_domains)}")
        print(f"  Domains with mail records (MX): {len(email_domains)}")
    if "http" in steps:
        print(f"  HTTPS sites found: {len(https_domains)}")
    if "cert" in steps:
        print(f"  TLS certificates retrieved: {len(certificate_domains)}")
    review_domains = dns_domains or https_domains or certificate_domains
    if review_domains:
        print("  Domains requiring review:")
        for result in sorted(
            review_domains, key=lambda item: item.review_score or 0, reverse=True
        )[:10]:
            print(
                f"    - {result.domain} "
                f"(score: {result.review_score}/100, {result.review_priority})"
            )
        if len(review_domains) > 10:
            print(f"    ... and {len(review_domains) - 10} more")
    print("  Note: these findings indicate possibilities, not proof of typosquatting.")


def main() -> int:
    """Coordinate generation, discovery steps, and report creation."""

    args = parse_args()
    try:
        source = normalize_domain(args.domain)
        if args.workers < 1:
            raise ValueError("--workers must be at least 1")
        steps = tuple(step for step in STEP_NAMES if step in args.steps)
        if "rdap" in steps and "generate" in steps and "dns" not in steps:
            raise ValueError("rdap requires the dns step when generate is used")
        total_steps = len(steps) + 1
        current_step = 0

        def start_step(name: str, message: str) -> None:
            nonlocal current_step
            current_step += 1
            print_step(current_step, total_steps, name, message)

        if "generate" in steps:
            start_step(
                "Generate", "loading Unicode confusables and generating candidates"
            )
            name, source_tld = split_domain(source)
            if source != f"{name}.{source_tld}":
                print(f"    Mutating the registered domain: {name}.{source_tld}")
            # The options are mutually exclusive in argparse; this branch
            # chooses the requested TLD source while preserving the default.
            if args.tlds is not None:
                tlds = parse_tlds(args.tlds)
            elif args.top_tlds:
                tlds = list(dict.fromkeys([source_tld, *TOP_TLDS]))
            elif args.all_tlds:
                tlds = load_tlds(args.tld_list_url)
            else:
                tlds = [source_tld]
            unicode_domains = run_with_progress(
                "Candidates",
                0,
                lambda progress: generate_candidates(
                    source, tlds, args.confusables_url, progress
                ),
            )
        else:
            # Without generation, later steps operate only on the supplied
            # domain. This makes ``--steps dns`` useful for a direct check.
            if args.tlds is not None or args.top_tlds or args.all_tlds:
                raise ValueError("TLD selection requires the generate step")
            unicode_domains = {source: source}
            tlds = [split_domain(source)[1]]
        # The IDNA form is used for network operations; the Unicode form is
        # retained for readers of the report.
        candidates = sorted(unicode_domains)
        if "generate" in steps:
            print(
                "    Candidates after IDNA conversion, deduplication, and "
                f"source removal: {len(candidates)}"
            )
        if args.verbose and "generate" in steps:
            print(f"    Generated {len(candidates)} candidate domain(s).")
        results = [
            DomainResult(domain, unicode_domains.get(domain)) for domain in candidates
        ]
        dns_errors: dict[str, list[str]] = {}
        if "dns" in steps:
            start_step("DNS", f"checking {len(candidates)} candidate domain(s)")
            results = run_with_progress(
                "DNS candidates",
                len(candidates),
                lambda progress: resolve_dns(
                    candidates,
                    unicode_domains,
                    progress,
                    args.workers,
                    args.verbose,
                    dns_errors,
                ),
            )
            if dns_errors:
                print(
                    f"typ0: warning: DNS queries failed for {len(dns_errors)} of "
                    f"{len(candidates)} domain(s); results may be incomplete",
                    file=sys.stderr,
                )
            if args.verbose:
                print(f"    Found DNS records for {len(results)} domain(s).")
        if "geo" in steps:
            start_step(
                "Geolocation", f"looking up IP addresses for {len(results)} domain(s)"
            )
            run_with_progress(
                "IP addresses",
                0,
                lambda progress: collect_locations(results, progress, args.workers),
            )
            location_count = sum(len(result.locations) for result in results)
            if args.verbose:
                print(f"    Processed {location_count} IP address(es).")
        if "http" in steps:
            start_step("HTTPS", f"checking {len(results)} discovered domain(s)")
            run_with_progress(
                "HTTPS candidates",
                len(results),
                lambda progress: collect_http(
                    results, progress, args.workers, args.verbose
                ),
            )
            available_count = sum("error" not in result.http for result in results)
            if args.verbose:
                print(f"    Found {available_count} HTTPS site(s).")
        if "cert" in steps:
            start_step(
                "Certificates", f"retrieving certificates for {len(results)} domain(s)"
            )
            run_with_progress(
                "Certificates",
                len(results),
                lambda progress: collect_certificates(results, progress, args.workers),
            )
            certificate_count = sum(
                bool(result.certificate) and "error" not in result.certificate
                for result in results
            )
            if args.verbose:
                print(f"    Retrieved {certificate_count} certificate(s).")
        if "rdap" in steps:
            start_step("RDAP", f"asking registries about {len(results)} domain(s)")
            run_with_progress(
                "RDAP lookups",
                len(results),
                lambda progress: collect_rdap(results, progress, args.workers),
            )
            if args.verbose:
                found = sum(bool(result.rdap.get("created")) for result in results)
                print(f"    Found {found} registration date(s).")
        source_mx: list[str] = []
        if "dns" in steps and shutil.which("dig"):
            # Used to recognize domains that belong to the source's owner.
            try:
                source_mx = resolve_dns_record(
                    ".".join(split_domain(source)), "MX", True
                )
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print(
                    sanitize(f"typ0: warning: source MX lookup failed: {exc}"),
                    file=sys.stderr,
                )
        score_results(source, results, source_mx)
        start_step("Report", f"writing results to {args.output}")
        write_report(
            args.output,
            source,
            candidates,
            results,
            steps,
            args.confusables_url,
            tlds,
            dns_errors,
        )
        print(f"Report written to {args.output}")
        print_summary(source, candidates, results, steps)
        return 0
    except (ValueError, OSError, URLError, HTTPException) as exc:
        print(f"typ0: error: {sanitize(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
