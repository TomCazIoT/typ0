import contextlib
import io
import json
import sys
import tempfile
import unittest
from email.message import Message
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).parents[1]))

import typ0


def completed(stdout: str):
    return typ0.subprocess.CompletedProcess([], 0, stdout, "")


class FakeResponse(io.BytesIO):
    status = 200

    def __init__(self, body: bytes, charset: str = "utf-8") -> None:
        super().__init__(body)
        self.headers = Message()
        self.headers["Content-Type"] = f"text/html; charset={charset}"

    def geturl(self) -> str:
        return "https://example.com/"


def address_info(ip: str):
    return [(typ0.socket.AF_INET, 1, 6, "", (ip, 443))]


class DomainParsingTests(unittest.TestCase):
    def test_normalize_domain_accepts_schemeless_and_url_inputs(self) -> None:
        self.assertEqual(typ0.normalize_domain(" Example.COM. "), "example.com")
        self.assertEqual(
            typ0.normalize_domain("https://Example.COM/path"),
            "example.com",
        )

    def test_normalize_domain_converts_internationalized_domain(self) -> None:
        self.assertEqual(
            typ0.normalize_domain("münich.de"),
            "xn--mnich-kva.de",
        )

    def test_normalize_domain_rejects_missing_tld(self) -> None:
        with self.assertRaisesRegex(ValueError, "hostname and a TLD"):
            typ0.normalize_domain("localhost")

    def test_normalize_domain_rejects_invalid_hostnames(self) -> None:
        for value in (
            "ex ample.com",
            "exa_mple.com",
            "-foo.com",
            "foo-.com",
            "1.2.3.4",
            "foo.c",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                typ0.normalize_domain(value)

    def test_parse_tlds_strips_dots_and_deduplicates(self) -> None:
        self.assertEqual(
            typ0.parse_tlds(" .com, fr, .com,net. "),
            ["com", "fr", "net"],
        )

    def test_parse_tlds_rejects_empty_value(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least one TLD"):
            typ0.parse_tlds(" , . ")

    def test_parse_tlds_rejects_invalid_tld(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid TLD"):
            typ0.parse_tlds("com, bad tld")


class DNSResolutionTests(unittest.TestCase):
    @patch.object(typ0.shutil, "which", return_value="/usr/bin/dig")
    @patch.object(
        typ0.subprocess,
        "run",
        return_value=type(
            "Completed",
            (),
            {
                "returncode": 0,
                "stdout": "192.0.2.1.\n",
                "stderr": "",
            },
        )(),
    )
    def test_prefers_dig_when_available(self, run, which) -> None:
        self.assertEqual(
            typ0.resolve_dns_record("example.com", "A"),
            ["192.0.2.1"],
        )
        which.assert_called_once_with("dig")
        run.assert_called_once()

    @patch.object(typ0.shutil, "which", return_value="/usr/bin/dig")
    @patch.object(
        typ0.subprocess,
        "run",
        return_value=type(
            "Completed",
            (),
            {
                "returncode": 0,
                "stdout": "10 mail.example.com.\n",
                "stderr": "",
            },
        )(),
    )
    def test_resolves_mx_records_with_dig(self, run, _which) -> None:
        self.assertEqual(
            typ0.resolve_dns_record("example.com", "MX"),
            ["10 mail.example.com"],
        )
        run.assert_called_once()

    @patch.object(typ0.shutil, "which", return_value="/usr/bin/dig")
    @patch.object(typ0, "resolve_dns_record")
    def test_marks_domain_as_email_capable_when_mx_exists(
        self, resolve_record, _which
    ) -> None:
        resolve_record.side_effect = lambda _domain, record_type, _dig_available: {
            "A": ["192.0.2.1"],
            "AAAA": [],
            "CNAME": [],
            "MX": ["10 mail.example.com"],
            "NS": [],
        }[record_type]

        results = typ0.resolve_dns(["example.com"], {"example.com": "example.com"})

        self.assertTrue(results[0].email_capable)
        self.assertEqual(results[0].records["MX"], ["10 mail.example.com"])

    @patch.object(typ0.shutil, "which", return_value=None)
    @patch.object(typ0, "resolve_dns_record", return_value=[])
    def test_skips_mx_without_dig(self, resolve_record, _which) -> None:
        typ0.resolve_dns(["example.com"], {"example.com": "example.com"})

        record_types = [call.args[1] for call in resolve_record.call_args_list]
        self.assertNotIn("MX", record_types)
        self.assertNotIn("NS", record_types)

    @patch.object(typ0.shutil, "which", return_value="/usr/bin/dig")
    @patch.object(typ0, "resolve_dns_record")
    def test_keeps_domain_with_only_ns_records(self, resolve_record, _which) -> None:
        resolve_record.side_effect = lambda _domain, record_type, _dig: (
            ["ns1.example.net"] if record_type == "NS" else []
        )

        results = typ0.resolve_dns(["example.net"], {})
        typ0.score_domain("example.com", results[0])

        self.assertEqual(results[0].records, {"NS": ["ns1.example.net"]})
        self.assertIn("domain is registered", results[0].review_reasons)

    @patch.object(typ0.subprocess, "run")
    def test_dig_ignores_localhost_mx(self, run) -> None:
        run.return_value = completed("0 localhost.\n")

        self.assertEqual(typ0.resolve_dns_record("example.com", "MX", True), [])

    @patch.object(
        typ0.shutil,
        "which",
        return_value=None,
    )
    @patch.object(
        typ0.socket,
        "getaddrinfo",
        return_value=[
            (typ0.socket.AF_INET, 1, 6, "", ("192.0.2.1", 0)),
            (typ0.socket.AF_INET, 1, 6, "", ("192.0.2.1", 0)),
        ],
    )
    def test_resolves_a_records_without_dig(self, _getaddrinfo, _which) -> None:
        self.assertEqual(
            typ0.resolve_dns_record("example.com", "A"),
            ["192.0.2.1"],
        )

    @patch.object(
        typ0.socket,
        "gethostbyname_ex",
        return_value=("target.example.net.", ["www.example.com"], ["192.0.2.1"]),
    )
    def test_cname_fallback_returns_target(self, _gethostbyname_ex) -> None:
        self.assertEqual(
            typ0.resolve_dns_record("www.example.com", "CNAME", False),
            ["target.example.net"],
        )

    @patch.object(
        typ0.socket,
        "gethostbyname_ex",
        return_value=("example.com", [], ["192.0.2.1"]),
    )
    def test_cname_fallback_ignores_queried_name(self, _gethostbyname_ex) -> None:
        self.assertEqual(typ0.resolve_dns_record("example.com", "CNAME", False), [])

    @patch.object(typ0.subprocess, "run")
    def test_dig_ignores_null_mx(self, run) -> None:
        run.return_value = completed("0 .\n")

        self.assertEqual(typ0.resolve_dns_record("example.com", "MX", True), [])

    @patch.object(typ0.subprocess, "run")
    def test_dig_drops_cname_targets_from_address_answers(self, run) -> None:
        run.return_value = completed("target.example.\n192.0.2.1\n")

        self.assertEqual(
            typ0.resolve_dns_record("example.com", "A", True), ["192.0.2.1"]
        )

    @patch.object(typ0.shutil, "which", return_value="/usr/bin/dig")
    @patch.object(typ0, "resolve_dns_record", side_effect=OSError("network down"))
    def test_reports_dns_failures_of_dropped_domains(self, _resolve, _which) -> None:
        errors: dict[str, list[str]] = {}

        results = typ0.resolve_dns(["a.com"], {}, errors=errors)

        self.assertEqual(results, [])
        self.assertIn("network down", errors["a.com"][0])

    @patch.object(typ0.shutil, "which", return_value=None)
    @patch.object(
        typ0,
        "resolve_dns_record",
        side_effect=typ0.socket.gaierror(typ0.socket.EAI_NONAME, "unknown name"),
    )
    def test_unknown_name_is_not_a_dns_failure(self, _resolve, _which) -> None:
        errors: dict[str, list[str]] = {}

        typ0.resolve_dns(["a.com"], {}, errors=errors)

        self.assertEqual(errors, {})

    def test_rejects_unsupported_record_type(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported DNS record type"):
            typ0.resolve_dns_record("example.com", "TXT")

    @patch.object(typ0.shutil, "which", return_value=None)
    def test_mx_requires_dig_for_socket_fallback(self, _which) -> None:
        with self.assertRaisesRegex(RuntimeError, "MX lookup requires dig"):
            typ0.resolve_dns_record("example.com", "MX")


class DiscoveryTests(unittest.TestCase):
    @patch.object(typ0, "lookup_location", return_value={"country": "US"})
    def test_collect_locations_skips_private_and_deduplicates(self, lookup) -> None:
        first = typ0.DomainResult(
            "first.com",
            records={"A": ["192.168.1.1", "8.8.8.8"]},
        )
        second = typ0.DomainResult("second.com", records={"A": ["8.8.8.8"]})

        typ0.collect_locations([first, second])

        lookup.assert_called_once_with("8.8.8.8")
        self.assertNotIn("192.168.1.1", first.locations)
        self.assertEqual(first.locations["8.8.8.8"], {"country": "US"})
        self.assertEqual(second.locations["8.8.8.8"], {"country": "US"})

    @patch.object(typ0, "fetch_site", side_effect=typ0.HTTPException("bad response"))
    def test_collect_http_records_http_exception(self, _fetch_site) -> None:
        result = typ0.DomainResult("example.com")

        typ0.collect_http([result])

        self.assertIn("bad response", result.http["error"])

    @patch.object(typ0, "urlopen", return_value=io.BytesIO(b"[]"))
    def test_lookup_location_rejects_non_object_payload(self, _urlopen) -> None:
        with self.assertRaisesRegex(TypeError, "invalid response"):
            typ0.lookup_location("8.8.8.8")


class CandidateGenerationTests(unittest.TestCase):
    @patch.object(typ0, "load_confusables", return_value={})
    def test_generates_multiple_mutation_families(self, _load_confusables) -> None:
        candidates = typ0.generate_candidates("example.com", ["com", "fr"])

        self.assertIn("examp1e.com", candidates)
        self.assertIn("login-example.fr", candidates)
        self.assertIn("example-login.com", candidates)
        self.assertIn("example0.com", candidates)
        self.assertNotIn("example.com", candidates)

    @patch.object(typ0, "load_confusables", return_value={"e": {"é"}})
    def test_converts_unicode_candidates_to_idna(self, _load_confusables) -> None:
        candidates = typ0.generate_candidates("example.com", ["com"])

        self.assertIn("xn--xample-9ua.com", candidates)

    @patch.object(typ0, "load_confusables", return_value={"e": {"é"}})
    def test_preserves_unicode_candidate_mapping(self, _load_confusables) -> None:
        candidates = typ0.generate_candidates("example.com", ["com"])

        self.assertEqual(candidates["xn--xample-9ua.com"], "éxample.com")


class SafetyTests(unittest.TestCase):
    @patch.object(typ0, "ensure_public_host")
    @patch.object(typ0, "open_public")
    def test_unknown_charset_falls_back_to_utf8(self, open_public, _check) -> None:
        for charset in ("bogus-xyz", "rot13", "idna"):
            with self.subTest(charset=charset):
                open_public.return_value = FakeResponse(b"<title>a</title>", charset)
                self.assertEqual(typ0.fetch_site("example.com")["title"], "a")

    @patch.object(typ0, "ensure_public_host")
    @patch.object(typ0, "open_public")
    def test_http_error_status_means_site_exists(self, open_public, _check) -> None:
        open_public.side_effect = HTTPError(
            "https://example.com/", 403, "Forbidden", Message(), None
        )

        self.assertEqual(typ0.fetch_site("example.com")["status"], 403)

    @patch.object(typ0, "extract_certificate", return_value={})
    @patch.object(typ0, "ensure_public_host")
    @patch.object(typ0, "open_public")
    def test_cloudflare_origin_error_is_not_a_reachable_site(
        self, open_public, _check, extract_certificate
    ) -> None:
        open_public.side_effect = HTTPError(
            "https://example.com/", 525, "SSL handshake failed", Message(), None
        )
        result = typ0.DomainResult("example.com")

        typ0.collect_http([result])
        typ0.collect_certificates([result])

        self.assertEqual(result.http["status"], 525)
        self.assertIn("error", result.http)
        extract_certificate.assert_called_once_with("example.com")

    def test_refuses_non_public_addresses(self) -> None:
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"):
            with (
                self.subTest(ip=ip),
                patch.object(typ0.socket, "getaddrinfo", return_value=address_info(ip)),
                self.assertRaisesRegex(ValueError, "non-public"),
            ):
                typ0.ensure_public_host("example.com")

    @patch.object(typ0.socket, "getaddrinfo", return_value=address_info("127.0.0.1"))
    def test_refuses_redirect_to_non_public_address(self, _getaddrinfo) -> None:
        handler = typ0.PublicRedirectHandler()
        request = typ0.Request("https://example.com/")

        with self.assertRaisesRegex(ValueError, "non-public"):
            handler.redirect_request(
                request, None, 302, "Found", Message(), "http://internal.test/"
            )

    @patch.object(typ0.socket, "create_connection")
    @patch.object(typ0.socket, "getaddrinfo", return_value=address_info("127.0.0.1"))
    def test_certificate_probe_refuses_non_public_host(
        self, _getaddrinfo, create_connection
    ) -> None:
        with self.assertRaises(ValueError):
            typ0.extract_certificate("example.com")

        create_connection.assert_not_called()

    @patch.object(typ0, "fetch_site")
    def test_verbose_output_strips_control_characters(self, fetch_site) -> None:
        fetch_site.return_value = {"title": "\x1b[2Jhi\u202e"}
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            typ0.collect_http([typ0.DomainResult("example.com")], verbose=True)

        self.assertNotIn("\x1b", output.getvalue())
        self.assertNotIn("\u202e", output.getvalue())

    @patch.object(typ0, "lookup_location", side_effect=IncompleteRead(b""))
    def test_collect_locations_records_http_exception(self, _lookup) -> None:
        result = typ0.DomainResult("example.com", records={"A": ["8.8.8.8"]})

        typ0.collect_locations([result])

        self.assertIn("error", result.locations["8.8.8.8"])

    @patch.object(typ0, "extract_certificate")
    @patch.object(typ0, "fetch_site")
    def test_certificate_is_probed_after_verification_failure(
        self, fetch_site, extract_certificate
    ) -> None:
        failure = typ0.ssl.SSLCertVerificationError("self-signed certificate")
        fetch_site.side_effect = typ0.URLError(failure)
        extract_certificate.side_effect = failure
        result = typ0.DomainResult("example.com")

        typ0.collect_http([result])
        typ0.collect_certificates([result])

        extract_certificate.assert_called_once_with("example.com")
        self.assertIn("self-signed", result.certificate["error"])


class DetectionTests(unittest.TestCase):
    def generate(self, source: str, tlds: list[str]) -> dict[str, str]:
        with patch.object(typ0, "load_confusables", return_value={}):
            return typ0.generate_candidates(source, tlds)

    def test_includes_same_name_on_other_tlds(self) -> None:
        candidates = self.generate("example.com", ["com", "fr"])

        self.assertIn("example.fr", candidates)
        self.assertNotIn("example.com", candidates)

    def test_mutates_registered_label_of_subdomain_input(self) -> None:
        candidates = self.generate("www.paypal.co.uk", ["co.uk"])

        self.assertIn("paypa1.co.uk", candidates)
        self.assertNotIn("paypal.co.uk", candidates)
        self.assertFalse(any("www" in candidate for candidate in candidates))

    def test_mutates_decoded_internationalized_label(self) -> None:
        candidates = self.generate("xn--mnich-kva.de", ["de"])

        self.assertIn("münch.de", candidates.values())
        self.assertFalse(any("xn--" in value for value in candidates.values()))

    def test_generates_sequence_azerty_and_vowel_mutations(self) -> None:
        candidates = self.generate("modern.com", ["com"])
        for expected in ("rnodern.com", "modem.com", "madern.com"):
            self.assertIn(expected, candidates)
        self.assertIn("qzur.com", self.generate("azur.com", ["com"]))
        self.assertIn("lpha.com", self.generate("mpha.com", ["com"]))

    def test_score_ignores_traits_already_in_source(self) -> None:
        result = typ0.DomainResult("my-site24.net")

        typ0.score_domain("my-site24.com", result)

        self.assertEqual(
            result.review_reasons, ["same name on another TLD: proximity 85%"]
        )

    def test_score_compares_registered_label_of_subdomain_source(self) -> None:
        result = typ0.DomainResult("paypa1.com")

        typ0.score_domain("www.paypal.com", result)

        self.assertEqual(result.review_reasons[0], "visual lookalike: proximity 90%")


class ScoringTests(unittest.TestCase):
    def test_score_uses_observations_and_assigns_priority(self) -> None:
        result = typ0.DomainResult(
            "examp1e-login.com",
            records={"A": ["192.0.2.1"], "MX": ["10 mail.example.net"]},
            http={"status": 200},
            certificate={"subject_alt_names": []},
        )

        typ0.score_domain("example.com", result)

        self.assertIsNotNone(result.review_score)
        self.assertGreaterEqual(result.review_score, 50)
        self.assertEqual(result.review_priority, "high")
        self.assertTrue(any("HTTPS" in reason for reason in result.review_reasons))

    def test_score_does_not_compare_page_content(self) -> None:
        first = typ0.DomainResult("example0.com", http={"title": "Original"})
        second = typ0.DomainResult("example0.com", http={"title": "Unrelated"})

        typ0.score_domain("example.com", first)
        typ0.score_domain("example.com", second)

        self.assertEqual(first.review_score, second.review_score)
        self.assertEqual(first.review_reasons, second.review_reasons)

    def test_score_uses_unicode_name_for_similarity(self) -> None:
        result = typ0.DomainResult(
            "xn--xample-9ua.com",
            unicode_domain="éxample.com",
        )

        typ0.score_domain("example.com", result)

        self.assertEqual(result.review_reasons, ["Unicode lookalike: proximity 95%"])

    def test_score_decodes_punycode_source_label(self) -> None:
        from_idna = typ0.DomainResult(
            "xn--mnich0-3ya.de",
            unicode_domain="münich0.de",
        )
        from_unicode = typ0.DomainResult(
            "xn--mnich0-3ya.de",
            unicode_domain="münich0.de",
        )

        typ0.score_domain("xn--mnich-kva.de", from_idna)
        typ0.score_domain("münich.de", from_unicode)

        self.assertEqual(from_idna.review_score, from_unicode.review_score)
        self.assertEqual(from_idna.review_reasons, from_unicode.review_reasons)

    def test_certificate_covers_wildcard_subdomain(self) -> None:
        self.assertTrue(typ0.certificate_covers("www.example.com", ["*.example.com"]))
        self.assertFalse(typ0.certificate_covers("example.com", ["*.example.com"]))


NOW = typ0.ssl.cert_time_to_seconds("Nov 30 00:00:00 2026 GMT")


def scored(domain: str, source_mx: list[str] | None = None, **fields):
    result = typ0.DomainResult(domain, **fields)
    typ0.score_domain("shinary.fr", result, source_mx, now=NOW)
    return result


SITE = {"status": 200, "url": "https://shinery.com/"}
MAIL = {"A": ["192.0.2.1"], "MX": ["10 mx.example.net"]}


class FormulaTests(unittest.TestCase):
    def test_classifies_each_mutation(self) -> None:
        for candidate, expected in (
            ("shinary", 1.0),
            ("sh\u0456nary", 0.95),
            ("sh1nary", 0.9),
            ("shinary-login", 0.8),
            ("secure-sh1nary", 0.8),
            ("shinray", 0.6),
            ("sinary", 0.6),
            ("shi-nary", 0.55),
            ("shinary1", 0.5),
        ):
            with self.subTest(candidate=candidate):
                self.assertEqual(
                    typ0.classify_mutation("shinary", candidate)[1], expected
                )
        self.assertLess(typ0.classify_mutation("shinary", "banana")[1], 0.3)

    def test_registered_exact_name_is_high_without_any_service(self) -> None:
        result = scored("shinary.com", records={"NS": ["ns1.example.net"]})

        self.assertEqual((result.review_score, result.review_priority), (45, "high"))

    def test_activity_cannot_promote_a_distant_name(self) -> None:
        result = scored("shiny-things.com", records=MAIL, http=SITE)

        self.assertLess(result.review_score, 45)

    def test_recent_certificate_adds_exposure(self) -> None:
        recent = {"not_before": "Nov 24 19:29:41 2026 GMT"}
        old = {"not_before": "Feb  6 10:14:18 2026 GMT"}

        first = scored("shinery.com", records=MAIL, http=SITE, certificate=recent)
        second = scored("shinery.com", records=MAIL, http=SITE, certificate=old)

        self.assertEqual((first.review_score, second.review_score), (60, 51))

    def test_redirect_to_source_without_other_mail_is_discounted(self) -> None:
        site = {"status": 200, "url": "https://www.shinary.fr/"}
        records = {"A": ["192.0.2.1"]}

        result = scored("shinery.com", records=records, http=site)

        self.assertEqual(result.review_score, 11)

    def test_redirect_to_source_with_own_mail_is_not_discounted(self) -> None:
        site = {"status": 200, "url": "https://shinary.fr/"}

        result = scored("shinery.com", ["1 mx.shinary.fr"], records=MAIL, http=site)

        self.assertEqual(result.review_score, 51)

    def test_shared_mail_provider_alone_is_not_discounted(self) -> None:
        result = scored("shinery.com", MAIL["MX"], records=MAIL)

        self.assertEqual(result.review_score, 42)

    def test_domain_for_sale_is_discounted(self) -> None:
        site = {"status": 200, "url": "https://sedo.com/search/details/"}

        result = scored("shinar.de", records={"A": ["192.0.2.1"]}, http=site)

        self.assertIn("domain offered for sale", result.review_reasons)
        self.assertEqual(result.review_priority, "low")

    def test_domain_age_changes_the_score(self) -> None:
        for created, expected in (
            ("2026-11-01T10:00:00Z", 57),
            ("2024-01-01T10:00:00Z", 42),
            ("2010-01-01T10:00:00Z", 21),
            (None, 42),
        ):
            with self.subTest(created=created):
                result = scored("shinery.com", records=MAIL, rdap={"created": created})
                self.assertEqual(result.review_score, expected)


BOOTSTRAP = (
    b'{"services": [[["com"], ["https://rdap.example.net/com/v1"]],'
    b' [["zz"], ["http://rdap.example.net/"]]]}'
)
REGISTRATION = (
    b'{"events": [{"eventAction": "registration", "eventDate": "2026-11-01T00:00:00Z"},'
    b' {"eventAction": "expiration", "eventDate": "2027-11-01T00:00:00Z"}],'
    b' "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Someone"]]]},'
    b' {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}]}'
)


class RDAPTests(unittest.TestCase):
    @patch.object(typ0, "urlopen", return_value=io.BytesIO(BOOTSTRAP))
    def test_bootstrap_keeps_https_services_only(self, _urlopen) -> None:
        self.assertEqual(
            typ0.load_rdap_bootstrap(),
            {"com": "https://rdap.example.net/com/v1/"},
        )

    @patch.object(typ0, "ensure_public_host")
    @patch.object(typ0, "open_public", return_value=io.BytesIO(REGISTRATION))
    def test_lookup_reads_dates_and_registrar_only(self, open_public, _check) -> None:
        data = typ0.lookup_rdap("example.com", "https://rdap.example.net/")

        self.assertEqual(
            data,
            {
                "created": "2026-11-01T00:00:00Z",
                "expires": "2027-11-01T00:00:00Z",
                "registrar": "Example Registrar",
            },
        )
        self.assertEqual(
            open_public.call_args.args[0].full_url,
            "https://rdap.example.net/domain/example.com",
        )

    @patch.object(
        typ0,
        "lookup_rdap",
        side_effect=HTTPError("https://x/", 429, "Too Many", Message(), None),
    )
    @patch.object(typ0, "load_rdap_bootstrap", return_value={"com": "https://x/"})
    def test_failures_are_stored_per_domain(self, _bootstrap, _lookup) -> None:
        first = typ0.DomainResult("a.com")
        second = typ0.DomainResult("b.zz")

        typ0.collect_rdap([first, second])

        self.assertIn("429", first.rdap["error"])
        self.assertIn("no RDAP service", second.rdap["error"])

    @patch.object(typ0, "load_rdap_bootstrap", side_effect=OSError("down"))
    def test_unavailable_bootstrap_does_not_abort(self, _bootstrap) -> None:
        result = typ0.DomainResult("a.com")

        typ0.collect_rdap([result])

        self.assertIn("down", result.rdap["error"])

    def test_rdap_is_opt_in(self) -> None:
        self.assertNotIn("rdap", typ0.DEFAULT_STEPS)

    @patch.object(
        sys,
        "argv",
        ["typ0.py", "example.com", "-o", "r.json", "--steps", "generate", "rdap"],
    )
    def test_main_refuses_rdap_on_unfiltered_candidates(self) -> None:
        errors = io.StringIO()

        with contextlib.redirect_stderr(errors):
            self.assertEqual(typ0.main(), 2)

        self.assertIn("requires the dns step", errors.getvalue())


class OutputTests(unittest.TestCase):
    def test_summary_lists_review_priority(self) -> None:
        result = typ0.DomainResult(
            "example0.com",
            records={"A": ["192.0.2.1"]},
        )
        typ0.score_domain("example.com", result)
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            typ0.print_summary(
                "example.com",
                ["example0.com"],
                [result],
                ("generate", "dns"),
            )

        text = output.getvalue()
        self.assertIn("example0.com", text)
        self.assertIn("score:", text)
        self.assertIn("not proof of typosquatting", text)

    def test_write_report_sorts_locations_and_creates_parent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "report.json"
            result = typ0.DomainResult(
                "example0.com",
                locations={
                    "8.8.8.8": {"city": "B"},
                    "1.1.1.1": {"city": "A"},
                },
            )

            typ0.write_report(
                path,
                "example.com",
                ["example0.com"],
                [result],
                ("dns",),
                "https://example.test/confusables.txt",
                ["com"],
            )
            report = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(
            list(report["discovered_domains"][0]["locations"]),
            ["1.1.1.1", "8.8.8.8"],
        )

    @patch.object(
        sys,
        "argv",
        [
            "typ0.py",
            "example.com",
            "-o",
            "report.json",
            "--steps",
            "generate",
            "--tlds",
            "",
        ],
    )
    def test_main_rejects_empty_tlds(self) -> None:
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(typ0.main(), 2)

    @patch.object(
        sys,
        "argv",
        ["typ0.py", "example.com", "-o", "report.json", "--steps", "dns", "--top-tlds"],
    )
    def test_main_rejects_tld_selection_without_generate(self) -> None:
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(typ0.main(), 2)


if __name__ == "__main__":
    unittest.main()
