# typ0
Typosquatting detection tool to identify potentially malicious lookalike domains.

## Usage

`typ0` is a standard-library Python 3.10+ CLI that generates common lookalike domains,
including Unicode confusables from the official Unicode [confusables.txt](https://www.unicode.org/Public/security/latest/confusables.txt) data,
resolves them with `dig` when available (and otherwise Python's standard-library
DNS resolver), checks whether domains can receive email through MX records,
optionally looks up IP geolocation, checks HTTPS pages,
and extracts TLS certificate information.

```bash
python3 typ0.py example.com --output report.json
```

By default, variants keep the TLD of the input domain. To test the input TLD
plus the 15 most common TLDs, use:

```bash
python3 typ0.py example.com --output report.json --top-tlds
```

To test a selected list of TLDs, use a comma-separated argument:

```bash
python3 typ0.py example.com --output report.json --tlds com,net,org,fr
```

To use every public TLD in the official IANA list, opt in explicitly:

```bash
python3 typ0.py example.com --output report.json --all-tlds
```

This can create a very large number of candidates and DNS/HTTPS requests. Use
`--tld-list-url` to provide a compatible mirror of the IANA TLD list.

The report is JSON. The `--steps` option selects the operations to run:

```bash
python3 typ0.py example.com --output report.json \
  --steps generate dns http cert
```

Available steps are `generate`, `dns`, `geo`, `http`, `cert`, and `rdap`. By
default all steps except `rdap` are enabled. The TLD selection options (`--top-tlds`, `--tlds`, and
`--all-tlds`) require `generate` to be included in `--steps`. DNS lookups use
`dig` when it is installed and fall back to the operating system resolver
through Python's standard library otherwise. The `MX` record is used to identify
domains that could receive email and to add that signal to the review score. MX
and NS lookups require `dig`; when it is absent, the other DNS checks still use
the `socket` fallback, but email capability cannot be determined and domains that
are registered without any address are missed. NS records keep such domains in
the report but add no score points. A null or `localhost` MX is ignored. The `geo` step
sends discovered public IP addresses to the public `https://ipwho.is/` API for
geolocation; non-public addresses are skipped. The generation step downloads
the official Unicode source over HTTPS; use `--confusables-url` to provide a
mirror or a local HTTP server.
Network operations use a ten-second timeout, except the Unicode source download,
which uses fifteen seconds. The `socket` resolver fallback is subject to the
operating system resolver's timeouts and may exceed ten seconds.

Network checks run concurrently with a bounded worker pool. Use `--workers` to
control the maximum number of simultaneous tasks; it defaults to 8:

```bash
python3 typ0.py example.com --output report.json --top-tlds --workers 4
```

By default, the console displays the workflow steps, their progress bars, and
the final summary. Intermediate findings are hidden. Use `--verbose` to display
those findings as they are collected:

```bash
python3 typ0.py example.com --output report.json --verbose
```

During execution, typ0 displays the current step, its position in the workflow,
and a progress bar based on the number of candidates, IPs, or certificates
processed. The report-writing step is always displayed as the final step.

Only the registered label of the supplied domain is mutated (`paypal` for
`www.paypal.com`); its suffix is preserved unless `--top-tlds`, `--tlds`, or
`--all-tlds` is used, in which case the unchanged name is also tested on the
other TLDs. Two-label suffixes such as `co.uk` are recognized from a short
built-in list, not the full Public Suffix List. The TLD selection options are
mutually exclusive.
The generated mutations include character omissions, repetitions, adjacent
QWERTY and AZERTY keyboard substitutions, vowel substitutions, lookalike
sequences such as `rn/m`, `vv/w` and `cl/d`, letter/digit lookalikes such as `o/0` and `l/1`,
transpositions, hyphen insertion, appended digits, common security-related
prefixes and suffixes, and Unicode confusable substitutions. Unicode
candidates are converted to IDNA (punycode) before DNS and HTTPS requests;
both forms are included in the report.

## Score calculation

The score answers two questions: can this domain pass for yours, and is it ready
to be used? It does not read page content.

```text
score = 100 x name proximity x exposure x corrections   (capped at 100)
```

**Name proximity** compares the registered labels in Unicode form:

| Resemblance | Proximity |
| --- | ---: |
| Same name on another TLD | 1.00 |
| Unicode lookalike | 0.95 |
| ASCII visual lookalike (`0/o`, `1/l`, `rn/m`, `vv/w`, `cl/d`) | 0.90 |
| Added security-related term | 0.80 |
| Single typo (an adjacent swap counts as one) | 0.60 |
| Inserted hyphen | 0.55 |
| Appended digit | 0.50 |
| Anything else | `0.5 x (1 - distance / length)` |

It is multiplied by 0.85 for a TLD that is neither the source TLD nor `com`.

**Exposure** is the sum of these signals, capped at 1.0:

| Signal | Exposure |
| --- | ---: |
| Registered (any DNS record, or a site or certificate) | 0.45 |
| Usable `MX` record | +0.25 |
| Reachable HTTPS site | +0.15 |
| Certificate issued in the last 30 days | +0.15 |
| Source domain present in the certificate SANs | +0.20 |
| Registered in the last 90 days (`rdap` step) | +0.25 |

**Corrections** multiply the result:

| Case | Factor |
| --- | ---: |
| Redirects to the source, with no MX or the same MX hosts as the source | 0.3 |
| Redirects to a domain marketplace | 0.6 |
| Older than five years (`rdap` step) | 0.5 |

Priorities: `very_high` from 70, `high` from 45, `medium` from 25, `low` below.
The report also gives `mutation`, `name_proximity`, and `exposure`. The score is a
triage aid, not a probability or a verdict: an old domain can be compromised or
resold, and a legitimate business with a similar name can still rank high.

## Registration data

The optional `rdap` step reads the creation date, expiry date, and registrar of
each discovered domain. It is not enabled by default:

```bash
python3 typ0.py example.com --output report.json \
  --steps generate dns geo http cert rdap
```

typ0 downloads the IANA RDAP bootstrap file, then queries each registry directly
from your IP address. Only domains found by DNS are sent. Some TLDs have no RDAP
service or publish no creation date; their score is then unchanged.

## Network behavior and privacy

The `http` and `cert` steps connect to suspicious sites from your own IP address
with the `typ0/1.0` User-Agent, and the `geo` step sends discovered IP addresses
to `ipwho.is`. Hosts and redirects resolving to non-public addresses are refused;
this does not protect against DNS rebinding, so run scans from an isolated
network if that matters.

An HTTP error status (403, 404, 500) counts as a reachable site, except the
Cloudflare origin errors (520-527, 530). A certificate
that fails verification is reported with its error; its fields are not extracted.

Failed DNS queries trigger a warning and are listed in `dns_errors` in the
report. With `dig`, a server failure answered with an empty result cannot be
distinguished from a missing record.

## Interpreting the results

The results are indicators, not proof that typosquatting exists or that a
domain is malicious. A generated lookalike domain, DNS record, web page, or
certificate only shows that the domain may exist and deserves further
investigation. Domains can be registered for legitimate reasons, and the
absence of a DNS or HTTPS result does not prove that no typosquatting is
occurring. Always validate findings with additional context and, where
appropriate, manual or legal investigation.

## Run the automated tests with:

```bash
python3 -m unittest discover -s tests -v
```
