#!/usr/bin/env python3
"""headerscan — website security-header auditor.

Fetches a URL you own or are authorised to test, grades its HTTP security
headers from A to F, and explains in plain English what is missing, why it
matters, and the exact header to add to fix it.

Standard library only. No dependencies, nothing stored, no telemetry.

Usage:
    python3 headerscan.py https://example.com
    python3 headerscan.py https://example.com --json
    python3 headerscan.py --headers-file saved-headers.txt
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

__version__ = "1.0.0"

USER_AGENT = f"headerscan/{__version__} (+https://github.com/mugeesgotmug/headerscan)"


@dataclass
class Finding:
    header: str
    status: str  # "pass", "warn" or "fail"
    points: int
    max_points: int
    message: str
    fix: str = ""

    def to_dict(self) -> dict:
        return {
            "header": self.header,
            "status": self.status,
            "points": self.points,
            "max_points": self.max_points,
            "message": self.message,
            "fix": self.fix,
        }


@dataclass
class Report:
    url: str
    status_code: int | None
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(f.points for f in self.findings)

    @property
    def max_score(self) -> int:
        return sum(f.max_points for f in self.findings)

    @property
    def grade(self) -> str:
        pct = (self.score / self.max_score * 100) if self.max_score else 0
        if pct >= 90:
            return "A"
        if pct >= 75:
            return "B"
        if pct >= 60:
            return "C"
        if pct >= 40:
            return "D"
        if pct >= 20:
            return "E"
        return "F"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "score": self.score,
            "max_score": self.max_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }


def _normalise(headers: dict) -> dict[str, str]:
    """Lower-case header names; join duplicates the way HTTP allows."""
    out: dict[str, str] = {}
    for name, value in headers.items():
        key = name.strip().lower()
        value = str(value).strip()
        out[key] = f"{out[key]}, {value}" if key in out else value
    return out


# --------------------------------------------------------------------------
# Individual checks. Each returns a Finding worth a fixed slice of 100 points.
# --------------------------------------------------------------------------

def check_csp(h: dict[str, str]) -> Finding:
    value = h.get("content-security-policy", "")
    if not value:
        return Finding(
            "Content-Security-Policy", "fail", 0, 25,
            "Missing. Without a CSP, an injected script (XSS) can run "
            "with nothing to stop it loading attacker code or exfiltrating data.",
            "Content-Security-Policy: default-src 'self'; "
            "script-src 'self'; object-src 'none'; base-uri 'self'",
        )
    problems = []
    if "'unsafe-inline'" in value and "script-src" in value:
        problems.append("'unsafe-inline' in script-src largely defeats XSS protection")
    if "'unsafe-eval'" in value:
        problems.append("'unsafe-eval' lets strings be executed as code")
    if re.search(r"(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)", value):
        problems.append("a bare * allows scripts from any origin")
    if "default-src" not in value and "script-src" not in value:
        problems.append("no default-src or script-src directive")
    if problems:
        return Finding(
            "Content-Security-Policy", "warn", 13, 25,
            "Present but weakened: " + "; ".join(problems) + ".",
            "Tighten towards: default-src 'self'; script-src 'self' "
            "(use nonces/hashes instead of 'unsafe-inline')",
        )
    return Finding(
        "Content-Security-Policy", "pass", 25, 25,
        "Present with a restrictive script policy.",
    )


def check_hsts(h: dict[str, str], is_https: bool) -> Finding:
    value = h.get("strict-transport-security", "")
    if not is_https:
        return Finding(
            "Strict-Transport-Security", "fail", 0, 20,
            "Site was not reached over HTTPS, so HSTS cannot protect it. "
            "Serve the site over HTTPS first, then add HSTS.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )
    if not value:
        return Finding(
            "Strict-Transport-Security", "fail", 0, 20,
            "Missing. A first visit (or a stripped link) can be downgraded "
            "to plain HTTP by a network attacker.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )
    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < 15_768_000:  # under ~6 months
        return Finding(
            "Strict-Transport-Security", "warn", 10, 20,
            f"max-age is only {max_age} seconds; browsers forget the "
            "HTTPS-only rule too quickly.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )
    if "includesubdomains" not in value.lower().replace(" ", ""):
        return Finding(
            "Strict-Transport-Security", "warn", 16, 20,
            "Strong max-age, but subdomains are not covered.",
            "Add includeSubDomains (after checking every subdomain has HTTPS).",
        )
    return Finding(
        "Strict-Transport-Security", "pass", 20, 20,
        "HTTPS is enforced for a year or more, subdomains included.",
    )


def check_content_type_options(h: dict[str, str]) -> Finding:
    value = h.get("x-content-type-options", "").lower()
    if value == "nosniff":
        return Finding(
            "X-Content-Type-Options", "pass", 10, 10,
            "nosniff set — browsers will not guess a different content type.",
        )
    return Finding(
        "X-Content-Type-Options", "fail", 0, 10,
        "Missing or not 'nosniff'. Browsers may sniff an uploaded file "
        "into HTML/JavaScript and execute it.",
        "X-Content-Type-Options: nosniff",
    )


def check_framing(h: dict[str, str]) -> Finding:
    xfo = h.get("x-frame-options", "").upper()
    csp = h.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        return Finding(
            "X-Frame-Options / frame-ancestors", "pass", 15, 15,
            "CSP frame-ancestors controls who may embed this page.",
        )
    if xfo in ("DENY", "SAMEORIGIN"):
        return Finding(
            "X-Frame-Options / frame-ancestors", "pass", 15, 15,
            f"X-Frame-Options: {xfo} prevents clickjacking embeds.",
        )
    if xfo:
        return Finding(
            "X-Frame-Options / frame-ancestors", "warn", 7, 15,
            f"X-Frame-Options value '{xfo}' is not DENY or SAMEORIGIN; "
            "modern browsers may ignore it.",
            "X-Frame-Options: SAMEORIGIN  (or CSP frame-ancestors 'self')",
        )
    return Finding(
        "X-Frame-Options / frame-ancestors", "fail", 0, 15,
        "Missing. Anyone can embed this page in an invisible frame and "
        "trick users into clicking it (clickjacking).",
        "X-Frame-Options: SAMEORIGIN  (or CSP frame-ancestors 'self')",
    )


def check_referrer_policy(h: dict[str, str]) -> Finding:
    value = h.get("referrer-policy", "").lower()
    strong = {
        "no-referrer", "same-origin", "strict-origin",
        "strict-origin-when-cross-origin", "no-referrer-when-downgrade",
    }
    if value in strong:
        return Finding(
            "Referrer-Policy", "pass", 10, 10,
            f"'{value}' avoids leaking full URLs to other sites.",
        )
    if value:
        return Finding(
            "Referrer-Policy", "warn", 5, 10,
            f"'{value}' may leak full URLs (which can contain tokens) "
            "to third parties.",
            "Referrer-Policy: strict-origin-when-cross-origin",
        )
    return Finding(
        "Referrer-Policy", "fail", 0, 10,
        "Missing. Browsers fall back to their default, which can leak "
        "full page URLs to linked sites.",
        "Referrer-Policy: strict-origin-when-cross-origin",
    )


def check_permissions_policy(h: dict[str, str]) -> Finding:
    if h.get("permissions-policy") or h.get("feature-policy"):
        return Finding(
            "Permissions-Policy", "pass", 10, 10,
            "Present — powerful browser features are explicitly scoped.",
        )
    return Finding(
        "Permissions-Policy", "fail", 0, 10,
        "Missing. Camera, microphone, geolocation and similar features "
        "are not restricted for this page or its embeds.",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    )


def check_info_disclosure(h: dict[str, str]) -> Finding:
    leaks = []
    server = h.get("server", "")
    if re.search(r"\d", server):  # e.g. "Apache/2.4.58", "nginx/1.25.3"
        leaks.append(f"Server: {server}")
    if h.get("x-powered-by"):
        leaks.append(f"X-Powered-By: {h['x-powered-by']}")
    if leaks:
        return Finding(
            "Information disclosure", "warn", 5, 10,
            "Version details advertised (" + "; ".join(leaks) + "). "
            "That hands attackers a shopping list of known CVEs to try.",
            "Remove or genericise Server / X-Powered-By in your server config.",
        )
    return Finding(
        "Information disclosure", "pass", 10, 10,
        "No server version or framework details advertised.",
    )


CHECKS = (
    check_csp,
    check_content_type_options,
    check_framing,
    check_referrer_policy,
    check_permissions_policy,
    check_info_disclosure,
)


def audit(headers: dict, url: str = "", status_code: int | None = None) -> Report:
    """Grade a set of response headers. Pure function — no network."""
    h = _normalise(headers)
    is_https = url.lower().startswith("https://") if url else True
    report = Report(url=url, status_code=status_code)
    report.findings.append(check_csp(h))
    report.findings.append(check_hsts(h, is_https))
    for check in CHECKS[1:]:
        report.findings.append(check(h))
    return report


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

def fetch_headers(url: str, timeout: float = 10.0) -> tuple[str, int, dict]:
    """GET the URL (following redirects) and return final URL, status, headers."""
    if "://" not in url:
        url = "https://" + url
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.geturl(), response.status, dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        # An error page still has headers worth grading.
        return exc.geturl() or url, exc.code, dict(exc.headers.items()) if exc.headers else {}


def parse_headers_file(text: str) -> dict:
    """Parse 'Name: value' lines, e.g. saved curl -I output."""
    headers: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("http/") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

STATUS_MARK = {"pass": "✓", "warn": "!", "fail": "✗"}


def render(report: Report) -> str:
    lines = []
    if report.url:
        status = f"  (HTTP {report.status_code})" if report.status_code else ""
        lines.append(f"headerscan — {report.url}{status}")
        lines.append("")
    for finding in report.findings:
        lines.append(
            f"[{STATUS_MARK[finding.status]}] {finding.header} "
            f"({finding.points}/{finding.max_points})"
        )
        lines.append(f"    {finding.message}")
        if finding.fix:
            lines.append(f"    Fix: {finding.fix}")
    lines.append("")
    lines.append(f"Grade: {report.grade}   Score: {report.score}/{report.max_score}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="headerscan",
        description="Grade a website's security headers (A–F) with plain-English fixes. "
                    "Only scan sites you own or are authorised to test.",
    )
    parser.add_argument("url", nargs="?", help="URL or domain to audit, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument(
        "--headers-file",
        help="audit saved 'Name: value' headers from a file instead of fetching",
    )
    parser.add_argument(
        "--fail-below", metavar="GRADE",
        help="exit 1 if the grade is worse than GRADE (useful in CI)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="fetch timeout, seconds")
    parser.add_argument("--version", action="version", version=f"headerscan {__version__}")
    args = parser.parse_args(argv)

    if args.headers_file:
        with open(args.headers_file, encoding="utf-8") as handle:
            report = audit(parse_headers_file(handle.read()))
    elif args.url:
        try:
            final_url, status, headers = fetch_headers(args.url, timeout=args.timeout)
        except (urllib.error.URLError, OSError) as exc:
            print(f"headerscan: could not fetch {args.url}: {exc}", file=sys.stderr)
            return 2
        report = audit(headers, url=final_url, status_code=status)
    else:
        parser.print_usage(sys.stderr)
        print("headerscan: give a URL or --headers-file", file=sys.stderr)
        return 2

    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))

    if args.fail_below and report.grade > args.fail_below.upper():
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
