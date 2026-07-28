"""
phishing_detector.py

A rule-based (heuristic) phishing email scorer. No training data or
ML model file is required -- each rule contributes points toward a
total "risk score" for the email. This is intentionally transparent:
every flag that fires is reported, so the terminal output doubles as
an explanation of *why* an email was flagged.

Design notes
------------
- Every check is defensive: if a piece of data is missing (no HTML
  body, no headers, etc.) the check just skips rather than raising.
- Scores are additive integers. Thresholds at the bottom map the
  total score to a human verdict (SAFE / SUSPICIOUS / PHISHING).
- Nothing here is a substitute for a real spam filter or enterprise
  email security product -- it's a learning/portfolio-grade scorer.
"""

from __future__ import annotations

import re
import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse
from email.utils import parseaddr


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

URGENCY_PHRASES = [
    "verify your account", "account suspended", "act now", "immediate action",
    "urgent", "within 24 hours", "confirm your identity", "unusual activity",
    "click here immediately", "your account will be closed", "final notice",
    "limited time", "verify now", "restricted", "unauthorized access",
    "password expires", "security alert", "update your billing",
    "suspended", "locked", "reactivate",
]

FINANCIAL_LURE_PHRASES = [
    "wire transfer", "gift card", "tax refund", "you have won",
    "claim your prize", "lottery", "inheritance", "bitcoin", "crypto wallet",
    "invoice attached", "payment failed", "refund pending",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear account holder",
    "dear sir/madam", "dear member", "hello dear",
]

DANGEROUS_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar", ".msi", ".ps1",
    ".hta", ".wsf", ".lnk",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorte.st",
}

# Commonly impersonated brands -- used for lookalike-domain checks
IMPERSONATED_BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "bank",
    "wellsfargo", "chase", "irs", "dhl", "fedex", "ups", "linkedin", "facebook",
    "instagram", "docusign", "coinbase",
]

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "mail.com", "gmx.com", "icloud.com", "protonmail.com",
}


@dataclass
class Flag:
    """A single heuristic that fired, with its point value and a note."""
    name: str
    points: int
    detail: str = ""


@dataclass
class ScanResult:
    subject: str
    sender: str
    score: int = 0
    flags: list[Flag] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.score >= 8:
            return "PHISHING"
        elif self.score >= 4:
            return "SUSPICIOUS"
        return "SAFE"

    def add(self, name: str, points: int, detail: str = ""):
        self.score += points
        self.flags.append(Flag(name, points, detail))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _extract_urls(text: str) -> list[str]:
    if not text:
        return []
    return re.findall(r'https?://[^\s"\'<>\)]+', text)


def _extract_html_links(html: str) -> list[tuple[str, str]]:
    """Return list of (href, visible_anchor_text) pairs from raw HTML."""
    if not html:
        return []
    pattern = re.compile(
        r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    results = []
    for href, inner in pattern.findall(html):
        visible = re.sub(r"<[^>]+>", "", inner).strip()
        results.append((href, visible))
    return results


def _domain_of(url_or_email: str) -> str:
    if "@" in url_or_email and "://" not in url_or_email:
        return url_or_email.split("@")[-1].lower().strip()
    parsed = urlparse(url_or_email)
    return (parsed.hostname or "").lower()


def _looks_like_lookalike(domain: str) -> str | None:
    """Return the brand name being impersonated, if the domain looks
    like a lookalike for a well-known brand but isn't the real thing."""
    if not domain:
        return None
    for brand in IMPERSONATED_BRANDS:
        real_domains = {f"{brand}.com"}
        if domain in real_domains:
            continue
        # brand name present in domain, but domain isn't the official one
        if brand in domain.replace("-", "").replace("_", ""):
            return brand
    return None


# ---------------------------------------------------------------------------
# Individual checks -- each takes a ParsedEmail-like dict and a ScanResult
# ---------------------------------------------------------------------------

def check_display_name_mismatch(msg: dict, result: ScanResult):
    display_name, addr = parseaddr(msg.get("from", ""))
    if not display_name or not addr:
        return
    display_lower = display_name.lower()
    domain = _domain_of(addr)
    for brand in IMPERSONATED_BRANDS:
        if brand in display_lower and domain and brand not in domain:
            result.add(
                "Display name / domain mismatch",
                3,
                f'Sender display name mentions "{brand}" but the address domain is "{domain}"',
            )
            return


def check_lookalike_domain(msg: dict, result: ScanResult):
    _, addr = parseaddr(msg.get("from", ""))
    domain = _domain_of(addr)
    brand = _looks_like_lookalike(domain)
    if brand:
        result.add(
            "Lookalike sender domain",
            4,
            f'Sender domain "{domain}" resembles "{brand}" but is not the official domain',
        )


def check_reply_to_mismatch(msg: dict, result: ScanResult):
    from_addr = parseaddr(msg.get("from", ""))[1]
    reply_to = parseaddr(msg.get("reply-to", ""))[1]
    if not reply_to:
        return
    if _domain_of(from_addr) and _domain_of(reply_to) and _domain_of(from_addr) != _domain_of(reply_to):
        result.add(
            "Reply-To domain differs from From domain",
            3,
            f"From domain: {_domain_of(from_addr)} | Reply-To domain: {_domain_of(reply_to)}",
        )


def check_urgency_language(msg: dict, result: ScanResult):
    body = (msg.get("body_text", "") + " " + msg.get("subject", "")).lower()
    hits = [p for p in URGENCY_PHRASES if p in body]
    if hits:
        result.add(
            "Urgency / pressure language",
            min(3, len(hits)),
            f"Phrases found: {', '.join(hits[:4])}",
        )


def check_financial_lures(msg: dict, result: ScanResult):
    body = (msg.get("body_text", "") + " " + msg.get("subject", "")).lower()
    hits = [p for p in FINANCIAL_LURE_PHRASES if p in body]
    if hits:
        result.add(
            "Financial lure language",
            min(3, len(hits)),
            f"Phrases found: {', '.join(hits[:4])}",
        )


def check_generic_greeting(msg: dict, result: ScanResult):
    body = msg.get("body_text", "").lower()
    for phrase in GENERIC_GREETINGS:
        if phrase in body[:300]:
            result.add(
                "Generic greeting (not personalized)",
                1,
                f'Found: "{phrase}"',
            )
            return


def check_urls(msg: dict, result: ScanResult):
    urls = set(_extract_urls(msg.get("body_text", "")))
    for href, _ in _extract_html_links(msg.get("body_html", "")):
        urls.add(href)

    ip_hits, shortener_hits, punycode_hits, insecure_hits = [], [], [], []

    for url in urls:
        host = _domain_of(url)
        if not host:
            continue
        if _is_ip_address(host):
            ip_hits.append(url)
        if host in URL_SHORTENERS:
            shortener_hits.append(url)
        if host.startswith("xn--") or ".xn--" in host:
            punycode_hits.append(url)
        if url.lower().startswith("http://"):
            insecure_hits.append(url)

    if ip_hits:
        result.add("Link points to a raw IP address", 4, f"e.g. {ip_hits[0]}")
    if shortener_hits:
        result.add("URL shortener used (destination hidden)", 2, f"e.g. {shortener_hits[0]}")
    if punycode_hits:
        result.add("Punycode / homograph domain in link", 4, f"e.g. {punycode_hits[0]}")
    if insecure_hits:
        result.add("Non-HTTPS link present", 1, f"{len(insecure_hits)} insecure link(s)")


def check_anchor_text_mismatch(msg: dict, result: ScanResult):
    links = _extract_html_links(msg.get("body_html", ""))
    mismatches = 0
    example = ""
    for href, visible in links:
        # If the visible text itself looks like a URL/domain, compare it
        visible_domain_match = re.search(r'([a-z0-9-]+\.)+[a-z]{2,}', visible.lower())
        if not visible_domain_match:
            continue
        visible_domain = visible_domain_match.group(0)
        href_domain = _domain_of(href)
        if href_domain and visible_domain not in href_domain and href_domain not in visible_domain:
            mismatches += 1
            if not example:
                example = f'Displayed "{visible.strip()[:40]}" but links to "{href_domain}"'
    if mismatches:
        result.add(
            "Link text doesn't match actual destination",
            4,
            example,
        )


def check_attachments(msg: dict, result: ScanResult):
    for filename in msg.get("attachments", []):
        lower = filename.lower()
        for ext in DANGEROUS_ATTACHMENT_EXTENSIONS:
            if lower.endswith(ext):
                result.add(
                    "Potentially dangerous attachment",
                    5,
                    f'Attachment "{filename}" has a risky extension ({ext})',
                )
                break


def check_authentication_results(msg: dict, result: ScanResult):
    auth = msg.get("authentication-results", "")
    if not auth:
        return  # header absent -- not conclusive, so no penalty
    auth_lower = auth.lower()
    failed = []
    for mechanism in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mechanism}=(\w+)", auth_lower)
        if m and m.group(1) not in ("pass", "none"):
            failed.append(f"{mechanism}={m.group(1)}")
    if failed:
        result.add(
            "Email authentication failure (SPF/DKIM/DMARC)",
            4,
            ", ".join(failed),
        )


def check_free_domain_pretending_official(msg: dict, result: ScanResult):
    """A message claiming to be from 'IT Support', 'HR', 'Billing', etc.
    but sent from a free consumer email provider is a classic red flag
    for targeted phishing / BEC (business email compromise)."""
    display_name, addr = parseaddr(msg.get("from", ""))
    domain = _domain_of(addr)
    if domain in FREE_EMAIL_DOMAINS:
        official_sounding = ["support", "billing", "hr", "admin", "security",
                              "helpdesk", "it department", "accounts", "payroll"]
        if any(term in display_name.lower() for term in official_sounding):
            result.add(
                "Official-sounding name sent from free email provider",
                3,
                f'Display name "{display_name}" but sent via {domain}',
            )


CHECKS = [
    check_display_name_mismatch,
    check_lookalike_domain,
    check_reply_to_mismatch,
    check_urgency_language,
    check_financial_lures,
    check_generic_greeting,
    check_urls,
    check_anchor_text_mismatch,
    check_attachments,
    check_authentication_results,
    check_free_domain_pretending_official,
]


def scan_email(msg: dict) -> ScanResult:
    """
    msg is a plain dict with (at least) these keys:
      from, reply-to, subject, body_text, body_html, attachments (list[str]),
      authentication-results
    All keys are optional -- missing ones are treated as empty.
    """
    result = ScanResult(subject=msg.get("subject", "(no subject)"),
                         sender=msg.get("from", "(unknown sender)"))
    for check in CHECKS:
        check(msg, result)
    return result



    

    
 

