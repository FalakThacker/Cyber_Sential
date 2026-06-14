import re
import math
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Tuple


SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "update", "secure", "banking",
    "paypal", "password", "credential", "confirm", "suspend", "urgent",
    "validate", "ebay", "amazon", "apple", "microsoft", "google", "netflix",
    "free", "winner", "prize", "click", "limited", "offer", "bonus"
]

TRUSTED_TLDS = {".com", ".org", ".net", ".edu", ".gov", ".io", ".co"}
SUSPICIOUS_TLDS = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".top",
                   ".click", ".download", ".zip", ".review", ".country", ".stream"}

IP_PATTERN = re.compile(
    r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)


@dataclass
class CheckResult:
    name: str
    passed: bool
    severity: str      # "high", "medium", "low"
    detail: str


@dataclass
class DetectionReport:
    url: str
    score: int          # 0–100 risk score
    verdict: str        # "Safe", "Suspicious", "Likely Phishing"
    checks: List[CheckResult] = field(default_factory=list)

    @property
    def color(self) -> str:
        if self.score < 20:
            return "green"
        elif self.score < 55:
            return "yellow"
        else:
            return "red"


def _extract_domain(url: str) -> Tuple[str, str, str]:
    """Return (scheme, netloc/domain, path)."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme, parsed.netloc.lower(), parsed.path


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((f / length) * math.log2(f / length) for f in freq.values())


def analyze_url(url: str) -> DetectionReport:
    url = url.strip()
    scheme, netloc, path = _extract_domain(url)
    # strip port
    host = netloc.split(":")[0]
    subdomains = host.split(".")
    domain_part = ".".join(subdomains[-2:]) if len(subdomains) >= 2 else host
    tld = "." + subdomains[-1] if subdomains else ""

    checks: List[CheckResult] = []
    penalty = 0

    # 1. HTTPS check
    if scheme == "https":
        checks.append(CheckResult("HTTPS Protocol", True, "medium", "Connection uses HTTPS encryption."))
    else:
        checks.append(CheckResult("HTTPS Protocol", False, "medium", "Site uses plain HTTP — no encryption."))
        penalty += 15

    # 2. IP address as host
    if IP_PATTERN.match(host):
        checks.append(CheckResult("IP Address as Host", False, "high",
                                  f"URL uses a raw IP ({host}) instead of a domain name."))
        penalty += 30
    else:
        checks.append(CheckResult("IP Address as Host", True, "high", "URL uses a proper domain name."))

    # 3. Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        checks.append(CheckResult("Suspicious TLD", False, "high",
                                  f"'{tld}' is commonly abused in phishing campaigns."))
        penalty += 25
    else:
        checks.append(CheckResult("Suspicious TLD", True, "high",
                                  f"'{tld}' is a standard top-level domain."))

    # 4. Subdomain depth
    depth = len(subdomains) - 2 if len(subdomains) > 2 else 0
    if depth >= 3:
        checks.append(CheckResult("Excessive Subdomains", False, "high",
                                  f"{depth} subdomain levels detected — phishing sites often mimic brands via deep subdomains."))
        penalty += 20
    elif depth >= 1:
        checks.append(CheckResult("Excessive Subdomains", True, "medium",
                                  f"{depth} subdomain level(s) — within normal range."))
    else:
        checks.append(CheckResult("Excessive Subdomains", True, "low", "No excessive subdomains."))

    # 5. Suspicious keywords in domain
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in host]
    if found_kw:
        checks.append(CheckResult("Phishing Keywords in Domain", False, "high",
                                  f"Detected: {', '.join(found_kw[:5])}. Phishing sites embed brand/action words in URLs."))
        penalty += min(20, len(found_kw) * 8)
    else:
        checks.append(CheckResult("Phishing Keywords in Domain", True, "medium",
                                  "No common phishing keywords found in the domain."))

    # 6. URL length
    url_len = len(url)
    if url_len > 100:
        checks.append(CheckResult("URL Length", False, "medium",
                                  f"URL is {url_len} characters — very long URLs often conceal malicious destinations."))
        penalty += 10
    elif url_len > 75:
        checks.append(CheckResult("URL Length", False, "low",
                                  f"URL is {url_len} characters — slightly long."))
        penalty += 5
    else:
        checks.append(CheckResult("URL Length", True, "low",
                                  f"URL length ({url_len} chars) is within normal range."))

    # 7. Special characters / obfuscation
    at_count = url.count("@")
    double_slash = url.count("//") > 1
    hex_encoded = "%" in path
    obfuscation_issues = []
    if at_count:
        obfuscation_issues.append(f"@ symbol ({at_count}×)")
        penalty += 20
    if double_slash:
        obfuscation_issues.append("double // in URL")
        penalty += 15
    if hex_encoded:
        obfuscation_issues.append("hex-encoded characters in path")
        penalty += 10
    if obfuscation_issues:
        checks.append(CheckResult("URL Obfuscation", False, "high",
                                  "Suspicious patterns: " + "; ".join(obfuscation_issues) + "."))
    else:
        checks.append(CheckResult("URL Obfuscation", True, "high",
                                  "No obfuscation patterns detected."))

    # 8. Domain entropy (random-looking domains)
    entropy = _shannon_entropy(domain_part.replace(".", ""))
    if entropy > 3.8:
        checks.append(CheckResult("Domain Randomness", False, "medium",
                                  f"Domain entropy is {entropy:.2f} — looks algorithmically generated (DGA)."))
        penalty += 15
    else:
        checks.append(CheckResult("Domain Randomness", True, "medium",
                                  f"Domain entropy is {entropy:.2f} — within human-readable range."))

    # 9. Hyphen abuse
    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        checks.append(CheckResult("Hyphen Abuse", False, "medium",
                                  f"{hyphen_count} hyphens in host — e.g. 'paypal-secure-login.xyz' style attacks."))
        penalty += 10
    else:
        checks.append(CheckResult("Hyphen Abuse", True, "low",
                                  f"{hyphen_count} hyphens — not suspicious."))

    # 10. Punycode / homograph
    if "xn--" in host:
        checks.append(CheckResult("Punycode / Homograph Attack", False, "high",
                                  "Punycode encoding detected — may impersonate a trusted brand using lookalike characters."))
        penalty += 25
    else:
        checks.append(CheckResult("Punycode / Homograph Attack", True, "high",
                                  "No punycode or homograph attack patterns."))

    score = min(100, penalty)

    if score < 20:
        verdict = "Likely Safe"
    elif score < 55:
        verdict = "Suspicious"
    else:
        verdict = "Likely Phishing"

    return DetectionReport(url=url, score=score, verdict=verdict, checks=checks)
