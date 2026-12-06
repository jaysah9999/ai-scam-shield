"""
AI Scam Shield - Multi-Layer Scam Detection, Explanation & Guidance Engine.

Combines deterministic NLP/heuristic signal extraction, URL/domain forensics,
social-engineering tactic classification, and actionable safety guidance.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, asdict
from typing import Any
from urllib.parse import urlparse


# Known legitimate brands frequently impersonated in phishing/scams
PROTECTED_BRANDS: dict[str, list[str]] = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "google": ["google.com", "gmail.com", "accounts.google.com"],
    "netflix": ["netflix.com"],
    "meta": ["facebook.com", "instagram.com", "whatsapp.com", "meta.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "wellsfargo": ["wellsfargo.com"],
    "citibank": ["citi.com", "citibank.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "dhl": ["dhl.com"],
    "usps": ["usps.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "stripe": ["stripe.com"],
    "linkedin": ["linkedin.com"],
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".icu", ".vip", ".click",
    ".link", ".work", ".loan", ".win", ".bid", ".gq", ".ml", ".cf", ".tk",
    ".ga", ".buzz", ".rest", ".cam", ".cfd", ".sbs", ".info",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "proton.me", "mail.com", "gmx.com", "yandex.com",
}


@dataclass
class RiskSignal:
    id: str
    title: str
    category: str  # e.g., "Urgency & Fear", "Suspicious Link", "Credential Harvesting"
    severity: str  # "critical", "high", "medium", "low"
    weight: int
    explanation: str
    evidence: list[str]


@dataclass
class HighlightSpan:
    text: str
    category: str
    severity: str
    reason: str


# Pattern rules: (id, title, category, severity, weight, regex, explanation)
TEXT_RULES: list[tuple[str, str, str, str, int, str, str]] = [
    (
        "urgency_pressure",
        "Artificial Urgency & Time Pressure",
        "Social Engineering",
        "high",
        22,
        r"\b(urgent|immediately|within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|act\s+now|expires?\s+(today|soon|in\s+\d+)|last\s+chance|final\s+(notice|warning)|account\s+will\s+be\s+(suspended|closed|locked|terminated)|suspended\s+within)\b",
        "Scammers create panic and artificial deadlines so you act impulsively without verifying the claim.",
    ),
    (
        "credential_otp_request",
        "Sensitive Credential or OTP Request",
        "Credential Harvesting",
        "critical",
        32,
        r"\b(share\s+(your\s+)?(otp|pin|password|passcode|cvv|ssn|seed\s+phrase|recovery\s+phrase|private\s+key)|verify\s+your\s+(identity|account|kyc|card|bank)|confirm\s+your\s+(password|pin|ssn|billing|banking)|enter\s+your\s+(otp|password|pin|cvv)|update\s+your\s+payment\s+method)\b",
        "Legitimate banks, services, and employers never ask you to share OTPs, PINs, passwords, or seed phrases via message or unverified links.",
    ),
    (
        "financial_lure",
        "Too-Good-To-Be-True Financial Lure",
        "Fake Offer / Fraud",
        "high",
        24,
        r"\b(congratulations!?\s+you('ve|\s+have)?\s+(won|been\s+selected)|guaranteed\s+(return|profit|income)|risk[- ]free\s+investment|double\s+your\s+(money|crypto|bitcoin)|claim\s+your\s+(prize|reward|bonus|refund|grant)|free\s+(iphone|gift\s+card|crypto|bitcoin)|earn\s+\$?\d{3,5}\s*(per|/)\s*(day|week|hour)|100%\s+guaranteed)\b",
        "Promises of guaranteed profits, unexpected prizes, or unusually high pay for minimal effort are classic hallmarks of advance-fee and investment scams.",
    ),
    (
        "upfront_payment_giftcard",
        "Unusual Payment Method or Upfront Fee",
        "Financial Fraud",
        "critical",
        30,
        r"\b(gift\s+card|itunes\s+card|google\s+play\s+card|steam\s+card|wire\s+transfer|western\s+union|moneygram|send\s+(bitcoin|btc|usdt|eth|crypto)|processing\s+fee|clearance\s+fee|registration\s+fee|pay\s+a\s+small\s+fee\s+to\s+(claim|unlock|release))\b",
        "Demanding gift cards, crypto transfers, or upfront fees to release a prize, package, or job offer is an almost certain indicator of fraud because these payments are irreversible.",
    ),
    (
        "authority_fear",
        "Authority Impersonation & Legal Threat",
        "Social Engineering",
        "high",
        25,
        r"\b(irs|fbi|police\s+department|tax\s+authority|cyber\s+crime|arrest\s+warrant|legal\s+action|lawsuit\s+filed|court\s+summons|customs\s+seized|unauthorized\s+(login|transaction|activity)\s+detected)\b",
        "Attackers impersonate government agencies, law enforcement, or fraud departments to intimidate victims into complying.",
    ),
    (
        "secrecy_isolation",
        "Secrecy or Channel-Switching Request",
        "Social Engineering",
        "medium",
        16,
        r"\b(do\s+not\s+tell\s+anyone|keep\s+this\s+confidential|reply\s+only\s+on\s+(whatsapp|telegram)|message\s+me\s+on\s+(whatsapp|telegram)|move\s+to\s+(whatsapp|telegram|signal)|don't\s+contact\s+your\s+bank)\b",
        "Scammers often push victims onto encrypted messaging apps or demand secrecy to bypass platform protections and prevent friends or banks from intervening.",
    ),
    (
        "delivery_package_lure",
        "Fake Delivery / Customs Notification",
        "Phishing",
        "medium",
        18,
        r"\b(package\s+(is\s+)?(held|delayed|pending|undeliverable)|delivery\s+(failed|attempt|reschedule)|incomplete\s+address|customs\s+(fee|duty|clearance)|track\s+your\s+parcel)\b",
        "Fake parcel alerts trick users into clicking malicious links and entering card details for a small 'redelivery fee'.",
    ),
    (
        "remote_access_tech_support",
        "Remote Access / Tech Support Trap",
        "Tech Support Scam",
        "critical",
        30,
        r"\b(anydesk|teamviewer|ultraviewer|screen\s+connect|remote\s+access|virus\s+detected|computer\s+is\s+infected|call\s+microsoft\s+support|toll[- ]free\s+support)\b",
        "Legitimate tech companies never ask you to install remote-desktop software or call a pop-up phone number to fix an infection.",
    ),
    (
        "generic_greeting",
        "Generic / Impersonal Greeting",
        "Phishing",
        "low",
        8,
        r"\b(dear\s+(customer|user|valued\s+member|client|account\s+holder|sir/madam)|hello\s+dear)\b",
        "Mass phishing campaigns rarely know your real name and use generic greetings instead.",
    ),
]


def _normalize_homoglyphs(value: str) -> str:
    """Normalize common digit/character look-alikes used in typosquatting."""
    return (
        value.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("@", "a")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_urls(text: str) -> list[str]:
    """Extract URLs and bare domain-like links from text."""
    url_pattern = re.compile(
        r"(https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+)",
        re.IGNORECASE,
    )
    matches = url_pattern.findall(text)
    cleaned: list[str] = []
    for m in matches:
        m = m.rstrip(".,;:!?")
        if m not in cleaned:
            cleaned.append(m)
    return cleaned


def analyze_single_url(raw_url: str) -> list[RiskSignal]:
    """Inspect a URL for phishing, typosquatting, IP hosts, punycode, and suspicious TLDs."""
    signals: list[RiskSignal] = []
    normalized = raw_url if re.match(r"^https?://", raw_url, re.I) else f"http://{raw_url}"
    try:
        parsed = urlparse(normalized)
    except ValueError:
        signals.append(
            RiskSignal(
                id="malformed_url",
                title="Malformed or Obfuscated URL",
                category="Suspicious Link",
                severity="high",
                weight=25,
                explanation="The URL could not be parsed cleanly, which can indicate obfuscation.",
                evidence=[raw_url],
            )
        )
        return signals

    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    if not host:
        return signals

    # 1. Raw IP address host
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        signals.append(
            RiskSignal(
                id="ip_address_url",
                title="Raw IP Address Instead of Domain Name",
                category="Suspicious Link",
                severity="critical",
                weight=32,
                explanation="Legitimate organizations use registered domain names rather than raw IP addresses in customer links.",
                evidence=[raw_url],
            )
        )

    # 2. Punycode / Homoglyph risk
    if "xn--" in host:
        signals.append(
            RiskSignal(
                id="punycode_homoglyph",
                title="Internationalized Punycode Domain (Homoglyph Risk)",
                category="Suspicious Link",
                severity="high",
                weight=28,
                explanation="Domains containing 'xn--' can disguise look-alike characters from other alphabets to impersonate trusted brands.",
                evidence=[host],
            )
        )

    # 3. URL Shortener
    if host in URL_SHORTENERS:
        signals.append(
            RiskSignal(
                id="url_shortener",
                title="Shortened URL Hides True Destination",
                category="Suspicious Link",
                severity="medium",
                weight=18,
                explanation="URL shorteners mask the final website address, making it easy to conceal a phishing destination.",
                evidence=[raw_url],
            )
        )

    # 4. Insecure HTTP
    if raw_url.lower().startswith("http://"):
        signals.append(
            RiskSignal(
                id="insecure_http",
                title="Unencrypted HTTP Link",
                category="Suspicious Link",
                severity="low",
                weight=10,
                explanation="This link uses unencrypted HTTP instead of HTTPS. Never enter passwords or payment details on HTTP pages.",
                evidence=[raw_url],
            )
        )

    # 5. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            signals.append(
                RiskSignal(
                    id="suspicious_tld",
                    title=f"High-Risk Top-Level Domain ({tld})",
                    category="Suspicious Link",
                    severity="medium",
                    weight=18,
                    explanation=f"The '{tld}' domain extension is disproportionately used in disposable phishing and scam campaigns.",
                    evidence=[host],
                )
            )
            break

    # 6. Excessive subdomains or '@' trick
    if "@" in (parsed.netloc or ""):
        signals.append(
            RiskSignal(
                id="at_symbol_url",
                title="Deceptive '@' Credential Trick in URL",
                category="Suspicious Link",
                severity="critical",
                weight=32,
                explanation="An '@' in a URL tricks readers into looking at the text before '@' while the browser actually navigates to the domain after '@'.",
                evidence=[raw_url],
            )
        )

    dot_count = host.count(".")
    if dot_count >= 3:
        signals.append(
            RiskSignal(
                id="excessive_subdomains",
                title="Excessive Subdomains in URL",
                category="Suspicious Link",
                severity="medium",
                weight=16,
                explanation="Phishing links often stack brand names as subdomains (e.g., paypal.login.verify.example.com) to fool quick glances.",
                evidence=[host],
            )
        )

    # 7. Brand impersonation / typosquatting check
    host_labels = host.split(".")
    second_level = host_labels[-2] if len(host_labels) >= 2 else host
    host_normalized = _normalize_homoglyphs(host)
    tokens = [t for t in re.split(r"[-.]", host) if len(t) >= 4]
    tokens_norm = [_normalize_homoglyphs(t) for t in tokens]

    for brand, official_domains in PROTECTED_BRANDS.items():
        if host in official_domains or any(host.endswith(f".{d}") for d in official_domains):
            continue

        contains_brand = brand in host or brand in host_normalized
        close_token = len(brand) >= 5 and any(
            _levenshtein(tok, brand) <= 2 for tok in [second_level, *tokens_norm]
        )
        if contains_brand or close_token:
            signals.append(
                RiskSignal(
                    id=f"brand_impersonation_{brand}",
                    title=f"Possible {brand.title()} Brand Impersonation / Typosquatting",
                    category="Brand Impersonation",
                    severity="critical",
                    weight=35,
                    explanation=(
                        f"The domain '{host}' resembles or contains '{brand}', but does not match "
                        f"official {brand.title()} domains ({', '.join(official_domains)})."
                    ),
                    evidence=[host],
                )
            )
            break

    # 8. Sensitive action words in path
    if re.search(r"(login|signin|verify|secure|update|kyc|wallet|banking|password|claim)", path_and_query):
        # Only flag if not already an official domain
        is_official = any(
            host == d or host.endswith(f".{d}")
            for domains in PROTECTED_BRANDS.values()
            for d in domains
        )
        if not is_official:
            signals.append(
                RiskSignal(
                    id="phishing_path_keywords",
                    title="Sensitive Account Action in Unverified URL Path",
                    category="Suspicious Link",
                    severity="medium",
                    weight=14,
                    explanation="The URL path contains account-verification or login keywords on an unverified domain.",
                    evidence=[raw_url],
                )
            )

    return signals


def analyze_email_headers(sender: str, subject: str, body: str) -> list[RiskSignal]:
    """Analyze email sender address and subject for spoofing or mismatch."""
    signals: list[RiskSignal] = []
    sender_clean = sender.strip()
    if not sender_clean:
        return signals

    email_match = re.search(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)", sender_clean)
    if not email_match:
        signals.append(
            RiskSignal(
                id="invalid_sender_format",
                title="Unusual Sender Email Format",
                category="Sender Spoofing",
                severity="medium",
                weight=15,
                explanation="The sender field does not contain a standard email address.",
                evidence=[sender_clean],
            )
        )
        return signals

    email_addr = email_match.group(1).lower()
    domain = email_addr.split("@", 1)[1]
    display_part = sender_clean[: email_match.start()].lower()

    # Check if display name or body claims a brand, but sender uses a free email provider
    combined_context = f"{display_part} {subject.lower()} {body.lower()}"
    if domain in FREE_EMAIL_PROVIDERS:
        for brand, official_domains in PROTECTED_BRANDS.items():
            if re.search(rf"\b{re.escape(brand)}\b", combined_context):
                signals.append(
                    RiskSignal(
                        id="free_email_brand_spoof",
                        title=f"Claims to Be {brand.title()} Using Free Email ({domain})",
                        category="Sender Spoofing",
                        severity="critical",
                        weight=35,
                        explanation=(
                            f"Official communications from {brand.title()} come from {', '.join(official_domains)}, "
                            f"never from a free consumer address like '{email_addr}'."
                        ),
                        evidence=[sender_clean],
                    )
                )
                break

    # Check if sender domain itself is typosquatted
    for brand, official_domains in PROTECTED_BRANDS.items():
        if domain in official_domains or any(domain.endswith(f".{d}") for d in official_domains):
            continue
        second_level = domain.split(".")[-2] if "." in domain else domain
        if brand in domain or (len(brand) >= 5 and _levenshtein(second_level, brand) in (1, 2)):
            signals.append(
                RiskSignal(
                    id="spoofed_sender_domain",
                    title=f"Look-Alike Sender Domain Impersonating {brand.title()}",
                    category="Sender Spoofing",
                    severity="critical",
                    weight=35,
                    explanation=f"The sender domain '{domain}' mimics {brand.title()} but is not an official domain.",
                    evidence=[email_addr],
                )
            )
            break

    return signals


def _determine_threat_level(score: int) -> tuple[str, str]:
    if score >= 75:
        return "Critical Scam", "critical"
    if score >= 50:
        return "High Risk", "high"
    if score >= 28:
        return "Suspicious", "medium"
    if score >= 12:
        return "Low Risk", "low"
    return "Likely Safe", "safe"


def _classify_scam_type(signals: list[RiskSignal], content_type: str) -> str:
    categories = [s.category for s in signals]
    ids = {s.id for s in signals}

    if "remote_access_tech_support" in ids:
        return "Tech Support / Remote Access Scam"
    if "delivery_package_lure" in ids:
        return "Fake Delivery / Parcel Phishing"
    if "upfront_payment_giftcard" in ids or "financial_lure" in ids:
        return "Financial / Advance-Fee / Fake Offer Scam"
    if "Sender Spoofing" in categories or "Brand Impersonation" in categories:
        return "Brand Impersonation & Phishing"
    if "Credential Harvesting" in categories:
        return "Credential Phishing Attempt"
    if "Suspicious Link" in categories:
        return "Suspicious / Malicious Link"
    if "Social Engineering" in categories:
        return "Social Engineering / Fear & Urgency"
    if content_type == "url":
        return "Website / URL Safety Check"
    return "No Clear Scam Pattern Detected"


def _build_guidance(score: int, scam_type: str, signals: list[RiskSignal]) -> dict[str, list[str]]:
    ids = {s.id for s in signals}

    if score < 12:
        return {
            "do": [
                "Still verify unexpected requests through an official app or bookmarked website before sharing sensitive info.",
                "Hover over any links to confirm the destination domain matches the real organization.",
            ],
            "avoid": [
                "Do not share one-time passcodes (OTPs), passwords, or recovery phrases with anyone.",
            ],
            "if_already_interacted": [
                "If anything still feels off, contact the organization using the official phone number on their website or card.",
            ],
        }

    do_list = [
        "Stop and verify independently: open a new browser tab or official app instead of using links or numbers in this message.",
        "Block and report the sender/number using your email provider, messaging app, or carrier spam reporting.",
    ]
    avoid_list = [
        "Do NOT click any links, download attachments, or call phone numbers listed in the suspicious content.",
        "Do NOT share passwords, OTPs, PINs, card CVVs, or crypto seed phrases.",
    ]
    recovery_list = [
        "If you already entered a password, change it immediately on the official site and enable 2FA (authenticator app preferred).",
        "If you shared card/bank details or sent money, contact your bank's fraud department immediately to freeze the card or dispute the transfer.",
    ]

    if "upfront_payment_giftcard" in ids:
        avoid_list.insert(0, "Never buy gift cards or send cryptocurrency to pay fees, fines, or claim prizes/jobs.")
    if "remote_access_tech_support" in ids:
        avoid_list.insert(0, "Never install remote-access tools (AnyDesk, TeamViewer) for someone who contacted you unexpectedly.")
        recovery_list.insert(0, "If you granted remote access, disconnect from Wi-Fi immediately, uninstall the remote tool, and run a malware scan.")
    if "Suspicious Link" in [s.category for s in signals]:
        do_list.append("Check the exact root domain (the part right before '.com'/'.org') — ignore brand names placed in subdomains or paths.")

    return {
        "do": do_list,
        "avoid": avoid_list,
        "if_already_interacted": recovery_list,
    }


def _build_safe_verification_tip(scam_type: str) -> str:
    if "Delivery" in scam_type:
        return "Go directly to the carrier's official website (e.g., fedex.com, ups.com, usps.com) and type your tracking number there."
    if "Tech Support" in scam_type:
        return "Close the browser tab/popup (Alt+F4 or Ctrl+W). Run your OS built-in security scanner instead of calling any number shown."
    if "Offer" in scam_type or "Financial" in scam_type:
        return "Search the company name + 'scam' or 'reviews', and verify any job or investment offer via the company's official careers/investor portal."
    return "Contact the organization using a trusted bookmark, official mobile app, or the phone number printed on the back of your card."


def _compute_tactic_scores(signals: list[RiskSignal]) -> dict[str, int]:
    """Compute 0-100 intensity scores for key manipulation & deception tactics."""
    tactics = {
        "Urgency": 0,
        "Fear & Authority": 0,
        "Greed / Lure": 0,
        "Secrecy": 0,
        "Technical Deception": 0,
    }
    for s in signals:
        if s.id in ("urgency_pressure",):
            tactics["Urgency"] = min(100, tactics["Urgency"] + s.weight * 3)
        elif s.id in ("authority_fear", "remote_access_tech_support"):
            tactics["Fear & Authority"] = min(100, tactics["Fear & Authority"] + s.weight * 3)
        elif s.id in ("financial_lure", "upfront_payment_giftcard", "delivery_package_lure"):
            tactics["Greed / Lure"] = min(100, tactics["Greed / Lure"] + s.weight * 3)
        elif s.id in ("secrecy_isolation",):
            tactics["Secrecy"] = min(100, tactics["Secrecy"] + s.weight * 4)
        elif s.category in ("Suspicious Link", "Brand Impersonation", "Sender Spoofing", "Credential Harvesting"):
            tactics["Technical Deception"] = min(100, tactics["Technical Deception"] + s.weight * 2)
    return tactics


def _build_safe_reply(score: int, scam_type: str) -> str:
    """Provide a 1-click copyable safe response or reporting note."""
    if score < 12:
        return "No suspicious indicators found. If you still want to verify, reply: 'I will check this directly through your official website/app.'"
    if "Offer" in scam_type or "Financial" in scam_type:
        return "Do not engage or send money. If needed: 'I do not pay upfront fees or transact via gift cards/crypto. Please provide verifiable company details.'"
    return "Do not reply to the sender. Block the number/address and report it to your provider or local cybercrime portal (e.g., reportfraud.ftc.gov / cybercrime.gov.in)."


def mask_sensitive(text: str) -> str:
    """
    Mask sensitive PII (emails, phone numbers, card/account numbers, 4-8 digit OTP codes)
    before sending text to an external AI API, while keeping URLs unmasked.
    """
    if not text:
        return text

    # Temporarily protect URLs so digits inside URLs are not masked
    urls: list[str] = []

    def _save_url(match: re.Match[str]) -> str:
        urls.append(match.group(0))
        return f"__URL_TOKEN_{len(urls) - 1}__"

    masked = re.sub(r"(https?://\S+|www\.\S+)", _save_url, text, flags=re.IGNORECASE)

    # 1. Email addresses
    masked = re.sub(
        r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b",
        "[EMAIL]",
        masked,
    )
    # 2. Card / bank account numbers (13-19 digits, optionally separated by spaces or hyphens)
    masked = re.sub(
        r"\b(?:\d[ -]?){12,18}\d\b",
        "[ACCOUNT]",
        masked,
    )
    # 3. Phone numbers (e.g. +91 9876543210, (555) 123-4567, 98765-43210)
    masked = re.sub(
        r"(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)?\d{3,5}[\s.-]?\d{4,5}\b",
        lambda m: "[PHONE]" if 10 <= len(re.sub(r"\D", "", m.group(0))) <= 12 else m.group(0),
        masked,
    )
    # 4. 4-8 digit codes that look like OTPs/PINs
    masked = re.sub(r"\b\d{4,8}\b", "[CODE]", masked)

    # Restore URLs
    for idx, url in enumerate(urls):
        masked = masked.replace(f"__URL_TOKEN_{idx}__", url)

    return masked


def validate_gemini_json(raw_text: str) -> dict[str, Any] | None:
    """
    Parse and sanitize Gemini JSON output:
    - Strip markdown code fences
    - Clamp numeric scores to 0-100
    - Ignore unknown fields
    """
    import json as _json

    if not raw_text:
        return None
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        data = _json.loads(cleaned)
    except _json.JSONDecodeError:
        return None

    if not isinstance(data, dict):
        return None

    def _clamp(val: Any, default: int = 0) -> int:
        try:
            num = int(round(float(val)))
        except (TypeError, ValueError):
            return default
        return max(0, min(100, num))

    raw_tactics = data.get("tactic_scores")
    tactic_scores_in = raw_tactics if isinstance(raw_tactics, dict) else {}
    tactic_scores = {
        "urgency": _clamp(tactic_scores_in.get("urgency", 0)),
        "fear_authority": _clamp(tactic_scores_in.get("fear_authority", 0)),
        "greed": _clamp(tactic_scores_in.get("greed", 0)),
        "secrecy": _clamp(tactic_scores_in.get("secrecy", 0)),
        "technical_deception": _clamp(tactic_scores_in.get("technical_deception", 0)),
    }

    manip = data.get("manipulation_tactics")
    manipulation_tactics = (
        [str(x) for x in manip[:8] if isinstance(x, (str, int, float))]
        if isinstance(manip, list)
        else []
    )
    phrases = data.get("suspicious_phrases")
    suspicious_phrases = (
        [str(x) for x in phrases[:10] if isinstance(x, (str, int, float))]
        if isinstance(phrases, list)
        else []
    )
    what_to_do_raw = data.get("what_to_do")
    what_to_do = (
        [str(x) for x in what_to_do_raw[:6] if isinstance(x, (str, int, float))]
        if isinstance(what_to_do_raw, list)
        else []
    )

    lang = str(data.get("language", "en")).lower()
    if lang not in ("en", "hi", "hinglish"):
        lang = "en"

    return {
        "ai_risk": _clamp(data.get("ai_risk", 0)),
        "is_scam": bool(data.get("is_scam", False)),
        "manipulation_tactics": manipulation_tactics,
        "tactic_scores": tactic_scores,
        "plain_summary": str(data.get("plain_summary", "")).strip(),
        "suspicious_phrases": suspicious_phrases,
        "what_to_do": what_to_do,
        "language": lang,
    }


def combine_scores(
    rule_score: int,
    ai_risk: int | None,
    content: str,
    urls_found: list[str],
) -> dict[str, Any]:
    """
    Combine rule_score and ai_risk (0.5 * rule + 0.5 * ai).
    - If they differ by > 40, set confidence='Low' and add disagreement warning.
    - If message is a genuine OTP notice ('do not share this code/otp') with no link, cap at 25.
    """
    confidence = "High"
    disagreement_note = ""

    if ai_risk is not None:
        final_risk = round(0.5 * rule_score + 0.5 * ai_risk)
        if abs(rule_score - ai_risk) > 40:
            confidence = "Low"
            disagreement_note = "Signals disagree: verify through the official app or website"
    else:
        final_risk = rule_score

    lower = (content or "").lower()
    is_genuine_otp = (
        not urls_found
        and any(phrase in lower for phrase in ("do not share this code", "do not share this otp", "never share your otp"))
    )
    if is_genuine_otp:
        final_risk = min(final_risk, 25)

    final_risk = max(0, min(100, final_risk))
    return {
        "final_risk": final_risk,
        "confidence": confidence,
        "disagreement_note": disagreement_note,
    }


def analyze_content(
    content: str,
    content_type: str = "auto",
    sender: str = "",
    subject: str = "",
) -> dict[str, Any]:
    """
    Analyze text, email, URL, or offer for scam indicators.

    Returns a structured assessment with risk score, threat level,
    explainable signals, highlighted text spans, and actionable guidance.
    """
    text = (content or "").strip()
    sender = (sender or "").strip()
    subject = (subject or "").strip()

    if not text and not sender and not subject:
        raise ValueError("Please provide a message, email, URL, or offer to analyze.")

    # Auto-detect content type if requested
    detected_type = content_type
    if content_type == "auto":
        if sender or subject:
            detected_type = "email"
        elif re.fullmatch(r"(https?://|www\.)?\S+\.\S+", text) and " " not in text:
            detected_type = "url"
        else:
            detected_type = "message"

    full_text = "\n".join(part for part in [subject, text] if part)

    signals: list[RiskSignal] = []
    highlights: list[HighlightSpan] = []

    # 1. Text / Social engineering rules
    for rule_id, title, category, severity, weight, pattern, explanation in TEXT_RULES:
        regex = re.compile(pattern, re.IGNORECASE)
        matches = list(regex.finditer(full_text))
        if matches:
            evidence_strs: list[str] = []
            for m in matches:
                matched_text = m.group(0)
                if matched_text not in evidence_strs:
                    evidence_strs.append(matched_text)
                highlights.append(
                    HighlightSpan(
                        text=matched_text,
                        category=category,
                        severity=severity,
                        reason=title,
                    )
                )
            signals.append(
                RiskSignal(
                    id=rule_id,
                    title=title,
                    category=category,
                    severity=severity,
                    weight=weight,
                    explanation=explanation,
                    evidence=evidence_strs[:5],
                )
            )

    # 2. URL extraction and forensics
    urls = extract_urls(full_text)
    if detected_type == "url" and text and text not in urls:
        urls.insert(0, text)

    seen_signal_ids: set[str] = {s.id for s in signals}
    for url in urls[:10]:
        for sig in analyze_single_url(url):
            if sig.id not in seen_signal_ids:
                signals.append(sig)
                seen_signal_ids.add(sig.id)
                highlights.append(
                    HighlightSpan(
                        text=url,
                        category=sig.category,
                        severity=sig.severity,
                        reason=sig.title,
                    )
                )

    # 3. Email header / sender analysis
    if sender or detected_type == "email":
        for sig in analyze_email_headers(sender, subject, text):
            if sig.id not in seen_signal_ids:
                signals.append(sig)
                seen_signal_ids.add(sig.id)

    # 4. Compute bounded risk score (0-100) with diminishing returns after high confidence
    raw_weight = sum(s.weight for s in signals)
    if raw_weight <= 0:
        risk_score = 4  # Baseline caution
    else:
        # Smooth saturation so multiple critical/high signals push toward 85-98 without exceeding 100
        risk_score = min(99, round(100 * (1 - math.exp(-raw_weight / 52))))

    threat_level, threat_badge = _determine_threat_level(risk_score)
    scam_type = _classify_scam_type(signals, detected_type)
    guidance = _build_guidance(risk_score, scam_type, signals)
    verification_tip = _build_safe_verification_tip(scam_type)

    # Sort signals by severity & weight descending
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    signals.sort(key=lambda s: (severity_rank.get(s.severity, 0), s.weight), reverse=True)

    # Deduplicate highlights by lowercase text
    unique_highlights: list[dict[str, str]] = []
    seen_hl: set[str] = set()
    for h in highlights:
        key = h.text.lower()
        if key not in seen_hl:
            seen_hl.add(key)
            unique_highlights.append(asdict(h))

    if signals:
        summary = (
            f"Detected {len(signals)} risk signal(s) indicating {scam_type}. "
            f"Primary concern: {signals[0].title}."
        )
    else:
        summary = (
            "No obvious scam patterns or malicious link indicators were found in this content. "
            "Always remain cautious with unexpected requests."
        )

    return {
        "risk_score": risk_score,
        "threat_level": threat_level,
        "threat_badge": threat_badge,
        "detected_type": detected_type,
        "scam_type": scam_type,
        "summary": summary,
        "signals": [asdict(s) for s in signals],
        "highlights": unique_highlights,
        "urls_found": urls,
        "guidance": guidance,
        "verification_tip": verification_tip,
        "tactic_scores": _compute_tactic_scores(signals),
        "safe_reply": _build_safe_reply(risk_score, scam_type),
    }
