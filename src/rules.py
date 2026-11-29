from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

USER_AGENT = (
    "Mozilla/5.0 (compatible; DPDPReadinessAuditor/2.0; "
    "+https://apify.com/store)"
)

LEGAL_DISCLAIMER = (
    "Automated technical readiness indicator only; does not constitute legal advice. "
    "Consult qualified Indian legal counsel to verify DPDP Act 2023 & DPDP Rules 2025 compliance."
)

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

AI_CRAWLERS = [
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
    "Bytespider",
]

TRACKER_PATTERNS: dict[str, re.Pattern[str]] = {
    "Google Analytics 4": re.compile(r"gtag/js\?id=G-[A-Z0-9]+|['\"]G-[A-Z0-9]{6,}['\"]", re.I),
    "Google Tag Manager": re.compile(r"googletagmanager\.com/gtm\.js|GTM-[A-Z0-9]+", re.I),
    "Google Ads": re.compile(r"['\"]AW-[0-9]{6,}['\"]|googleadservices\.com", re.I),
    "Meta Pixel": re.compile(r"connect\.facebook\.net/.+fbevents\.js|fbq\(['\"]init['\"]", re.I),
    "Microsoft Clarity": re.compile(r"clarity\.ms/tag/", re.I),
    "Hotjar": re.compile(r"static\.hotjar\.com/c/hotjar-", re.I),
    "Mixpanel": re.compile(r"cdn\.mxpnl\.com|mixpanel\.init\(", re.I),
    "Segment": re.compile(r"cdn\.segment\.com/analytics\.js", re.I),
    "LinkedIn Insight": re.compile(r"snap\.licdn\.com/li\.lms-analytics", re.I),
    "TikTok Pixel": re.compile(r"analytics\.tiktok\.com/i18n/pixel", re.I),
    "Amplitude": re.compile(r"cdn\.amplitude\.com", re.I),
    "Intercom": re.compile(r"widget\.intercom\.io", re.I),
    "CleverTap": re.compile(r"clevertap\.com|wzrkt\.com", re.I),
    "MoEngage": re.compile(r"cdn\.moengage\.com|moengage\.initialize", re.I),
    "WebEngage": re.compile(r"widgets\.in\.webengage\.com|webengage\.init", re.I),
    "Razorpay Checkout": re.compile(r"checkout\.razorpay\.com", re.I),
    "Sentry": re.compile(r"browser\.sentry-cdn\.com|sentry\.io", re.I),
}

CMP_PATTERNS: dict[str, re.Pattern[str]] = {
    "OneTrust": re.compile(r"cdn\.cookielaw\.org|onetrust", re.I),
    "Cookiebot": re.compile(r"consent\.cookiebot\.com|cookiebot", re.I),
    "CookieYes": re.compile(r"cdn-cookieyes\.com|cookieyes", re.I),
    "Usercentrics": re.compile(r"app\.usercentrics\.eu|usercentrics", re.I),
    "Osano": re.compile(r"cmp\.osano\.com", re.I),
    "TrustArc": re.compile(r"consent\.trustarc\.com", re.I),
    "Custom Consent Banner": re.compile(
        r"(cookie[-_\s]?(consent|banner|notice|policy)|accept\s+all\s+cookies|manage\s+cookies|consent\s+preferences)",
        re.I,
    ),
}

INDIAN_LANGUAGE_TERMS = [
    "हिन्दी", "हिंदी", "தமிழ்", "తెలుగు", "বাংলা", "मराठी",
    "ગુજરાતી", "ಕನ್ನಡ", "മലയാളം", "ਪੰਜਾਬੀ", "ଓଡ଼ିଆ", "اردو",
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PRIVACY_LINK_RE = re.compile(r"(privacy|data[-_\s]?protection|dpdp)", re.I)
GRIEVANCE_LINK_RE = re.compile(r"(grievance|nodal|dpo|contact[-_\s]?us)", re.I)


def normalize_url(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Empty URL")
    if not re.match(r"^https?://", cleaned, re.I):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {raw}")
    return cleaned


def detect_trackers(html: str) -> list[str]:
    return [name for name, pat in TRACKER_PATTERNS.items() if pat.search(html)]


def detect_cmp(html: str) -> list[str]:
    return [name for name, pat in CMP_PATTERNS.items() if pat.search(html)]


def audit_set_cookie_headers(set_cookie_values: list[str]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0]: p for p in parts[1:]}
        missing = []
        if "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        if missing:
            issues.append({"cookieName": name, "missingFlags": missing})
    return issues


def parse_robots_ai_rules(robots_text: str) -> dict[str, str]:
    agent_rules: dict[str, list[tuple[str, str]]] = {}
    current_agents: list[str] = []

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, value = [p.strip() for p in line.split(":", 1)]
        low_dir = directive.lower()
        if low_dir == "user-agent":
            if current_agents and any(a in agent_rules for a in current_agents):
                current_agents = [value.lower()]
            else:
                current_agents.append(value.lower())
        elif low_dir in ("disallow", "allow") and current_agents:
            for agent in current_agents:
                agent_rules.setdefault(agent, []).append((low_dir, value))

    wildcard_rules = agent_rules.get("*", [])
    result: dict[str, str] = {}
    for bot in AI_CRAWLERS:
        rules = agent_rules.get(bot.lower())
        source = "explicit" if rules is not None else "wildcard"
        if rules is None:
            rules = wildcard_rules
        blocked = any(d == "disallow" and v == "/" for d, v in rules)
        explicitly_allowed = any(d == "allow" and v == "/" for d, v in rules)
        result[bot] = f"blocked ({source})" if (blocked and not explicitly_allowed) else f"allowed ({source})"
    return result


def analyze_dpdp_policy_text(text: str) -> dict[str, Any]:
    lower = text.lower()
    emails = sorted(set(EMAIL_RE.findall(text)))
    grievance_emails = [
        e for e in emails
        if any(kw in e.lower() for kw in ("grievance", "dpo", "privacy", "legal", "compliance", "nodal", "data"))
    ]
    return {
        "rule3NoticeWithdrawal": bool(re.search(r"withdraw(?:al)?\s+(?:of\s+)?consent|revoke\s+consent|opt[-\s]?out", lower)),
        "rule3DataPrincipalRights": bool(re.search(r"(data\s+principal|right\s+to\s+(?:access|correction|erasure|deletion|nomination)|delete\s+your\s+data)", lower)),
        "rule4ConsentManagerRef": bool(re.search(r"consent\s+manager", lower)),
        "rule7BreachNoticeMention": bool(re.search(r"(data\s+breach|breach\s+notification|72\s*hours?)", lower)),
        "rule8RetentionErasure": bool(re.search(r"data\s+retention|retain(?:ed)?\s+(?:your\s+)?(?:personal\s+)?data|erasure", lower)),
        "rule9GrievanceOfficer": bool(re.search(r"grievance\s+officer|data\s+protection\s+officer|\bdpo\b|nodal\s+officer", lower)),
        "rule9GrievanceEmails": grievance_emails[:5] if grievance_emails else emails[:3],
        "rule10ChildrenParentalConsent": bool(re.search(r"children|under\s+(?:the\s+age\s+of\s+)?18|parental\s+consent|minor", lower)),
        "dpdpActOrBoardMention": bool(re.search(r"dpdp|digital\s+personal\s+data\s+protection|data\s+protection\s+board\s+of\s+india", lower)),
        "indianRegionalLanguageDetected": any(lang in text for lang in INDIAN_LANGUAGE_TERMS),
    }
