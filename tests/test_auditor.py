import asyncio
import httpx

from src.auditor import audit_website
from src.rules import (
    analyze_dpdp_policy_text,
    audit_set_cookie_headers,
    detect_cmp,
    detect_trackers,
    normalize_url,
    parse_robots_ai_rules,
)


def test_normalize_url():
    assert normalize_url("example.in") == "https://example.in"
    assert normalize_url("https://example.in/path") == "https://example.in/path"


def test_dpdp_signals():
    sample = (
        "Under India's Digital Personal Data Protection (DPDP) Act 2023, Data Principal rights include "
        "access, correction, and erasure. Withdraw consent anytime via our Consent Manager or email "
        "our Grievance Officer at grievance@acme.in. Data retention is 1 year. 72 hours breach notification. "
        "Users under 18 need parental consent. हिन्दी।"
    )
    sig = analyze_dpdp_policy_text(sample)
    assert sig["rule9GrievanceOfficer"] is True
    assert "grievance@acme.in" in sig["rule9GrievanceEmails"]
    assert sig["rule3NoticeWithdrawal"] is True
    assert sig["rule3DataPrincipalRights"] is True
    assert sig["rule4ConsentManagerRef"] is True
    assert sig["rule7BreachNoticeMention"] is True
    assert sig["rule8RetentionErasure"] is True
    assert sig["rule10ChildrenParentalConsent"] is True
    assert sig["indianRegionalLanguageDetected"] is True


def test_cookie_and_tracker_audit():
    issues = audit_set_cookie_headers(["sid=abc123; Path=/", "ok=1; Secure; HttpOnly; SameSite=Lax"])
    assert len(issues) == 1
    assert issues[0]["cookieName"] == "sid"
    assert set(issues[0]["missingFlags"]) == {"Secure", "HttpOnly", "SameSite"}

    html = '<script src="https://cdn.moengage.com/webpush/moe_webSdk.min.latest.js"></script><script src="https://cdn.cookielaw.org/otSDKStub.js"></script>'
    assert "MoEngage" in detect_trackers(html)
    assert "OneTrust" in detect_cmp(html)


def test_robots_ai_crawlers():
    robots = "User-agent: GPTBot\nDisallow: /\nUser-agent: *\nAllow: /\n"
    rules = parse_robots_ai_rules(robots)
    assert rules["GPTBot"] == "blocked (explicit)"
    assert rules["ClaudeBot"] == "allowed (wildcard)"


def test_end_to_end_mock_audit():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in ("", "/"):
            return httpx.Response(
                200,
                text='<html><head><script src="https://wzrkt.com/a.js"></script></head><body><a href="/privacy">Privacy</a></body></html>',
                headers={
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "Set-Cookie": "session=xyz; Path=/",
                },
            )
        if path == "/privacy":
            return httpx.Response(
                200,
                text="DPDP Act 2023 Privacy Notice. Grievance Officer: dpo@demo.in. Withdraw consent anytime. Data Principal rights. Data retention 12 months. Under 18 parental consent.",
            )
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: GPTBot\nDisallow: /\n")
        if path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:security@demo.in\n")
        if path == "/llms.txt":
            return httpx.Response(200, text="# Demo Site\n> Official product documentation for AI crawlers.\n")
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await audit_website(client, "https://demo.in", check_extended_paths=True)

    res = asyncio.run(_run())
    assert res["status"] == "ok"
    assert res["domain"] == "demo.in"
    assert res["grievanceEmail"] == "dpo@demo.in"
    assert "CleverTap" in res["trackersDetected"]
    assert res["insecureCookieCount"] == 1
    assert res["hasSecurityTxt"] is True
    assert res["hasLlmsTxt"] is True
    assert res["aiCrawlerRules"]["GPTBot"] == "blocked (explicit)"
