from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from .rules import (
    AI_CRAWLERS,
    GRIEVANCE_LINK_RE,
    LEGAL_DISCLAIMER,
    PRIVACY_LINK_RE,
    SECURITY_HEADERS,
    analyze_dpdp_policy_text,
    audit_set_cookie_headers,
    detect_cmp,
    detect_trackers,
    normalize_url,
    parse_robots_ai_rules,
)


async def fetch_with_retry(
    client: httpx.AsyncClient,
    url: str,
    retries: int = 2,
) -> httpx.Response | None:
    for attempt in range(retries + 1):
        try:
            resp = await client.get(url, follow_redirects=True)
            if resp.status_code in (429, 502, 503, 504) and attempt < retries:
                await asyncio.sleep(0.6 * (attempt + 1))
                continue
            return resp
        except (httpx.HTTPError, OSError):
            if attempt < retries:
                await asyncio.sleep(0.5 * (attempt + 1))
                continue
            return None
    return None


def find_link(soup: BeautifulSoup, base_url: str, pattern: Any) -> str | None:
    for a_tag in soup.find_all("a", href=True):
        href = a_tag["href"].strip()
        text = a_tag.get_text(" ", strip=True)
        if pattern.search(href) or pattern.search(text):
            full = urljoin(base_url, href)
            if full.startswith(("http://", "https://")):
                return full
    return None


def inspect_forms_and_mixed_content(soup: BeautifulSoup, https_ok: bool) -> dict[str, Any]:
    pii_inputs = 0
    insecure_form_actions = 0
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip().lower()
        if action.startswith("http://"):
            insecure_form_actions += 1
        for inp in form.find_all(["input", "textarea"]):
            attrs = " ".join(
                str(inp.get(k, "")).lower() for k in ("type", "name", "id", "placeholder")
            )
            if any(k in attrs for k in ("email", "phone", "mobile", "tel", "pan", "aadhaar", "dob")):
                pii_inputs += 1

    mixed_assets = 0
    if https_ok:
        for tag in soup.find_all(["script", "iframe"], src=True):
            if tag["src"].strip().lower().startswith("http://"):
                mixed_assets += 1

    return {
        "piiFormFieldsDetected": pii_inputs,
        "insecureHttpForms": insecure_form_actions,
        "mixedContentScriptsOrIframes": mixed_assets,
    }


def compute_score_grade_and_fixes(
    https_ok: bool,
    privacy_url: str | None,
    dpdp: dict[str, Any],
    cmps: list[str],
    trackers: list[str],
    present_headers: list[str],
    cookie_issues: list[dict[str, Any]],
    form_audit: dict[str, Any],
    has_security_txt: bool,
) -> tuple[int, str, str, list[str]]:
    score = 0
    fixes: list[str] = []

    if https_ok:
        score += 10
    else:
        fixes.append("Enforce HTTPS across all pages (DPDP Rule 6 security safeguard).")

    if privacy_url:
        score += 15
    else:
        fixes.append("Publish a clearly linked Privacy Notice on the homepage (DPDP Rule 3).")

    if dpdp.get("rule9GrievanceOfficer") and dpdp.get("rule9GrievanceEmails"):
        score += 15
    else:
        fixes.append("Publish a dedicated Grievance Officer / DPO email in your Privacy Notice (DPDP Rule 9).")

    if dpdp.get("rule3NoticeWithdrawal"):
        score += 10
    else:
        fixes.append("Add clear consent withdrawal instructions and an opt-out mechanism (DPDP Rule 3).")

    if dpdp.get("rule3DataPrincipalRights"):
        score += 10
    else:
        fixes.append("Document Data Principal rights (access, correction, erasure, grievance redressal).")

    if dpdp.get("rule8RetentionErasure"):
        score += 5
    else:
        fixes.append("State data retention and erasure timelines in the Privacy Notice (DPDP Rule 8).")

    if dpdp.get("rule10ChildrenParentalConsent"):
        score += 5
    else:
        fixes.append("Add verifiable parental consent disclosure for under-18 users (DPDP Rule 10).")

    if dpdp.get("dpdpActOrBoardMention"):
        score += 5

    if cmps or not trackers:
        score += 10
    else:
        fixes.append(
            f"Detected {len(trackers)} third-party tracker(s) without a visible consent banner; add pre-consent gating."
        )

    score += min(12, round((len(present_headers) / len(SECURITY_HEADERS)) * 12))
    missing_headers = [h for h in SECURITY_HEADERS if h not in present_headers]
    if len(missing_headers) >= 3:
        fixes.append(f"Add missing HTTP security headers ({', '.join(missing_headers[:3])}) for Rule 6 hardening.")

    if has_security_txt:
        score += 3

    if cookie_issues:
        score = max(0, score - min(8, len(cookie_issues) * 2))
        fixes.append(f"Harden {len(cookie_issues)} HTTP cookie(s) missing Secure/HttpOnly/SameSite flags.")

    if form_audit["insecureHttpForms"] > 0 or form_audit["mixedContentScriptsOrIframes"] > 0:
        score = max(0, score - 10)
        fixes.insert(0, "Fix insecure HTTP form actions or mixed-content scripts immediately (Rule 6).")

    score = max(0, min(100, score))
    if score >= 85:
        grade, risk = "A", "Low"
    elif score >= 70:
        grade, risk = "B", "Low-Medium"
    elif score >= 55:
        grade, risk = "C", "Medium"
    elif score >= 40:
        grade, risk = "D", "High"
    else:
        grade, risk = "F", "Critical"

    return score, grade, risk, fixes[:3]


async def audit_website(
    client: httpx.AsyncClient,
    raw_url: str,
    check_extended_paths: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        url = normalize_url(raw_url)
    except ValueError as exc:
        return {
            "inputUrl": raw_url,
            "status": "error",
            "error": str(exc),
            "checkedAt": checked_at,
            "disclaimer": LEGAL_DISCLAIMER,
        }

    resp = await fetch_with_retry(client, url)
    if resp is None:
        return {
            "inputUrl": raw_url,
            "normalizedUrl": url,
            "status": "error",
            "error": "Unreachable or TLS/network failure",
            "checkedAt": checked_at,
            "disclaimer": LEGAL_DISCLAIMER,
        }

    final_url = str(resp.url)
    parsed = urlparse(final_url)
    domain = parsed.netloc.lower()
    origin = f"{parsed.scheme}://{domain}"
    https_ok = parsed.scheme == "https"
    html = (resp.text or "")[:1_000_000]
    soup = BeautifulSoup(html, "html.parser")

    lower_headers = {k.lower(): v for k, v in resp.headers.items()}
    present_headers = [h for h in SECURITY_HEADERS if h in lower_headers]
    missing_headers = [h for h in SECURITY_HEADERS if h not in lower_headers]
    cookie_issues = audit_set_cookie_headers(resp.headers.get_list("set-cookie"))

    trackers = detect_trackers(html)
    cmps = detect_cmp(html)
    form_audit = inspect_forms_and_mixed_content(soup, https_ok)

    privacy_url = find_link(soup, final_url, PRIVACY_LINK_RE)
    grievance_url = find_link(soup, final_url, GRIEVANCE_LINK_RE)
    policy_text = soup.get_text(" ", strip=True)

    if privacy_url:
        p_resp = await fetch_with_retry(client, privacy_url, retries=1)
        if p_resp and p_resp.status_code == 200:
            policy_text += " " + BeautifulSoup(p_resp.text[:500_000], "html.parser").get_text(" ", strip=True)
    elif check_extended_paths:
        for fallback in ("/privacy-policy", "/privacy"):
            p_resp = await fetch_with_retry(client, origin + fallback, retries=0)
            if p_resp and p_resp.status_code == 200 and len(p_resp.text) > 500:
                privacy_url = str(p_resp.url)
                policy_text += " " + BeautifulSoup(p_resp.text[:500_000], "html.parser").get_text(" ", strip=True)
                break

    if grievance_url and grievance_url != privacy_url:
        g_resp = await fetch_with_retry(client, grievance_url, retries=0)
        if g_resp and g_resp.status_code == 200:
            policy_text += " " + BeautifulSoup(g_resp.text[:300_000], "html.parser").get_text(" ", strip=True)

    dpdp = analyze_dpdp_policy_text(policy_text)

    ai_crawlers: dict[str, str] = {bot: "unknown (no robots.txt)" for bot in AI_CRAWLERS}
    r_resp = await fetch_with_retry(client, f"{origin}/robots.txt", retries=0)
    if r_resp and r_resp.status_code == 200 and r_resp.text:
        ai_crawlers = parse_robots_ai_rules(r_resp.text)

    has_security_txt = False
    has_llms_txt = False
    if check_extended_paths:
        sec_resp, llms_resp = await asyncio.gather(
            fetch_with_retry(client, f"{origin}/.well-known/security.txt", retries=0),
            fetch_with_retry(client, f"{origin}/llms.txt", retries=0),
        )
        has_security_txt = bool(sec_resp and sec_resp.status_code == 200 and "contact:" in (sec_resp.text or "").lower())
        has_llms_txt = bool(llms_resp and llms_resp.status_code == 200 and len(llms_resp.text or "") > 40)

    score, grade, risk, top_fixes = compute_score_grade_and_fixes(
        https_ok=https_ok,
        privacy_url=privacy_url,
        dpdp=dpdp,
        cmps=cmps,
        trackers=trackers,
        present_headers=present_headers,
        cookie_issues=cookie_issues,
        form_audit=form_audit,
        has_security_txt=has_security_txt,
    )

    grievance_email = dpdp["rule9GrievanceEmails"][0] if dpdp["rule9GrievanceEmails"] else None
    top_fix = top_fixes[0] if top_fixes else "No major technical gaps detected."
    duration_ms = round((time.perf_counter() - started) * 1000)
    pitch = (
        f"{domain} scored Grade {grade} ({score}/100) for India DPDP May 2027 readiness. "
        f"Top gap: {top_fix}"
    )

    return {
        "status": "ok",
        "domain": domain,
        "finalUrl": final_url,
        "httpStatus": resp.status_code,
        "dpdpReadinessScore": score,
        "grade": grade,
        "riskLevel": risk,
        "topFix": top_fix,
        "agencyOutreachPitch": pitch,
        "topFixes": top_fixes,
        "privacyPolicyUrl": privacy_url,
        "grievanceEmail": grievance_email,
        "dpdpRuleChecks": dpdp,
        "consentPlatforms": cmps,
        "trackersDetected": trackers,
        "trackerCount": len(trackers),
        "securityHeadersPresent": present_headers,
        "securityHeadersMissing": missing_headers,
        "insecureCookieCount": len(cookie_issues),
        "insecureCookies": cookie_issues,
        "formAndMixedContentAudit": form_audit,
        "hasSecurityTxt": has_security_txt,
        "hasLlmsTxt": has_llms_txt,
        "aiCrawlerRules": ai_crawlers,
        "auditDurationMs": duration_ms,
        "checkedAt": checked_at,
        "disclaimer": LEGAL_DISCLAIMER,
    }
