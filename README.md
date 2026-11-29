# India DPDP 2027 Compliance, Cookie Hygiene & AI Tracker Auditor

Bulk-audit Indian and global websites for **India DPDP Act 2023 & DPDP Rules 2025 (May 13, 2027 operational deadline)** technical readiness, HTTP security headers, cookie flags, third-party trackers (including Indian D2C stacks), `security.txt`, `llms.txt`, and AI crawler policies — in one fast, HTTP-only Apify Actor.

> **Disclaimer**: This Actor provides automated technical readiness indicators for engineering and compliance triage only. It does **not** constitute legal advice. Always consult qualified Indian legal counsel to verify compliance with the DPDP Act, 2023 and DPDP Rules, 2025.

## What This Actor Audits

1. **India DPDP Rules 2025 Technical Readiness (May 13, 2027)**
   - Privacy Policy & Grievance page auto-discovery
   - **Rule 3**: Consent withdrawal mechanism & Data Principal rights references
   - **Rule 4 & 7**: Consent Manager & breach notification references
   - **Rule 8, 9 & 10**: Data retention/erasure notice, Grievance Officer / DPO email extraction, and under-18 parental consent mention
   - Indian regional language notice detection & Consent Management Platform (CMP) detection

2. **Rule 6 Web Hardening & Cookie Hygiene**
   - Audits 6 core HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`)
   - Audits `Set-Cookie` headers for missing `Secure`, `HttpOnly`, and `SameSite` flags
   - Detects insecure HTTP form actions and mixed-content scripts/iframes
   - Checks `/.well-known/security.txt` (RFC 9116)

3. **Trackers & AI Crawlers (`robots.txt` + `llms.txt`)**
   - Detects 17+ trackers including **GA4, GTM, Meta Pixel, Microsoft Clarity, Hotjar, Mixpanel, Segment, CleverTap, MoEngage, WebEngage, Razorpay Checkout, Sentry**
   - Parses `/robots.txt` for `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`, and `Bytespider`
   - Checks `/llms.txt` availability

## Pay-Per-Event Pricing

- Charged **only per successfully audited website** (`audit-completed` event).
- Unreachable or invalid URLs are **never charged ($0)**.
- Pure HTTP-only architecture (256–512 MB RAM, no heavy browser or expensive proxy costs).
