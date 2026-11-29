# India DPDP 2027 Compliance, Cookie Hygiene & AI Tracker Auditor

**Bulk-audit 10 to 1,000+ Indian & global websites in minutes** for **India DPDP Act 2023 & DPDP Rules 2025 (May 13, 2027 operational deadline)** technical readiness, HTTP security headers, cookie flags, Indian D2C trackers, and AI crawler policies — with **0 proxies, 0 browser overhead, and $0 charged on failed URLs**.

> **Disclaimer**: This Actor provides automated technical readiness indicators for engineering and compliance triage only. It does **not** constitute legal advice. Always consult qualified Indian legal counsel to verify compliance with the DPDP Act, 2023 and DPDP Rules, 2025.

---

## Why Teams & Agencies Use This Actor

With India's **DPDP Rules 2025 Phase 2 (Consent Managers)** live since November 13, 2026 and **core business obligations taking effect on May 13, 2027** (with penalties up to ₹250 crore for weak security safeguards), thousands of Indian startups, fintechs, healthcare portals, and D2C brands urgently need technical readiness audits.

### Top 3 Use Cases
- **Privacy & Cybersecurity Agency Lead Generation**: Upload 200–500 prospect domains, filter `Grade D` or `Grade F` websites missing a Grievance Officer email or running trackers without consent banners, and export Excel/CSV with a ready-to-send **`agencyOutreachPitch`** column + printable **`REPORT.html`**.
- **Pre-Launch & CI/CD Readiness Checks**: Run automated checks across your staging and production domains for DPDP Rules 3, 4, 6, 7, 8, 9, and 10 indicators.
- **AI Agent & n8n / Make Workflows (MCP Ready)**: Connect directly to Claude, Cursor, or n8n via Apify MCP to audit any domain on demand.

---

## What Each Audit Checks

| Layer | Technical Signals Checked |
| :--- | :--- |
| **India DPDP Rules 2025** | Privacy Policy & Grievance page auto-discovery, **Rule 3** (consent withdrawal & Data Principal rights), **Rule 4** (Consent Manager ref), **Rule 7** (breach notice ref), **Rule 8** (retention/erasure), **Rule 9** (Grievance Officer/DPO + email extraction), **Rule 10** (under-18 parental consent), Indian regional languages, CMP / consent banners |
| **Rule 6 Web Hardening** | 6 HTTP Security Headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), `Set-Cookie` flag audit (`Secure`, `HttpOnly`, `SameSite`), insecure HTTP form & mixed-content check, `/.well-known/security.txt` |
| **Trackers & AI Crawlers** | 17+ trackers including **GA4, GTM, Google Ads, Meta Pixel, Microsoft Clarity, Hotjar, Mixpanel, Segment, CleverTap, MoEngage, WebEngage, Razorpay Checkout, Sentry** + `/robots.txt` rules for 8 AI crawlers (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`, `Bytespider`) + `/llms.txt` |

---

## Pay-Per-Event Pricing (Transparent & Risk-Free)

- **Pay only for successful audits** (`audit-completed` event).
- **Unreachable, timed-out, or invalid URLs = $0** (never charged).
- Runs in **256–512 MB RAM** using pure async HTTP (~3–5 seconds per site).

---

## Sample Output (JSON / CSV / Excel + `REPORT.html`)

```json
{
  "status": "ok",
  "domain": "example.in",
  "dpdpReadinessScore": 46,
  "grade": "D",
  "riskLevel": "High",
  "privacyPolicyUrl": "[https://example.in/privacy-policy/](https://example.in/privacy-policy/)",
  "grievanceEmail": "dpo@example.in",
  "trackerCount": 3,
  "insecureCookieCount": 1,
  "topFix": "Explicitly designate a Grievance Officer / DPO title alongside your privacy email (DPDP Rule 9).",
  "agencyOutreachPitch": "example.in scored Grade D (46/100) for India DPDP May 2027 readiness. Top gap: Explicitly designate a Grievance Officer / DPO title alongside your privacy email (DPDP Rule 9)."
}

---

## How to Use

### Option 1: Run on Apify Cloud (No Installation Needed)
1. Open this Actor on **Apify Store** and click **Try for free**.
2. Paste one or more website URLs or domains (for example `https://zerodha.com`).
3. Click **Start** and export your results as **Excel, CSV, JSON**, or view **`REPORT.html`** in the Key-Value Store.

### Option 2: Run Locally (Python 3.11+)
**Required packages** (listed in `requirements.txt`): `apify`, `httpx`, `beautifulsoup4` (plus `pytest` for running tests).

```bash
git clone [https://github.com/Nikhilbharti284/india-dpdp-auditor.git](https://github.com/Nikhilbharti284/india-dpdp-auditor.git)
cd india-dpdp-auditor
pip install -r requirements.txt

# Run a live local audit on any websites
python3 -m src --local [https://zerodha.com](https://zerodha.com) [https://razorpay.com](https://razorpay.com)

# Run automated tests
pip install pytest
python3 -m pytest -v
