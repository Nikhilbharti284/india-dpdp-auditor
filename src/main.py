from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import httpx

from .auditor import audit_website
from .rules import USER_AGENT

AUDIT_EVENT_NAME = "audit-completed"


async def run_local(urls: list[str], check_extended: bool = True) -> list[dict[str, Any]]:
    async with httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        timeout=httpx.Timeout(15.0),
    ) as client:
        tasks = [audit_website(client, u, check_extended_paths=check_extended) for u in urls]
        return await asyncio.gather(*tasks)


async def main() -> None:
    if "--local" in sys.argv:
        sample_urls = [arg for arg in sys.argv[1:] if not arg.startswith("--")] or [
            "https://zerodha.com",
            "https://razorpay.com",
        ]
        results = await run_local(sample_urls)
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return

    from apify import Actor

    async with Actor:
        actor_input = await Actor.get_input() or {}
        raw_urls = actor_input.get("urls") or []
        if not raw_urls:
            Actor.log.warning("No URLs provided in input. Exiting cleanly.")
            return

        check_extended = bool(actor_input.get("checkExtendedPaths", True))
        max_concurrency = max(1, min(10, int(actor_input.get("maxConcurrency", 5))))
        timeout_secs = max(5, min(30, int(actor_input.get("timeoutSecs", 15))))

        semaphore = asyncio.Semaphore(max_concurrency)
        stop_event = asyncio.Event()
        summary = {"totalRequested": len(raw_urls), "auditedOk": 0, "errors": 0, "gradeCounts": {}}
        rows_for_report: list[dict[str, Any]] = []

        async with httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=httpx.Timeout(float(timeout_secs)),
        ) as client:

            async def worker(target_url: str) -> None:
                if stop_event.is_set():
                    return
                async with semaphore:
                    if stop_event.is_set():
                        return
                    result = await audit_website(
                        client,
                        target_url,
                        check_extended_paths=check_extended,
                    )
                    if result.get("status") == "ok":
                        try:
                            charge_result = await Actor.charge(event_name=AUDIT_EVENT_NAME, count=1)
                        except Exception:
                            charge_result = None
                        await Actor.push_data(result)
                        rows_for_report.append(result)
                        summary["auditedOk"] += 1
                        g = result.get("grade", "?")
                        summary["gradeCounts"][g] = summary["gradeCounts"].get(g, 0) + 1
                        if getattr(charge_result, "event_charge_limit_reached", False):
                            Actor.log.info("User spending limit reached; stopping remaining URLs cleanly.")
                            stop_event.set()
                    else:
                        summary["errors"] += 1
                        await Actor.push_data(result)

            await asyncio.gather(*(worker(u) for u in raw_urls))

        await Actor.set_value("SUMMARY", summary)
        html_rows = "".join(
            f"<tr><td>{r.get('domain','')}</td><td><b>{r.get('grade','')}</b> ({r.get('dpdpReadinessScore',0)})</td>"
            f"<td>{r.get('grievanceEmail') or 'Missing'}</td><td>{r.get('trackerCount',0)}</td>"
            f"<td>{r.get('topFix','')}</td></tr>"
            for r in rows_for_report
        )
        report_html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>India DPDP 2027 Audit Report</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px}"
            "table{width:100%;border-collapse:collapse}th,td{border:1px solid #ddd;padding:8px;text-align:left}"
            "th{background:#111;color:#fff}</style></head><body>"
            "<h1>India DPDP 2027 Readiness Audit Summary</h1>"
            f"<p>Audited: {summary['auditedOk']} | Errors: {summary['errors']}</p>"
            "<table><thead><tr><th>Domain</th><th>Grade & Score</th><th>Grievance Email</th><th>Trackers</th><th>Top Fix</th></tr></thead>"
            f"<tbody>{html_rows}</tbody></table>"
            "<p><small>Automated technical indicator only; not legal advice.</small></p></body></html>"
        )
        await Actor.set_value("REPORT.html", report_html, content_type="text/html")
