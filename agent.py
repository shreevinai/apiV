#!/usr/bin/env python3
"""
agent.py – ThinkableAgent that now relies completely on live browser verification.
No false‑positive filter that would block browser‑confirmed findings.
"""
import logging
from typing import List, Optional, Tuple

from engine import (
    VulnerabilityScanner, PayloadDB, EnvironmentFingerprinter,
    Finding, CurlExecutor
)
from browser import LiveBrowserVerifier

logger = logging.getLogger("apisentry.agent")


class ThinkableAgent:
    def __init__(self, target_url: str, method: str = "GET",
                 headers: Optional[dict] = None, body_data: Optional[str] = None,
                 params: Optional[dict] = None, cookies: Optional[dict] = None,
                 timeout: int = 15, live: bool = False,
                 screenshot_dir: str = "screenshots"):
        self.url = target_url
        self.method = method.upper()
        self.headers = headers or {}
        self.body_data = body_data
        self.params = params or {}
        self.cookies = cookies or {}
        self.timeout = timeout
        self.live = live
        self.screenshot_dir = screenshot_dir
        self.scanner = VulnerabilityScanner(
            target_url, method, headers, body_data, params, cookies, timeout
        )
        self.env = "generic"

    def run(self) -> List[Finding]:
        logger.info("🕵️ Agent fingerprinting target...")
        baseline = CurlExecutor.run(
            method=self.method, url=self.url,
            headers=self.headers, data=self.body_data,
            params=self.params, cookies=self.cookies, timeout=self.timeout
        )
        self.env = EnvironmentFingerprinter.fingerprint(
            baseline["headers"], baseline["body"], self.url
        )
        logger.info(f"🌐 Environment detected: {self.env}")

        payload_plan = self._generate_payloads()

        if self.live:
            return self._run_live_verification(payload_plan)
        else:
            # Fallback to curl‑only quick scan (not used when --live is set)
            return self._run_curl_scan(payload_plan)

    def _run_live_verification(self, payload_plan: List[Tuple[str, str, str, Optional[str]]]) -> List[Finding]:
        logger.info(f"🔥 Launching live browser test with {len(payload_plan)} payloads...")
        try:
            browser = LiveBrowserVerifier(headless=False, screenshot_dir=self.screenshot_dir)
        except Exception as e:
            logger.error(f"Could not start browser: {e}")
            return []

        confirmed = []
        for cat, payload, det_type, param_target in payload_plan:
            live_url = self.scanner.build_live_url(payload, param_target)
            present, evidence, page_source = browser.verify_payload(live_url, payload, cat)

            if present:
                finding = Finding(
                    category=cat,
                    payload=payload,
                    confidence="high",
                    evidence=evidence,
                    param_injected=param_target,
                    response_snippet=page_source[:200] if page_source else "",
                )
                confirmed.append(finding)
                logger.info(f"✅ CONFIRMED: {cat} using {payload}")
            else:
                logger.debug(f"❌ No effect for {cat} with {payload}")

        browser.close()
        logger.info(f"🏁 Live test finished. {len(confirmed)} vulnerabilities confirmed.")
        return confirmed

    def _run_curl_scan(self, payload_plan) -> List[Finding]:
        findings = []
        for cat, payload, det_type, param_target in payload_plan:
            resp = self.scanner._send_request(payload, param_target)
            finding = self.scanner._detect(cat, payload, det_type, resp, param_target)
            if finding:
                findings.append(finding)
        return [f for f in findings if f.confidence == "high"]

    def _generate_payloads(self) -> List[Tuple[str, str, str, Optional[str]]]:
        plan = []
        param_names = self.scanner.get_all_injectable_params() or [None]
        env_categories = ["sqli_error", "xss", "cmd_injection", "ssti", "deserialization"]
        generic_categories = ["sqli_time", "nosqli", "path_traversal", "xxe", "ssrf", "open_redirect"]

        for param in param_names:
            for cat in env_categories:
                for pl, det in PayloadDB.get_environment_payloads(self.env, cat):
                    plan.append((cat, pl, det, param))
            for cat in generic_categories:
                for pl, det in PayloadDB.get_generic(cat):
                    plan.append((cat, pl, det, param))
        return plan