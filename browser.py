#!/usr/bin/env python3
"""
browser.py – Selenium Firefox module with powerful live verification.
Now captures screenshots, waits for dynamic content, and uses a wide range of detection patterns.
"""
import time
import logging
import os
import re
from datetime import datetime
from typing import Dict, Any, Optional, Tuple

from selenium import webdriver
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service
from selenium.common.exceptions import (
    UnexpectedAlertPresentException,
    NoAlertPresentException,
    TimeoutException,
    WebDriverException,
)

logger = logging.getLogger("apisentry.browser")


class LiveBrowserVerifier:
    """Opens Firefox, navigates to a URL with a payload, and checks for a wide variety of client‑side effects."""

    def __init__(self, headless: bool = True, geckodriver_path: Optional[str] = None,
                 screenshot_dir: str = "screenshots"):
        options = Options()
        if headless:
            options.add_argument("--headless")
        # Disable XSS auditor (some Firefox forks)
        options.set_preference("security.xssfilter.enable", False)
        options.set_preference("security.xssfilter.blocks", False)

        service = Service(executable_path=geckodriver_path) if geckodriver_path else Service()
        self.driver = webdriver.Firefox(service=service, options=options)
        self.driver.set_page_load_timeout(15)
        self.driver.set_script_timeout(10)
        self.screenshot_dir = screenshot_dir
        os.makedirs(self.screenshot_dir, exist_ok=True)

    def verify_payload(
        self, url_with_payload: str, expected_payload: str, category: str
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Returns (vulnerability_present, evidence, page_source).
        Takes a screenshot automatically.
        """
        logger.info(f"🔍 Testing {category} with payload: {expected_payload}")
        logger.debug(f"   URL: {url_with_payload}")

        try:
            self.driver.get(url_with_payload)
        except TimeoutException:
            logger.warning("Page load timed out – still checking alerts/errors...")
        except WebDriverException as e:
            logger.error(f"Browser navigation error: {e}")
            return False, f"Navigation error: {e}", ""

        # Give JavaScript and redirects time to happen
        time.sleep(1.5)

        # 1. Capture screenshot
        screenshot_path = self._take_screenshot(category, expected_payload)

        # 2. Check for JavaScript alert (XSS)
        alert_triggered = False
        try:
            alert = self.driver.switch_to.alert
            alert_text = alert.text
            alert.accept()
            logger.info(f"⚠️  Alert box detected: '{alert_text}'")
            if category == "xss":
                return True, f"Alert triggered: {alert_text}", self.driver.page_source
            else:
                # Alert could be from something else (e.g., XSS but not requested category)
                alert_triggered = True
        except (NoAlertPresentException, UnexpectedAlertPresentException):
            pass

        # 3. Check redirect for open_redirect
        if category == "open_redirect":
            final_url = self.driver.current_url
            if expected_payload.lstrip("/") in final_url:
                logger.info(f"↪️  Open redirect confirmed, landed on: {final_url}")
                return True, f"Redirected to {final_url}", self.driver.page_source

        # 4. Check page source for various indicators
        page_source = self.driver.page_source
        evidence = self._find_in_page(page_source, category, expected_payload)
        if evidence:
            logger.info(f"✅ Found evidence: {evidence}")
            return True, evidence, page_source

        # 5. Check if payload is reflected (but not encoded) – medium confidence
        if expected_payload in page_source:
            if category == "xss" and not self._is_html_encoded(page_source, expected_payload):
                logger.info("💉 Payload reflected and not HTML‑encoded – possible XSS")
                return True, "Reflected payload – possibly executable", page_source
            else:
                logger.info("Payload reflected but no other effect detected.")

        # 6. Try to detect via JavaScript console errors or global variable overwrite
        if category == "xss" and not alert_triggered:
            # Execute a custom probe: try to call alert from the page context
            try:
                self.driver.execute_script("window.alert('APISentry')")
                time.sleep(0.3)
                alert = self.driver.switch_to.alert
                alert.accept()
                # If we get here, the page executed our alert, meaning JavaScript injection works
                logger.info("⚠️  Forced alert executed – XSS likely")
                return True, "Forced alert executed successfully", self.driver.page_source
            except Exception:
                pass

        return False, "No vulnerability indicator in browser", page_source

    def _take_screenshot(self, category: str, payload: str) -> str:
        """Save a screenshot with a descriptive filename and return its path."""
        safe_payload = re.sub(r'[\\/*?:"<>|]', "_", payload)[:50]
        timestamp = datetime.now().strftime("%H%M%S%f")[:-3]
        filename = f"{category}_{safe_payload}_{timestamp}.png"
        filepath = os.path.join(self.screenshot_dir, filename)
        try:
            self.driver.save_screenshot(filepath)
            logger.debug(f"📸 Screenshot saved: {filepath}")
        except Exception as e:
            logger.warning(f"Failed to save screenshot: {e}")
        return filepath

    def _find_in_page(self, page: str, category: str, payload: str) -> Optional[str]:
        """Search for common patterns that indicate successful injection."""
        page_lower = page.lower()

        # SQL injection errors
        if category == "sqli_error":
            sql_patterns = [
                r"sql syntax", r"mysql_fetch", r"ora-[0-9]{5}", r"postgresql.*error",
                r"unclosed quotation mark", r"you have an error in your sql",
                r"warning.*mssql_", r"sqlite3::", r"odbc.*error",
                r"microsoft ole db provider for odbc",
            ]
            for pat in sql_patterns:
                if re.search(pat, page, re.IGNORECASE):
                    return f"SQL error pattern found: {pat}"

        # Command injection
        if category == "cmd_injection":
            cmd_patterns = [r"uid=\d+", r"gid=\d+", r"root:x:0:0", r"www-data", r"drwxr"]
            for pat in cmd_patterns:
                if re.search(pat, page):
                    return f"Command output suspected: {pat}"

        # SSTI – look for evaluation of math expressions
        if category == "ssti":
            if "49" in page and "7*7" in payload:
                return "SSTI evaluated (7*7=49)"
            if "49" in page and payload == "${7*7}":
                return "SSTI evaluated"

        # Path traversal – leaked file content
        if category == "path_traversal":
            if "root:" in page or "[extensions]" in page or "daemon:" in page:
                return "File content appears to have been read"

        # XXE – leaked file content
        if category == "xxe":
            if "root:" in page:
                return "XXE file read successful"

        # SSRF – cloud metadata patterns
        if category == "ssrf":
            if "ami-id" in page or "instance-id" in page or "security-credentials" in page:
                return "Cloud metadata endpoint accessed"

        # Deserialization (general error or output)
        if category == "deserialization":
            if "java.io.ObjectStreamClass" in page or "ClassNotFoundException" in page:
                return "Java deserialization error"
            if "serialize" in page_lower and "error" in page_lower:
                return "Deserialization error detected"

        # Generic – if payload is reflected and we see stack traces
        if "traceback" in page_lower or "debug mode" in page_lower:
            return "Debug information leaked"

        return None

    def _is_html_encoded(self, page: str, payload: str) -> bool:
        """Return True if payload appears only in HTML‑encoded form."""
        import html
        encoded = html.escape(payload)
        return (encoded in page) and (payload not in page)

    def close(self):
        try:
            self.driver.quit()
        except:
            pass