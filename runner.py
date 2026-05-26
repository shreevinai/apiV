#!/usr/bin/env python3
"""
runner.py – APISentry CLI with live browser mode and screenshot support.
"""
import argparse
import json
import logging
import sys
from engine import VulnerabilityScanner
from agent import ThinkableAgent

def setup_logging(debug):
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")

def parse_args():
    parser = argparse.ArgumentParser(description="APISentry – Enterprise API Vulnerability Scanner")
    parser.add_argument("url", help="Target URL")
    parser.add_argument("-X", "--method", default="GET")
    parser.add_argument("-H", "--header", action="append")
    parser.add_argument("-d", "--data")
    parser.add_argument("-p", "--param", action="append")
    parser.add_argument("-b", "--cookie")
    parser.add_argument("--agent", action="store_true", help="Use intelligent agent")
    parser.add_argument("--live", action="store_true", help="(Agent only) Verify every payload in live Firefox")
    parser.add_argument("--screenshots", type=str, default="screenshots", help="Directory for browser screenshots (default: screenshots/)")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("-o", "--output")
    parser.add_argument("--debug", action="store_true")
    return parser.parse_args()

def main():
    args = parse_args()
    setup_logging(args.debug)

    headers = {}
    if args.header:
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()
    params = {}
    if args.param:
        for p in args.param:
            if "=" in p:
                k, v = p.split("=", 1)
                params[k] = v
    cookies = {}
    if args.cookie:
        for pair in args.cookie.split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k.strip()] = v.strip()

    if args.agent:
        agent = ThinkableAgent(
            target_url=args.url,
            method=args.method,
            headers=headers,
            body_data=args.data,
            params=params,
            cookies=cookies,
            timeout=args.timeout,
            live=args.live,
            screenshot_dir=args.screenshots,
        )
        findings = agent.run()
    else:
        scanner = VulnerabilityScanner(
            target_url=args.url,
            method=args.method,
            headers=headers,
            body_data=args.data,
            params=params,
            cookies=cookies,
            timeout=args.timeout,
        )
        findings = scanner.run_scan()

    report = {"target": args.url, "vulnerabilities": [f.__dict__ for f in findings]}
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"📝 Report written to {args.output}")
    else:
        print(json.dumps(report, indent=2))

    sys.exit(1 if findings else 0)

if __name__ == "__main__":
    main()