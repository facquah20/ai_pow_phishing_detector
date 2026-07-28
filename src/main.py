#!/usr/bin/env python3
"""
main.py -- terminal entry point.

Flow:
  1. Prompt the user to log in to their mailbox via IMAP.
  2. Fetch the N most recent emails.
  3. Run each one through the heuristic phishing scorer.
  4. Print a report, sorted by risk score (highest first).

Usage:
    python main.py
    python main.py --count 20 --mailbox INBOX
"""

from __future__ import annotations

import argparse
import sys

from phishing_detector.imap_client import ImapSession, prompt_for_credentials
from phishing_detector.heurestic_classifier import scan_email, ScanResult
from phishing_detector.model_classifier import predict_phishing_with_openai
from phishing_detector.config import settings


VERDICT_COLORS = {
    "PHISHING": "\033[91m",     # red
    "SUSPICIOUS": "\033[93m",   # yellow
    "SAFE": "\033[92m",         # green
}
RESET = "\033[0m"


def print_report(result: ScanResult, msg: dict):
    color = VERDICT_COLORS.get(result.verdict, "")
    print("-" * 70)
    print(f"{color}[{result.verdict}]{RESET}  score={result.score}")
    print(f"Subject : {result.subject}")
    print(f"From    : {result.sender}")
    print(f"Date    : {msg.get('date', '')}")
    if result.flags:
        print("Flags:")
        for flag in result.flags:
            print(f"  (+{flag.points}) {flag.name}")
            if flag.detail:
                print(f"        {flag.detail}")
    else:
        print("Flags:  none")


def main():
    parser = argparse.ArgumentParser(description="Scan recent emails for phishing indicators.")
    parser.add_argument("--count", type=int, default=10, help="Number of recent emails to scan (default: 10)")
    parser.add_argument("--mailbox", type=str, default="INBOX", help="Mailbox/folder to scan (default: INBOX)")
    args = parser.parse_args()

    creds = prompt_for_credentials()

    print(f"\nConnecting to {creds.host}:{creds.port} as {creds.username} ...")
    try:
        with ImapSession(creds) as session:
            print(f"Connected. Fetching {args.count} most recent emails from '{args.mailbox}' ...\n")
            messages = session.fetch_recent(count=args.count, mailbox=args.mailbox)
    except Exception as exc:
        print(f"\nFailed to connect or fetch emails: {exc}", file=sys.stderr)
        print(
            "Common causes: wrong host/port, using your normal password instead\n"
            "of an app password, or IMAP access disabled in your mail settings.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not messages:
        print("No emails found.")
        return

    # results = [(scan_email(msg), msg) for msg in messages]
    try:
        print(f"\nAnalyzing {len(messages)} emails with OpenAI GPT model ...")
        results = predict_phishing_with_openai(messages, api_key=settings.OPENAI_API_KEY)
    except Exception as exc:
        print(f"\nFailed to analyze emails with OpenAI: {exc}", file=sys.stderr)
        print(
            "Common causes: invalid or missing OPENAI_API_KEY, network issues, or\n"
            "OpenAI service issues.",
            file=sys.stderr,
        )
        print("\nFalling back to heuristic scanning ...")
        results = [(scan_email(msg), msg) for msg in messages]
        results.sort(key=lambda pair: pair[0].score, reverse=True)
        
        for result, msg in results:
            print_report(result, msg)
    
        print("-" * 70)
        phishing_count = sum(1 for r, _ in results if r.verdict == "PHISHING")
        suspicious_count = sum(1 for r, _ in results if r.verdict == "SUSPICIOUS")
        safe_count = sum(1 for r, _ in results if r.verdict == "SAFE")
        print(
            f"\nScanned {len(results)} emails: "
            f"{phishing_count} phishing, {suspicious_count} suspicious, {safe_count} safe."
        )
        sys.exit(0)
   


if __name__ == "__main__":
    main()
