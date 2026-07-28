# Phishing Email Scanner (IMAP + Heuristic Scorer)

A terminal application that logs into any IMAP mailbox, pulls your most
recent emails, and scores each one for common phishing indicators using
a transparent, rule-based heuristic engine (no ML training data or model
file required).

## Features

- **Generic IMAP login** — works with Gmail, Outlook/365, Yahoo, iCloud,
  Fastmail, or any custom IMAP server.
- **Heuristic phishing scorer** checking for:
  - Sender display-name vs. domain mismatches (e.g. "PayPal Support" from a non-PayPal domain)
  - Lookalike / typosquatted domains for well-known brands
  - Reply-To domain differing from From domain
  - Urgency/pressure language ("verify your account", "act now", etc.)
  - Financial lure language (gift cards, wire transfers, "you've won")
  - Generic greetings ("Dear Customer")
  - Suspicious links: raw IP addresses, URL shorteners, punycode/homograph domains, non-HTTPS
  - Anchor text that doesn't match the real link destination
  - Dangerous attachment types (.exe, .js, .scr, etc.)
  - SPF/DKIM/DMARC authentication failures (from the `Authentication-Results` header, when present)
  - Official-sounding sender names ("IT Support") sent from free consumer email domains
- **No third-party dependencies** — pure Python standard library.
- **Explainable output** — every flag that fires is printed with the
  points it contributed and a human-readable reason, so you can see
  exactly why an email was scored the way it was.

## Setup

Requires Python 3.10+. No pip installs needed.

```bash
python main.py
```

You'll be prompted for:
1. A provider name (`gmail`, `outlook`, `yahoo`, `icloud`, `fastmail`) or a custom IMAP host/port
2. Your email address
3. Your password (input hidden, not echoed or logged)

### Important: use an app password, not your real password

Most providers block plain-password IMAP login, especially with 2FA
enabled. Generate an **app-specific password** instead:

- **Gmail**: Google Account → Security → 2-Step Verification → App passwords
  (you must also enable IMAP under Gmail → Settings → Forwarding and POP/IMAP)
- **Outlook/Microsoft 365**: account Security settings → App passwords
- **Yahoo**: Account Security → Generate app password
- **iCloud**: appleid.apple.com → Sign-In and Security → App-Specific Passwords

Your password is only used to open a TLS IMAP session directly with
your provider (`imaplib.IMAP4_SSL`). It is never written to disk,
logged, or sent anywhere else.

## Usage

```bash
python main.py                       # scan 10 most recent emails in INBOX
python main.py --count 25            # scan 25 most recent emails
python main.py --mailbox "[Gmail]/Spam"   # scan a different folder
```

Sample output:

```
----------------------------------------------------------------------
[PHISHING]  score=30
Subject : URGENT: Your account will be suspended
From    : PayPal Support <security@paypa1-verify.com>
Date    : Mon, 27 Jul 2026 10:12:00 -0000
Flags:
  (+3) Display name / domain mismatch
        Sender display name mentions "paypal" but the address domain is "paypa1-verify.com"
  (+4) Link points to a raw IP address
        e.g. http://192.168.1.55/login
  (+5) Potentially dangerous attachment
        Attachment "invoice.exe" has a risky extension (.exe)
  ...
```

## How scoring works

Each heuristic that fires adds points to a running score:

| Score  | Verdict     |
|--------|-------------|
| 0–3    | SAFE        |
| 4–7    | SUSPICIOUS  |
| 8+     | PHISHING    |

Thresholds are defined in `email_classifier.py` (`ScanResult.verdict`)
and easy to tune.

## Project structure

```
src
    phishing_detector
        imap_client.py        # IMAP login + email fetching/parsing
        email_classifier.py  # heuristic rules + scoring engine
    main.py                # CLI entry point / report printer
test
    test_detector.py       # quick sanity check with synthetic samples
```

## How to Run the test

- Navigate to the root of the project
- Run **pytest -q tests/test_detector.py**

## Limitations (be upfront about these)

- This is a **heuristic** scorer, not a trained ML classifier — it
  won't catch novel phishing patterns that don't match its rules, and
  it can be fooled by well-crafted lookalikes it doesn't recognize
  (e.g. `paypa1.com` with a digit "1" instead of a letter "l" isn't
  caught by the substring-based brand check).
- The brand/lookalike list is a short, hardcoded sample — extend
  `IMPERSONATED_BRANDS` in `phishing_detector.py` for better coverage.
- SPF/DKIM/DMARC checks rely on the `Authentication-Results` header
  already being present and trustworthy (i.e. added by your own
  provider's servers) — it does not perform DNS lookups itself.
- Not a replacement for your provider's built-in spam/phishing
  filtering or an enterprise email security product.

## Extending toward a real ML model

If you want to swap the heuristic scorer for an actual trained model
later, `email_classifier.py` is structured so that's a drop-in
replacement: `scan_email(msg: dict) -> ScanResult` is the sole entry
point `main.py` depends on. You could:

1. Build a labeled dataset (e.g. the public
   [Nazario phishing corpus](https://monkey.org/~jose/phishing/) or
   Kaggle phishing-email datasets) alongside a sample of your own
   legitimate mail.
2. Engineer features similar to the flags above (numeric/boolean).
3. Train a classifier (e.g. `scikit-learn`'s `RandomForestClassifier`
   or `LogisticRegression`) and swap the rule engine for
   `model.predict()` inside `scan_email`.
