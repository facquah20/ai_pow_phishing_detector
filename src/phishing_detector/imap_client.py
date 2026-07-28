"""
imap_client.py

Generic IMAP client wrapper. Works with any IMAP provider (Gmail,
Outlook, Yahoo, Fastmail, corporate mail servers, etc.) as long as the
user supplies the correct host/port and, for most providers, an
"app password" rather than their normal login password.

Security notes
---------------
- The password is read with getpass() so it is never echoed to the
  terminal or stored in shell history.
- The password is held in memory only for the duration of the IMAP
  session and is not written to disk or logged anywhere.
- Nothing here transmits credentials anywhere except directly to the
  IMAP server via imaplib's TLS connection (IMAP4_SSL).
"""

from __future__ import annotations

import email
import getpass
import imaplib
from email.header import decode_header
from dataclasses import dataclass


# Well-known IMAP hosts, purely as a convenience for the prompt.
KNOWN_PROVIDERS = {
    "gmail": ("imap.gmail.com", 993),
    "outlook": ("outlook.office365.com", 993),
    "yahoo": ("imap.mail.yahoo.com", 993),
    "icloud": ("imap.mail.me.com", 993),
    "fastmail": ("imap.fastmail.com", 993),
}


@dataclass
class Credentials:
    host: str
    port: int
    username: str
    password: str


def prompt_for_credentials() -> Credentials:
    print("=== IMAP Login ===")
    print("Known providers: " + ", ".join(KNOWN_PROVIDERS.keys()) + " (or enter a custom host)")
    provider = input("Provider name (or press Enter to type a host manually): ").strip().lower()

    if provider in KNOWN_PROVIDERS:
        host, port = KNOWN_PROVIDERS[provider]
        print(f"Using host {host}:{port}")
    else:
        host = input("IMAP host (e.g. imap.example.com): ").strip()
        port_raw = input("IMAP port [993]: ").strip()
        port = int(port_raw) if port_raw else 993

    username = input("Email address: ").strip()

    if provider in ("gmail", "yahoo", "outlook", "icloud"):
        print(
            "Note: most providers require an 'app password' here, not your\n"
            "normal account password, especially if 2FA is enabled."
        )
    password = getpass.getpass("Password (app password recommended, input hidden): ")

    return Credentials(host=host, port=port, username=username, password=password)


def _decode_str(raw) -> str:
    if raw is None:
        return ""
    parts = decode_header(raw)
    decoded = ""
    for text, enc in parts:
        if isinstance(text, bytes):
            decoded += text.decode(enc or "utf-8", errors="replace")
        else:
            decoded += text
    return decoded


def _extract_body_and_attachments(msg: email.message.Message):
    body_text, body_html, attachments = "", "", []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition") or "")

            if "attachment" in disposition:
                filename = part.get_filename()
                if filename:
                    attachments.append(_decode_str(filename))
                continue

            if content_type == "text/plain" and not body_text:
                try:
                    body_text = part.get_payload(decode=True).decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    )
                except Exception:
                    pass
            elif content_type == "text/html" and not body_html:
                try:
                    body_html = part.get_payload(decode=True).decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    )
                except Exception:
                    pass
    else:
        content_type = msg.get_content_type()
        try:
            payload = msg.get_payload(decode=True).decode(
                msg.get_content_charset() or "utf-8", errors="replace"
            )
        except Exception:
            payload = ""
        if content_type == "text/html":
            body_html = payload
        else:
            body_text = payload

    return body_text, body_html, attachments


class ImapSession:
    def __init__(self, creds: Credentials):
        self.creds = creds
        self.conn: imaplib.IMAP4_SSL | None = None

    def __enter__(self):
        self.conn = imaplib.IMAP4_SSL(self.creds.host, self.creds.port)
        self.conn.login(self.creds.username, self.creds.password)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn.logout()

    def fetch_recent(self, count: int = 10, mailbox: str = "INBOX") -> list[dict]:
        """Fetch the `count` most recent emails as plain dicts ready for
        phishing_detector.scan_email()."""
        assert self.conn is not None
        status, _ = self.conn.select(mailbox, readonly=True)
        if status != "OK":
            raise RuntimeError(f"Could not open mailbox '{mailbox}'")

        status, data = self.conn.search(None, "ALL")
        if status != "OK":
            raise RuntimeError("IMAP search failed")

        all_ids = data[0].split()
        recent_ids = all_ids[-count:] if count else all_ids
        recent_ids.reverse()  # newest first

        messages = []
        for msg_id in recent_ids:
            status, msg_data = self.conn.fetch(msg_id, "(RFC822)")
            if status != "OK" or not msg_data or msg_data[0] is None:
                continue
            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email)

            body_text, body_html, attachments = _extract_body_and_attachments(msg)

            messages.append({
                "from": _decode_str(msg.get("From")),
                "reply-to": _decode_str(msg.get("Reply-To")),
                "subject": _decode_str(msg.get("Subject")),
                "date": _decode_str(msg.get("Date")),
                "authentication-results": _decode_str(msg.get("Authentication-Results")),
                "body_text": body_text,
                "body_html": body_html,
                "attachments": attachments,
            })
        return messages
