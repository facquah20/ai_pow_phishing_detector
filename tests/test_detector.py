from phishing_detector.heurestic_classifier import scan_email


phishing_sample = {
    "from": "PayPal Support <security@paypa1-verify.com>",
    "reply-to": "help@totally-different.ru",
    "subject": "URGENT: Your account will be suspended",
    "body_text": (
        "Dear Customer,\n\n"
        "We detected unusual activity on your account. You must verify your "
        "identity within 24 hours or your account will be suspended.\n\n"
        "Click here: http://192.168.1.55/login\n"
        "Or use this shortened link: https://bit.ly/3xJ9k2\n"
    ),
    "body_html": '<a href="http://192.168.1.55/login">www.paypal.com/verify</a>',
    "attachments": ["invoice.exe"],
    "authentication-results": "spf=fail dkim=fail dmarc=fail",
}

legit_sample = {
    "from": "GitHub <notifications@github.com>",
    "reply-to": "",
    "subject": "Your weekly digest",
    "body_text": "Hi there, here's what happened in your repos this week.",
    "body_html": '<a href="https://github.com/settings">Manage notifications</a>',
    "attachments": [],
    "authentication-results": "spf=pass dkim=pass dmarc=pass",
}


def test_phishing_sample_is_detected_as_phishing():
    result = scan_email(phishing_sample)

    assert result.verdict == "PHISHING"
    assert result.score >= 8
    assert any(flag.name == "Urgency / pressure language" for flag in result.flags)
    assert any(flag.name == "Link points to a raw IP address" for flag in result.flags)
    assert any(flag.name == "Email authentication failure (SPF/DKIM/DMARC)" for flag in result.flags)


def test_legitimate_sample_is_marked_safe():
    result = scan_email(legit_sample)

    assert result.verdict == "SAFE"
    assert result.score == 0
    assert result.flags == []
